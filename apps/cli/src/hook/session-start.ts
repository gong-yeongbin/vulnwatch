import { join } from 'node:path';
import { type Cache, cachePath, emptyCache, loadCache, type RuntimeRecord, saveCache } from '../cache';
import { type Finding, isRuntimeFinding, type RuntimeRequest } from '../api/client';
import { readLimited } from '../io/safe-read';
import { readLockFile, refKey } from '../lock';
import { type Via, withVia } from '../lock/graph';
import { parsePackageJson } from '../lock/package-json';
import type { PackageRef } from '../name';
import { readProjectNode } from '../project-node';
import { checkOrNotify, checkWithin, type HookContext } from './check';
import { SKIPPED_MESSAGE } from '../cli/scan';
import { clean, isKnownExploited, sortFindings } from '../cli/output';
import { status } from '../cli/status';
import { authLink, commandOutput, connectBlockOutput, connectOutput, unreachableOutput, findingKey, findingsMessage, findingsOutput, linkedOutput, skippedOutput, validFindings } from './output';

// package.json의 이름@범위. 서버로 보내지 않고 캐시 (a)에 기록만 한다(이후 package.json 수정은 바뀐 항목만 검사)
async function packageJsonRefs(dir: string): Promise<PackageRef[]> {
	const text = await readLimited(join(dir, 'package.json'));
	const parsed = text === null ? null : parsePackageJson(text);
	return parsed?.ok ? parsed.packages : [];
}

// (a)를 지금 lock 전체 + package.json 항목으로 새로 쓰고, findings에서 이제 (a)에 없는 이름@버전의 결과는 지운다.
// 런타임 결과(Node.js)는 lock과 상관없으므로 남긴다. SessionStart와 lock이 바뀐 FileChanged가 쓴다
export async function syncToLock(cache: Cache, dir: string, lockPackages: PackageRef[]): Promise<void> {
	cache.checked = new Set([...lockPackages, ...(await packageJsonRefs(dir))].map(refKey));
	cache.findings = cache.findings.filter((f) => isRuntimeFinding(f) || cache.checked.has(`${f.package}@${f.version ?? ''}`));
	pruneShown(cache);
}

// 결과를 더한다. 서버 응답처럼 이름 규칙에 어긋난 항목·중복은 버린다. via가 있으면 모든 결과의 경유 직접 의존을 지금 lock 기준으로 다시 단다
export function addFindings(cache: Cache, findings: Finding[], via?: Via): void {
	cache.findings = validFindings([...cache.findings, ...findings]);
	if (via) cache.findings = withVia(cache.findings, via);
	pruneShown(cache);
}

// shown에서 이제 findings에 없는 키를 지운다(지웠다가 다시 설치하면 once여도 다시 보인다)
function pruneShown(cache: Cache): void {
	const current = new Set(cache.findings.map(findingKey));
	cache.shown = new Set([...cache.shown].filter((key) => current.has(key)));
}

// 결과별 반복 방식. 공격이 확인된(KEV) 취약은 설정 없이 항상 프롬프트마다(고칠 때까지).
// 악성은 always(프롬프트마다)가 기본이고 VULNWATCH_WARN_MALICIOUS가 once일 때만 한 번만(악성의 known_exploited는 보지 않는다),
// 그 밖의 취약(Node.js 런타임 취약 포함)은 once(한 번만)가 기본이고 VULNWATCH_WARN_VULNERABLE이 always일 때만 프롬프트마다. 그 밖(없음·모르는 값)은 기본을 따른다.
// Node.js 지원 종료(EOL)는 설정과 상관없이 한 번만
export const warnOnce = (env: HookContext['env'], finding: Finding): boolean => {
	if (finding.verdict === 'malicious') return env.VULNWATCH_WARN_MALICIOUS === 'once';
	if (finding.verdict === 'runtime-eol') return true;
	if (isKnownExploited(finding)) return false;
	return env.VULNWATCH_WARN_VULNERABLE !== 'always';
};

// 마지막 전체 검사가 이 시간 안이고 lock의 모든 항목을 이미 검사했으면 SessionStart는 서버에 묻지 않는다(큰 lock·잦은 세션의 요청을 줄인다).
// 새 취약점은 시간이 지나며 생기므로 이 시간이 지나면 다시 전체를 검사한다
export const SCAN_INTERVAL_MS = 6 * 60 * 60 * 1000;
// /vulnwatch:scan을 연달아 입력해도 이 시간 안이면 캐시 결과를 다시 보인다(서버에 묻지 않는다)
export const SCAN_COOLDOWN_MS = 5 * 60 * 1000;
// 프롬프트의 자동 재검사는 이 시간에 한 번만 시도한다(서버 장애 때 프롬프트마다 기다리지 않게)
export const RESCAN_RETRY_MS = 10 * 60 * 1000;

const DAY_MS = 24 * 60 * 60 * 1000;
// 06:00 KST = 전날 21:00 UTC. 서버가 매일 04:00 KST에 취약점 데이터를 갱신한다(수집에 2시간 여유를 둔다)
const REFRESHED_UTC_MS = 21 * 60 * 60 * 1000;

// 마지막 전체 검사가 가장 최근의 06:00 KST보다 이른가(그 뒤 데이터가 갱신됐다). 시각이 미래면(시계가 되돌려짐) 믿지 않고 true
export const isOutdated = (scannedAt: number, now: number): boolean => {
	const refreshedAt = Math.floor((now - REFRESHED_UTC_MS) / DAY_MS) * DAY_MS + REFRESHED_UTC_MS;
	return scannedAt < refreshedAt || scannedAt > now;
};

// 함께 검사할 Node.js: 훅을 실행하는 버전과 dir(프로젝트 루트)이 지정한 버전. request는 서버로 보낼 값, record는 캐시에 남길 값
export async function runtimeOf(dir: string, ctx: HookContext): Promise<{ request: RuntimeRequest; record: RuntimeRecord }> {
	const project = await readProjectNode(dir);
	return { request: project ? { node: ctx.nodeVersion, project } : { node: ctx.nodeVersion }, record: { node: ctx.nodeVersion, project } };
}

const sameRecord = (a: RuntimeRecord | undefined, b: RuntimeRecord): boolean =>
	a !== undefined && a.node === b.node && a.project?.version === b.project?.version && a.project?.source === b.project?.source;

// 마지막 전체 검사가 withinMs 안이고 그 뒤 데이터 갱신(06:00 KST)이 없었고(시각이 미래면 아님) lock의 모든 항목을 이미 검사했고, 그때의 Node.js 기록이 지금과 같은가
// (Node.js 버전·프로젝트 지정 버전이 바뀌었거나 기록이 없는 이전 형식 캐시면 다시 검사한다)
const scannedRecently = (cache: Cache, lockPackages: PackageRef[], record: RuntimeRecord, now: number, withinMs: number): boolean => {
	return !isOutdated(cache.scannedAt, now) && now - cache.scannedAt < withinMs && sameRecord(cache.runtime, record) && lockPackages.every((p) => cache.checked.has(refKey(p)));
};

// SessionStart: cwd의 lock 전체와 Node.js(실행 중인 버전·cwd가 지정한 버전)를 검사해 findings를 새로 쓴다
// (최근에 검사했고 그 뒤 06:00 KST가 지나지 않았고 lock·Node.js가 그대로면 건너뛴다. lock이 없으면 Node.js도 보지 않는다). 결과는 내지 않는다(프롬프트마다 UserPromptSubmit이 보인다).
// 건너뜀·로그인 안내만 낸다(연동 직후 UserPromptSubmit이 대신 부를 때도 같다)
export async function sessionStart(dir: string, ctx: HookContext): Promise<void> {
	const lock = await readLockFile(dir);
	if (lock.status === 'missing') return;
	if (lock.status === 'unreadable') {
		ctx.out(skippedOutput());
		return;
	}
	const path = await cachePath(dir, ctx.env, ctx.home);
	const cache = (await loadCache(path)) ?? emptyCache();
	const runtime = await runtimeOf(dir, ctx);
	if (scannedRecently(cache, lock.packages, runtime.record, ctx.now(), SCAN_INTERVAL_MS)) return;
	const findings = await checkOrNotify(lock.packages, ctx, runtime.request);
	if (findings === null) return;

	// 서버가 정상 응답했을 때만 캐시를 고친다
	await syncToLock(cache, dir, lock.packages);
	cache.findings = [];
	addFindings(cache, findings, lock.via);
	cache.scannedAt = ctx.now();
	cache.runtime = runtime.record;
	await saveCache(path, cache);
}

// UserPromptSubmit. /vulnwatch:login·/vulnwatch:status·/vulnwatch:scan은 여기서 처리하고 멈춘다(continue: false, 모델 차례 없음).
// 그 밖의 프롬프트: 캐시의 findings(지금 설치된 문제 패키지)를 매번 보인다. 마지막 전체 검사 뒤 06:00 KST가 지났으면 먼저 다시 검사한다(rescan).
// 기다리던 로그인 요청이 있으면 저장된 토큰보다 먼저 승인됐는지 본다. 토큰을 받았으면 미뤄 둔 세션 시작 검사를 하고 결과(없으면 연결 안내)를 내고,
// 로그인 전이면 세션마다 처음 한 번 프롬프트를 막고 링크를 보인다(그 뒤로는 새 요청을 만들었을 때만 systemMessage, 이미 안내한 요청이면 조용히).
// 서버에 닿지 못해 요청을 못 만들면 세션마다 한 번만 프롬프트를 막고 알린다(주소가 잘못됐을 때 원인을 알 수 있게)
export async function userPromptSubmit(dir: string, prompt: string, sessionId: string, ctx: HookContext): Promise<void> {
	if (!ctx.server) return;
	const command = pluginCommand(prompt);
	if (command === 'login') return loginCommand(ctx.server, ctx);
	if (command === 'status') return statusCommand(ctx.server, ctx);
	if (command === 'scan') return scanCommand(ctx.server, dir, ctx);
	const token = await ctx.server.auth.accessToken();
	if (token.kind === 'login') {
		const { link, url } = ctx.server;
		const started = await link.start().catch(() => null);
		if (started && (await link.firstNotice('login', sessionId).catch(() => false))) ctx.out(connectBlockOutput(started));
		else if (started?.created) ctx.out(connectOutput(started));
		else if (!started && (await link.firstNotice('unreachable', sessionId).catch(() => false))) ctx.out(unreachableOutput(url));
		return;
	}
	if (token.kind !== 'ok' || !ctx.server.auth.linked) {
		if (token.kind === 'ok' && (await rescan(dir, ctx))) return;
		await showFindings(dir, ctx);
		return;
	}
	// 훅 출력은 JSON 한 번이다. 세션 시작 검사가 건너뜀·로그인 안내를 냈으면 그것만, 아니면 결과를, 결과도 없으면 연결 안내를 낸다
	let wrote = false;
	await sessionStart(dir, { ...ctx, out: (line) => ((wrote = true), ctx.out(line)) });
	if (!wrote && !(await showFindings(dir, ctx))) ctx.out(linkedOutput());
}

// 마지막 전체 검사 뒤 취약점 데이터가 갱신됐으면(06:00 KST) 세션 시작 검사를 다시 한다(세션을 계속 열어 두어도 새 취약점을 알린다).
// 사용자가 시킨 검사가 아니라 장애·시간 초과는 알리지 않는다. 로그인 안내를 냈으면 true(훅 출력은 JSON 한 번이다)
async function rescan(dir: string, ctx: HookContext): Promise<boolean> {
	const path = await cachePath(dir, ctx.env, ctx.home);
	const cache = (await loadCache(path)) ?? emptyCache();
	const now = ctx.now();
	if (!isOutdated(cache.scannedAt, now)) return false;
	if (cache.rescanAt !== undefined && cache.rescanAt <= now && now - cache.rescanAt < RESCAN_RETRY_MS) return false;
	if ((await readLockFile(dir)).status !== 'ok') return false;
	// 보내기 전에 남긴다(훅이 중간에 끊겨도 제한이 걸리게)
	await saveCache(path, { ...cache, rescanAt: now });
	let wrote = false;
	const out = (line: string) => {
		if (line === skippedOutput()) return;
		wrote = true;
		ctx.out(line);
	};
	await sessionStart(dir, { ...ctx, out });
	return wrote;
}

type Server = NonNullable<HookContext['server']>;

// 캐시의 findings를 악성 → KEV 취약 → 나머지 취약 순으로 보인다. 캐시 파일에서 읽으므로 이름 규칙·중복을 다시 거른다. 보였으면 true
// once로 설정한 판정은 아직 보이지 않은 결과만 내고 shown에 남긴다
async function showFindings(dir: string, ctx: HookContext): Promise<boolean> {
	const path = await cachePath(dir, ctx.env, ctx.home);
	const cache = await loadCache(path);
	if (!cache) return false;
	const shown = sortFindings(validFindings(cache.findings).filter((f) => !warnOnce(ctx.env, f) || !cache.shown.has(findingKey(f))));
	if (shown.length === 0) return false;
	const once = shown.filter((f) => warnOnce(ctx.env, f));
	if (once.length > 0) {
		for (const f of once) cache.shown.add(findingKey(f));
		await saveCache(path, cache);
	}
	ctx.out(findingsOutput('user-prompt-submit', shown));
	return true;
}

// 플러그인 명령 이름(입력한 줄 그대로 온다: "/vulnwatch:login" 등)
type PluginCommand = 'login' | 'status' | 'scan';
function pluginCommand(prompt: string): PluginCommand | null {
	const match = /^\/vulnwatch:(login|status|scan)(?:\s|$)/.exec(prompt.trim());
	return match ? (match[1] as PluginCommand) : null;
}

// /vulnwatch:scan: cwd의 lock 전체와 Node.js를 검사해 캐시 findings를 새로 쓰고(SessionStart와 같다), 결과 전부를 stopReason으로 낸다(once 설정과 상관없이).
// 5분 안에 검사했고 그 뒤 06:00 KST가 지나지 않았고 lock·Node.js가 그대로면 서버에 묻지 않고 캐시 결과를 낸다. 로그인 전이면 링크, 서버 장애면 건너뜀을 같은 방식으로 낸다
async function scanCommand(server: Server, dir: string, ctx: HookContext): Promise<void> {
	const lock = await readLockFile(dir);
	if (lock.status === 'missing') return ctx.out(commandOutput(['vulnwatch: no lock file in this folder']));
	if (lock.status === 'unreadable') return ctx.out(commandOutput([SKIPPED_MESSAGE]));
	const path = await cachePath(dir, ctx.env, ctx.home);
	const cache = (await loadCache(path)) ?? emptyCache();
	const runtime = await runtimeOf(dir, ctx);
	if (scannedRecently(cache, lock.packages, runtime.record, ctx.now(), SCAN_COOLDOWN_MS)) {
		const minutes = Math.floor((ctx.now() - cache.scannedAt) / 60_000);
		const note = `(scanned ${minutes < 1 ? 'just now' : `${minutes} min ago`}, reusing the results)`;
		if (markShown(cache, ctx.env)) await saveCache(path, cache);
		return ctx.out(commandOutput([scanSummary(cache.findings), note]));
	}
	const result = await checkWithin(lock.packages, server.url, server.auth, Math.max(0, ctx.deadline - Date.now()), runtime.request);
	if (result.status === 'login') {
		const started = await server.link.start().catch(() => null);
		return ctx.out(commandOutput([started ? authLink(started) : 'Could not reach the server to start login. Try again later']));
	}
	if (result.status === 'skipped') return ctx.out(commandOutput([SKIPPED_MESSAGE]));

	await syncToLock(cache, dir, lock.packages);
	cache.findings = [];
	addFindings(cache, result.findings, lock.via);
	cache.scannedAt = ctx.now();
	cache.runtime = runtime.record;
	markShown(cache, ctx.env);
	await saveCache(path, cache);
	ctx.out(commandOutput([scanSummary(cache.findings)]));
}

// scan은 결과 전부를 보이므로, once로 설정한 판정의 결과를 보인 것으로 남긴다(다음 프롬프트가 같은 경고를 다시 내지 않게). 새로 남겼으면 true
function markShown(cache: Cache, env: HookContext['env']): boolean {
	const before = cache.shown.size;
	for (const f of validFindings(cache.findings)) if (warnOnce(env, f)) cache.shown.add(findingKey(f));
	return cache.shown.size > before;
}

// 명령 출력용 결과(악성 → KEV 취약 → 나머지 취약). 맨 앞 줄바꿈은 commandOutput이 붙이므로 findingsMessage의 것을 뺀다
function scanSummary(findings: Finding[]): string {
	const shown = sortFindings(validFindings(findings));
	return shown.length > 0 ? findingsMessage(shown).replace(/^\n/, '') : '✅ vulnwatch: no issues found';
}

// 저장된 토큰을 재발급해 유효하면(또는 링크가 이미 승인됐으면) 계정만 알리고, 거부됐거나 없으면 로그인 링크를 낸다(유효한 요청이 있으면 같은 링크).
// 서버에 닿지 못해 확인하지 못했으면 연결됐다고 하지 않고 다시 시도하라고 낸다
async function loginCommand(server: Server, ctx: HookContext): Promise<void> {
	const token = await server.auth.verify();
	if (token.kind === 'ok') {
		const loaded = await server.store.load(server.url);
		ctx.out(commandOutput([`Already connected to vulnwatch: ${clean(loaded?.credentials.email ?? '(no account info)')}`]));
		return;
	}
	const started = token.kind === 'login' ? await server.link.start().catch(() => null) : null;
	if (started) ctx.openUrl(started.url, server.url);
	ctx.out(commandOutput([started ? authLink(started) : 'Could not reach the server to start login. Try again later']));
}

async function statusCommand(server: Server, ctx: HookContext): Promise<void> {
	const lines: string[] = [];
	await status(server.url, server.store, { out: (line) => lines.push(line), now: ctx.now }, 'Not logged in. Run /vulnwatch:login to log in');
	const pending = await server.link.pending();
	if (pending) lines.push(authLink({ ...pending, created: false }));
	ctx.out(commandOutput(lines));
}
