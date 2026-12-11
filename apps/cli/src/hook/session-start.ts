import { join } from 'node:path';
import { cachePath, emptyCache, loadCache, saveCache } from '../cache';
import { readLimited, safeJsonParse } from '../io/safe-read';
import { readLockFile, refKey } from '../lock';
import { parsePackageJson } from '../lock/package-json';
import type { PackageRef } from '../name';
import { checkOrNotify, type HookContext } from './check';
import type { HookEvent } from './hook';
import { clean } from '../cli/output';
import { status } from '../cli/status';
import { commandOutput, connectBlockOutput, connectOutput, unreachableOutput, findingKey, findingsOutput, linkedOutput, loginLinkLine, skippedOutput, unreported } from './output';

// package.json의 이름@범위. 서버로 보내지 않고 캐시 (a)에 기록만 한다(이후 package.json 수정은 바뀐 항목만 검사)
async function packageJsonRefs(dir: string): Promise<PackageRef[]> {
	const text = await readLimited(join(dir, 'package.json'));
	const parsed = text === null ? null : parsePackageJson(text);
	return parsed?.ok ? parsed.packages : [];
}

// SessionStart: cwd의 lock 전체를 매번 검사하고 아직 알리지 않은 결과만 낸다. event는 결과를 낼 훅 이름(연동 직후 UserPromptSubmit이 대신 부른다)
export async function sessionStart(dir: string, ctx: HookContext, event: HookEvent = 'session-start'): Promise<void> {
	const lock = await readLockFile(dir);
	if (lock.status === 'missing') return;
	if (lock.status === 'unreadable') {
		ctx.out(skippedOutput());
		return;
	}
	const findings = await checkOrNotify(lock.packages, ctx);
	if (findings === null) return;

	// 서버가 정상 응답했을 때만 캐시를 고친다. (a)는 lock 전체 + package.json 항목으로 새로 쓰고,
	// (b)에서 이제 (a)에 없는 이름@버전의 키는 지운다(다시 설치되면 또 알린다)
	const path = await cachePath(dir, ctx.env, ctx.home);
	const cache = (await loadCache(path)) ?? emptyCache();
	cache.checked = new Set([...lock.packages, ...(await packageJsonRefs(dir))].map(refKey));
	cache.reported = new Set([...cache.reported].filter((key) => cache.checked.has(keyRef(key))));
	const shown = unreported(findings, cache.reported);
	for (const finding of shown) cache.reported.add(findingKey(finding));
	await saveCache(path, cache);
	if (shown.length > 0) ctx.out(findingsOutput(event, shown));
}

// UserPromptSubmit. /vulnwatch:login·/vulnwatch:status는 여기서 처리하고 프롬프트를 막는다(모델 차례 없음).
// 그 밖의 프롬프트: 토큰이 없으면 기다리던 요청으로 토큰을 받아 본다. 받았으면 연결 안내와 함께 미뤄 둔 세션 시작 검사를 하고,
// 로그인 전이면 세션마다 처음 한 번 프롬프트를 막고 링크를 보인다(그 뒤로는 새 요청을 만들었을 때만 systemMessage, 이미 안내한 요청이면 조용히).
// 서버에 닿지 못해 요청을 못 만들면 세션마다 한 번만 프롬프트를 막고 알린다(주소가 잘못됐을 때 원인을 알 수 있게)
export async function userPromptSubmit(dir: string, prompt: string, sessionId: string, ctx: HookContext): Promise<void> {
	if (!ctx.server) return;
	const command = pluginCommand(prompt);
	if (command === 'login') return loginCommand(ctx.server, ctx);
	if (command === 'status') return statusCommand(ctx.server, ctx);
	const token = await ctx.server.auth.accessToken();
	if (token.kind === 'login') {
		const { link, url } = ctx.server;
		const started = await link.start().catch(() => null);
		if (started && (await link.firstNotice('login', sessionId).catch(() => false))) ctx.out(connectBlockOutput(started));
		else if (started?.created) ctx.out(connectOutput(started));
		else if (!started && (await link.firstNotice('unreachable', sessionId).catch(() => false))) ctx.out(unreachableOutput(url));
		return;
	}
	if (token.kind !== 'ok' || !ctx.server.auth.linked) return;
	// 훅 출력은 JSON 한 번이다. 검사 결과가 나오면 그것을, 없으면 연결 안내를 낸다
	let wrote = false;
	await sessionStart(dir, { ...ctx, out: (line) => ((wrote = true), ctx.out(line)) }, 'user-prompt-submit');
	if (!wrote) ctx.out(linkedOutput());
}

type Server = NonNullable<HookContext['server']>;

// 플러그인 명령 이름(입력한 줄 그대로 온다: "/vulnwatch:login" 등)
function pluginCommand(prompt: string): 'login' | 'status' | null {
	const match = /^\/vulnwatch:(login|status)(?:\s|$)/.exec(prompt.trim());
	return match ? (match[1] as 'login' | 'status') : null;
}

// 이미 로그인했으면 계정만 알리고, 아니면 로그인 링크를 낸다(유효한 요청이 있으면 같은 링크)
async function loginCommand(server: Server, ctx: HookContext): Promise<void> {
	const loaded = await server.store.load(server.url);
	if (loaded) {
		ctx.out(commandOutput([`이미 vulnwatch에 연결되어 있습니다: ${clean(loaded.credentials.email ?? '(계정 정보 없음)')}`]));
		return;
	}
	const started = await server.link.start().catch(() => null);
	if (started) ctx.openUrl(started.url, server.url);
	ctx.out(commandOutput([started ? loginLinkLine(started) : '서버에 닿지 못해 로그인을 시작하지 못했습니다. 잠시 뒤 다시 시도하세요']));
}

async function statusCommand(server: Server, ctx: HookContext): Promise<void> {
	const lines: string[] = [];
	await status(server.url, server.store, { out: (line) => lines.push(line), now: ctx.now }, '로그인하지 않았습니다. /vulnwatch:login으로 로그인하세요');
	const pending = await server.link.pending();
	if (!(await server.store.load(server.url)) && pending) lines.push(`승인을 기다리는 중: ${loginLinkLine({ ...pending, created: false })}`);
	ctx.out(commandOutput(lines));
}


// 결과 키(findingKey)의 이름@버전. 읽지 못하는 키는 지워지도록 빈 문자열
const keyRef = (key: string): string => {
	const parts = safeJsonParse(key);
	return Array.isArray(parts) && typeof parts[1] === 'string' && typeof parts[2] === 'string' ? `${parts[1]}@${parts[2]}` : '';
};
