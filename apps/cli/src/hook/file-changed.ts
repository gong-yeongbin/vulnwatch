import { isRuntimeFinding } from '../api/client';
import { type Cache, cachePath, emptyCache, loadCache, type RuntimeRecord, saveCache } from '../cache';
import { readLimited } from '../io/safe-read';
import { readLockFile, refKey } from '../lock';
import { type Via, withVia } from '../lock/graph';
import { parsePackageJson } from '../lock/package-json';
import type { PackageRef } from '../name';
import { checkOrNotify, type HookContext } from './check';
import { skippedOutput } from './output';
import { addFindings, runtimeOf, syncToLock } from './session-start';

type Runtime = Awaited<ReturnType<typeof runtimeOf>>;

const sameProject = (a: RuntimeRecord['project'], b: RuntimeRecord['project']): boolean => a?.version === b?.version && a?.source === b?.source;

// FileChanged(package.json): 그 폴더의 캐시 (a)에 없는 이름@범위(새로 추가되거나 범위가 바뀐 것)만 검사한다.
// 프로젝트가 지정한 Node.js 버전(volta.node·engines.node 등)이 캐시 기록과 다르면 Node.js도 함께 다시 검사한다(바뀐 패키지가 없어도).
// 기록이 없거나 그 폴더에 lock이 없으면 Node.js는 보지 않는다(SessionStart가 본다). 수정 중인 파일이 깨졌으면 조용히 넘어간다(다음 변경·SessionStart가 다시 본다)
export async function packageJsonChanged(dir: string, file: string, ctx: HookContext): Promise<void> {
	const text = await readLimited(file);
	const parsed = text === null ? null : parsePackageJson(text);
	if (!parsed?.ok) return;
	const recorded = (await loadCache(await cachePath(dir, ctx.env, ctx.home)))?.runtime;
	const runtime = recorded && (await readLockFile(dir)).status === 'ok' ? await runtimeOf(dir, ctx) : undefined;
	await checkChanged(dir, parsed.packages, ctx, undefined, undefined, runtime && !sameProject(recorded!.project, runtime.record.project) ? runtime : undefined);
}

// FileChanged(.nvmrc·.node-version): 그 폴더에 lock이 있으면 Node.js만 다시 검사한다(빈 packages + runtime).
// 서버가 정상 응답하면 캐시의 런타임 결과와 기록만 바꾼다(checked·scannedAt·npm 결과는 그대로). lock이 없으면 아무것도 하지 않는다
export async function runtimeFileChanged(dir: string, ctx: HookContext): Promise<void> {
	const lock = await readLockFile(dir);
	if (lock.status !== 'ok') return;
	await checkChanged(dir, [], ctx, undefined, undefined, await runtimeOf(dir, ctx));
}

// FileChanged(lock): 그 폴더에서 고른 lock(scan과 같은 규칙)의 캐시 (a)에 없는 이름@버전만 검사하고,
// (a)와 findings를 지금 lock 기준으로 맞춘다(lock에서 빠진 항목의 결과는 더 보이지 않는다).
// Claude의 도구, 사용자가 직접 실행한 명령, 다른 프로그램 어느 쪽이 바꿨든 같다. lock이 없으면 출력 없음, 읽지 못하면 건너뜀 한 줄
export async function lockChanged(dir: string, ctx: HookContext): Promise<void> {
	const lock = await readLockFile(dir);
	if (lock.status === 'missing') return;
	if (lock.status === 'unreadable') {
		ctx.out(skippedOutput());
		return;
	}
	await checkChanged(dir, lock.packages, ctx, (cache) => syncToLock(cache, dir, lock.packages), lock.via);
}

// 캐시가 없으면(첫 실행) 전부 보낸다. 서버가 정상 응답했을 때만 (a)에 보낸 항목을 더하고 결과를 findings에 더한다.
// 출력은 하지 않는다(FileChanged 출력은 화면에 보이지 않아 프롬프트마다 UserPromptSubmit이 findings를 보인다).
// sync가 있으면 (a)에 더하는 대신 sync로 맞춘다(보낼 것이 없어도 맞춘다. 서버 응답과 상관없는 정리라서다).
// runtime이 있으면 Node.js도 함께 묻고(바뀐 패키지가 없어도), 캐시의 런타임 결과를 새 결과로 바꾸고 기록을 남긴다
async function checkChanged(dir: string, packages: PackageRef[], ctx: HookContext, sync?: (cache: Cache) => Promise<void>, via?: Via, runtime?: Runtime): Promise<void> {
	const path = await cachePath(dir, ctx.env, ctx.home);
	const cache = (await loadCache(path)) ?? emptyCache();
	const changed = packages.filter((p) => !cache.checked.has(refKey(p)));
	if (changed.length === 0 && !runtime) {
		if (sync) {
			await sync(cache);
			if (via) cache.findings = withVia(cache.findings, via);
			await saveCache(path, cache);
		}
		return;
	}
	const findings = await checkOrNotify(changed, ctx, runtime?.request);
	if (findings === null) return;

	if (sync) await sync(cache);
	else for (const p of changed) cache.checked.add(refKey(p));
	if (runtime) {
		cache.findings = cache.findings.filter((f) => !isRuntimeFinding(f));
		cache.runtime = runtime.record;
	}
	addFindings(cache, findings, via);
	await saveCache(path, cache);
}
