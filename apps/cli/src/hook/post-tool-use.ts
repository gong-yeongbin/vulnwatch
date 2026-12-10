import { cachePath, emptyCache, loadCache, saveCache } from '../cache';
import { readLimited } from '../io/safe-read';
import { parsePackageJson } from '../lock/package-json';
import type { PackageRef } from '../name';
import { checkOrNotify, type HookContext } from './check';
import { findingKey, findingsOutput, skippedOutput, unreported } from './output';
import { readLockFile, refKey } from './session-start';

// PostToolUse(Edit/Write package.json): 그 파일이 있는 폴더의 캐시 (a)에 없는 이름@범위(새로 추가되거나 범위가 바뀐 것)만 검사한다.
// 수정 중인 파일이 깨졌으면 조용히 넘어간다(다음 수정·SessionStart가 다시 본다)
export async function postPackageJson(dir: string, file: string, ctx: HookContext): Promise<void> {
	const text = await readLimited(file);
	const parsed = text === null ? null : parsePackageJson(text);
	if (!parsed?.ok) return;
	await checkChanged(dir, parsed.packages, ctx);
}

// PostToolUse(Bash npm 설치·업데이트 뒤): cwd lock에서 캐시 (a)에 없는 이름@버전만 검사한다.
// lock이 없으면 출력 없음, 읽지 못하면 건너뜀 한 줄. 명령 안의 cd는 따라가지 않는다(다음 SessionStart가 잡는다)
export async function postInstall(dir: string, ctx: HookContext): Promise<void> {
	const lock = await readLockFile(dir);
	if (lock.status === 'missing') return;
	if (lock.status === 'unreadable') {
		ctx.out(skippedOutput());
		return;
	}
	await checkChanged(dir, lock.packages, ctx);
}

// 캐시가 없으면(첫 실행) 전부 보낸다. 서버가 정상 응답했을 때만 (a)에 보낸 항목을 더하고, 새 결과만 내고 (b)에 넣는다
async function checkChanged(dir: string, packages: PackageRef[], ctx: HookContext): Promise<void> {
	const path = await cachePath(dir, ctx.env, ctx.home);
	const cache = (await loadCache(path)) ?? emptyCache();
	const changed = packages.filter((p) => !cache.checked.has(refKey(p)));
	if (changed.length === 0) return;
	const findings = await checkOrNotify(changed, ctx);
	if (findings === null) return;

	for (const p of changed) cache.checked.add(refKey(p));
	const shown = unreported(findings, cache.reported);
	for (const finding of shown) cache.reported.add(findingKey(finding));
	await saveCache(path, cache);
	if (shown.length > 0) ctx.out(findingsOutput('post-tool-use', shown));
}
