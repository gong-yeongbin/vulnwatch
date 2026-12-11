import { join } from 'node:path';
import { cachePath, emptyCache, loadCache, saveCache } from '../cache';
import { readLimited, safeJsonParse } from '../io/safe-read';
import { readLockFile, refKey } from '../lock';
import { parsePackageJson } from '../lock/package-json';
import type { PackageRef } from '../name';
import { checkOrNotify, type HookContext } from './check';
import { findingKey, findingsOutput, skippedOutput, unreported } from './output';

// package.json의 이름@범위. 서버로 보내지 않고 캐시 (a)에 기록만 한다(이후 package.json 수정은 바뀐 항목만 검사)
async function packageJsonRefs(dir: string): Promise<PackageRef[]> {
	const text = await readLimited(join(dir, 'package.json'));
	const parsed = text === null ? null : parsePackageJson(text);
	return parsed?.ok ? parsed.packages : [];
}

// SessionStart: cwd의 lock 전체를 매번 검사하고 아직 알리지 않은 결과만 낸다
export async function sessionStart(dir: string, ctx: HookContext): Promise<void> {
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
	if (shown.length > 0) ctx.out(findingsOutput('session-start', shown));
}

// 결과 키(findingKey)의 이름@버전. 읽지 못하는 키는 지워지도록 빈 문자열
const keyRef = (key: string): string => {
	const parts = safeJsonParse(key);
	return Array.isArray(parts) && typeof parts[1] === 'string' && typeof parts[2] === 'string' ? `${parts[1]}@${parts[2]}` : '';
};
