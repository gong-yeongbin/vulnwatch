import { chmod, mkdir, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { readLimited, safeJsonParse } from './io/safe-read';
import { projectId } from './project-id';

// 훅이 같은 경고를 반복하지 않게 프로젝트별로 남기는 로컬 캐시.
// checked: 마지막으로 검사한 `이름@버전`(package.json은 `이름@범위`) 집합. 서버가 정상 응답했을 때만 고친다
// reported: 이미 알린 결과 키(판정|패키지|버전|ID). 실제로 출력한 것만 넣는다
export type Cache = { checked: Set<string>; reported: Set<string> };

// 캐시 파일 크기 상한. 넘으면 없는 것으로 본다
const MAX_CACHE_BYTES = 10 * 1024 * 1024;

export const emptyCache = (): Cache => ({ checked: new Set(), reported: new Set() });

// $XDG_CACHE_HOME/vulnwatch, 없으면 ~/.cache/vulnwatch. 파일 이름은 프로젝트 해시라 경로·원격 주소 원문이 남지 않는다
export async function cachePath(projectDir: string, env: Record<string, string | undefined>, home: string): Promise<string> {
	const base = env.XDG_CACHE_HOME || join(home, '.cache');
	return join(base, 'vulnwatch', `${await projectId(projectDir)}.json`);
}

// 없거나 깨졌으면 null(첫 실행처럼 동작한다)
export async function loadCache(path: string): Promise<Cache | null> {
	const text = await readLimited(path, MAX_CACHE_BYTES);
	const parsed = text === null ? undefined : safeJsonParse(text);
	if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
	const { checked, reported } = parsed as { checked?: unknown; reported?: unknown };
	if (!isStringArray(checked) || !isStringArray(reported)) return null;
	return { checked: new Set(checked), reported: new Set(reported) };
}

// 폴더 700, 파일 600, 임시 파일에 쓰고 rename(토큰 파일과 같은 방식). 쓰지 못해도 훅을 막지 않는다
export async function saveCache(path: string, cache: Cache): Promise<void> {
	const dir = join(path, '..');
	const tmp = `${path}.${process.pid}.tmp`;
	try {
		await mkdir(dir, { recursive: true, mode: 0o700 });
		await writeFile(tmp, `${JSON.stringify({ checked: [...cache.checked], reported: [...cache.reported] })}\n`, { mode: 0o600 });
		await chmod(tmp, 0o600);
		await rename(tmp, path);
	} catch {
		// fail-open
	}
}

const isStringArray = (value: unknown): value is string[] => Array.isArray(value) && value.every((v) => typeof v === 'string');
