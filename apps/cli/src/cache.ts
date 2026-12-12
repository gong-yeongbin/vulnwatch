import { chmod, mkdir, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { type Finding, toFindings } from './api/client';
import { readLimited, safeJsonParse } from './io/safe-read';
import { projectId } from './project-id';

// 훅이 프로젝트별로 남기는 로컬 캐시.
// checked: 마지막으로 검사한 `이름@버전`(package.json은 `이름@범위`) 집합. 서버에 다시 묻지 않으려고 둔다. 서버가 정상 응답했을 때만 더한다
// findings: 지금 설치된(checked에 있는) 항목의 검사 결과. 프롬프트마다 보인다(지우거나 버전을 바꿔 checked에서 빠지면 함께 빠진다)
// shown: once로 설정한 판정에서 이미 보인 결과 키(findingKey). findings에서 빠지면 함께 빠진다(다시 설치하면 다시 보인다)
// scannedAt: 마지막으로 lock 전체를 검사한 시각(ms). SessionStart가 최근이면 다시 묻지 않는 데 쓴다(없으면 0)
export type Cache = { checked: Set<string>; findings: Finding[]; shown: Set<string>; scannedAt: number };

// 캐시 파일 크기 상한. 넘으면 없는 것으로 본다
const MAX_CACHE_BYTES = 10 * 1024 * 1024;

export const emptyCache = (): Cache => ({ checked: new Set(), findings: [], shown: new Set(), scannedAt: 0 });

// $XDG_CACHE_HOME/vulnwatch, 없으면 ~/.cache/vulnwatch. 파일 이름은 프로젝트 해시라 경로·원격 주소 원문이 남지 않는다
export async function cachePath(projectDir: string, env: Record<string, string | undefined>, home: string): Promise<string> {
	const base = env.XDG_CACHE_HOME || join(home, '.cache');
	return join(base, 'vulnwatch', `${await projectId(projectDir)}.json`);
}

// 없거나 깨졌으면 null(첫 실행처럼 동작한다). findings·shown·scannedAt이 없으면(이전 형식) 빈 목록·0
export async function loadCache(path: string): Promise<Cache | null> {
	const text = await readLimited(path, MAX_CACHE_BYTES);
	const parsed = text === null ? undefined : safeJsonParse(text);
	if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
	const { checked, findings = [], shown = [], scannedAt = 0 } = parsed as { checked?: unknown; findings?: unknown; shown?: unknown; scannedAt?: unknown };
	const parsedFindings = toFindings({ results: findings });
	if (!isStringArray(checked) || !isStringArray(shown) || parsedFindings === null || typeof scannedAt !== 'number') return null;
	return { checked: new Set(checked), findings: parsedFindings, shown: new Set(shown), scannedAt };
}

// 폴더 700, 파일 600, 임시 파일에 쓰고 rename(토큰 파일과 같은 방식). 쓰지 못해도 훅을 막지 않는다
export async function saveCache(path: string, cache: Cache): Promise<void> {
	const dir = join(path, '..');
	const tmp = `${path}.${process.pid}.tmp`;
	try {
		await mkdir(dir, { recursive: true, mode: 0o700 });
		await writeFile(tmp, `${JSON.stringify({ checked: [...cache.checked], findings: cache.findings, shown: [...cache.shown], scannedAt: cache.scannedAt })}\n`, { mode: 0o600 });
		await chmod(tmp, 0o600);
		await rename(tmp, path);
	} catch {
		// fail-open
	}
}

const isStringArray = (value: unknown): value is string[] => Array.isArray(value) && value.every((v) => typeof v === 'string');
