import { stat } from 'node:fs/promises';
import { join } from 'node:path';
import { readLimited, safeJsonParse } from '../io/safe-read';
import type { PackageRef } from '../name';
import { parseBunLock } from './bun';
import { type LockResult, parseNpmLock } from './npm';
import { parsePnpmLock } from './pnpm';
import { parseYarnLock } from './yarn';

export type Manager = 'npm' | 'pnpm' | 'yarn' | 'bun';

// 폴더에 lock이 여럿이면 package.json의 packageManager가 가리키는 매니저의 것을, 없으면 이 순서로 처음 찾은 것을 쓴다.
// bun.lockb(바이너리)는 지원하지 않는다. 그것만 있으면 찾기는 하되 "읽지 못함"으로 통과한다
const LOCK_FILES: { manager: Manager; file: string }[] = [
	{ manager: 'npm', file: 'package-lock.json' },
	{ manager: 'pnpm', file: 'pnpm-lock.yaml' },
	{ manager: 'yarn', file: 'yarn.lock' },
	{ manager: 'bun', file: 'bun.lock' },
	{ manager: 'bun', file: 'bun.lockb' },
];

const unsupported = (): LockResult => ({ ok: false });
const PARSERS: Record<string, (text: string) => LockResult> = {
	'package-lock.json': parseNpmLock,
	'pnpm-lock.yaml': parsePnpmLock,
	'yarn.lock': parseYarnLock,
	'bun.lock': parseBunLock,
	'bun.lockb': unsupported,
};

export type DetectedLock = { manager: Manager; file: string };

const isFile = async (path: string) => (await stat(path).catch(() => null))?.isFile() === true;

// 폴더의 lock 파일을 고른다. 없으면 null
export async function detectLock(dir: string): Promise<DetectedLock | null> {
	const found: DetectedLock[] = [];
	for (const lock of LOCK_FILES) if (await isFile(join(dir, lock.file))) found.push(lock);
	if (found.length === 0) return null;
	const preferred = await packageManager(dir);
	return found.find((lock) => lock.manager === preferred) ?? found[0]!;
}

// package.json "packageManager": "pnpm@10.13.1" → pnpm. 없거나 읽지 못하면 null
async function packageManager(dir: string): Promise<string | null> {
	const text = await readLimited(join(dir, 'package.json'));
	const json = text === null ? undefined : safeJsonParse(text);
	const value = typeof json === 'object' && json !== null ? (json as Record<string, unknown>).packageManager : undefined;
	return typeof value === 'string' ? value.split('@')[0]! : null;
}

export const refKey = (ref: PackageRef): string => `${ref.name}@${ref.version ?? ''}`;

// missing: lock 파일이 없다, unreadable: 있는데 읽지 못했다(깨짐·크기 초과·지원하지 않는 형식). file은 고른 lock 파일 이름
export type LockRead = { status: 'ok'; file: string; packages: Required<PackageRef>[] } | { status: 'missing' } | { status: 'unreadable'; file: string };

// 폴더의 lock을 골라 이름·버전을 뽑는다(중복 제거). 아무것도 실행하지 않는다
export async function readLockFile(dir: string): Promise<LockRead> {
	const lock = await detectLock(dir);
	if (lock === null) return { status: 'missing' };
	const text = await readLimited(join(dir, lock.file));
	const parsed = text === null ? null : PARSERS[lock.file]!(text);
	if (!parsed?.ok) return { status: 'unreadable', file: lock.file };
	return { status: 'ok', file: lock.file, packages: [...new Map(parsed.packages.map((p) => [refKey(p), p])).values()] };
}
