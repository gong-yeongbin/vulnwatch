import { safeJsonParse } from '../io/safe-read';
import { isValidNpmName, type PackageRef } from '../name';

export type LockResult = { ok: true; packages: Required<PackageRef>[] } | { ok: false };

type Entry = { name?: unknown; version?: unknown; link?: unknown; dependencies?: unknown };
const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

// package-lock.json에서 설치된 패키지의 이름·버전을 뽑는다. 아무것도 실행하지 않는다.
// v2·v3은 packages("node_modules/a/node_modules/b" → b), v1은 중첩 dependencies를 읽는다.
// 읽지 못하면 { ok: false }(호출하는 쪽은 검사를 건너뛴다). 이름 규칙에 어긋난 항목은 뺀다
export function parseNpmLock(text: string): LockResult {
	const lock = safeJsonParse(text);
	if (!isObject(lock)) return { ok: false };

	const version = lock.lockfileVersion;
	if ((version === 2 || version === 3) && isObject(lock.packages)) return { ok: true, packages: fromPackages(lock.packages) };
	if (version === 1 && isObject(lock.dependencies)) return { ok: true, packages: fromDependencies(lock.dependencies) };
	return { ok: false };
}

const NODE_MODULES = 'node_modules/';

function fromPackages(packages: Record<string, unknown>): Required<PackageRef>[] {
	const result: Required<PackageRef>[] = [];
	for (const [path, entry] of Object.entries(packages)) {
		// ""는 루트, node_modules 밖의 경로는 워크스페이스 폴더다. link는 워크스페이스로 가는 심볼릭 링크
		const at = path.lastIndexOf(NODE_MODULES);
		if (at === -1 || !isObject(entry) || entry.link === true) continue;
		// npm 별칭(npm i foo@npm:bar)은 실제 패키지 이름이 name에 있다
		const name = typeof (entry as Entry).name === 'string' ? (entry.name as string) : path.slice(at + NODE_MODULES.length);
		pushValid(result, name, entry.version);
	}
	return result;
}

function fromDependencies(dependencies: Record<string, unknown>, result: Required<PackageRef>[] = []): Required<PackageRef>[] {
	for (const [name, entry] of Object.entries(dependencies)) {
		if (!isObject(entry)) continue;
		pushValid(result, name, entry.version);
		if (isObject(entry.dependencies)) fromDependencies(entry.dependencies, result);
	}
	return result;
}

function pushValid(result: Required<PackageRef>[], name: string, version: unknown): void {
	if (isValidNpmName(name) && typeof version === 'string' && version !== '') result.push({ name, version });
}
