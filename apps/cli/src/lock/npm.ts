import { safeJsonParse } from '../io/safe-read';
import { isValidNpmName, type PackageRef } from '../name';
import { addEdge, addPeer, addRoot, type Graph, newGraph } from './graph';
import { registryKey } from './entry';

export type LockResult = { ok: true; packages: Required<PackageRef>[]; graph?: Graph } | { ok: false };

type Entry = { name?: unknown; version?: unknown; link?: unknown; dependencies?: unknown };
const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

// package-lock.json에서 설치된 패키지의 이름·버전을 뽑는다. 아무것도 실행하지 않는다.
// v2·v3은 packages("node_modules/a/node_modules/b" → b)와 의존 그래프를, v1은 중첩 dependencies(그래프 없음)를 읽는다.
// 읽지 못하면 { ok: false }(호출하는 쪽은 검사를 건너뛴다). 이름 규칙에 어긋난 항목은 뺀다
export function parseNpmLock(text: string): LockResult {
	const lock = safeJsonParse(text);
	if (!isObject(lock)) return { ok: false };

	const version = lock.lockfileVersion;
	if ((version === 2 || version === 3) && isObject(lock.packages)) return { ok: true, packages: fromPackages(lock.packages), graph: graphOf(lock.packages) };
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

const DIRECT_FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
const EDGE_FIELDS = ['dependencies', 'optionalDependencies', 'peerDependencies'];

// 의존 그래프(v2·v3). 직접 의존은 루트("")와 워크스페이스 폴더(node_modules 밖의 경로) 항목의 의존에서, 간접 의존은 설치된 항목의 dependencies·optionalDependencies·peerDependencies에서 읽는다(피어는 따로 둔다. graph.ts viaOf).
// 의존 이름이 가리키는 설치 위치는 Node처럼 자기 node_modules에서 시작해 위쪽으로 올라가며 찾는다. 워크스페이스 링크는 따라가지 않는다(그 폴더가 따로 직접 의존을 가진다)
function graphOf(packages: Record<string, unknown>): Graph {
	const graph = newGraph();
	const keyAt = (path: string | null): string | null => {
		const entry = path === null ? undefined : packages[path];
		if (path === null || !isObject(entry) || entry.link === true || typeof entry.version !== 'string') return null;
		const name = typeof entry.name === 'string' ? entry.name : path.slice(path.lastIndexOf(NODE_MODULES) + NODE_MODULES.length);
		return registryKey(name, entry.version);
	};
	const resolve = (from: string, name: string): string | null => {
		for (let base = from; ; ) {
			const path = `${base === '' ? '' : `${base}/`}${NODE_MODULES}${name}`;
			if (Object.hasOwn(packages, path)) return path;
			if (base === '') return null;
			const up = base.lastIndexOf(`/${NODE_MODULES}`);
			base = up === -1 ? '' : base.slice(0, up);
		}
	};
	const dependenciesOf = (entry: Record<string, unknown>, fields: string[]) => fields.flatMap((field) => (isObject(entry[field]) ? Object.keys(entry[field]) : []));

	for (const [path, entry] of Object.entries(packages)) {
		if (!isObject(entry) || entry.link === true) continue;
		const installed = path.includes(NODE_MODULES);
		const from = installed ? keyAt(path) : null;
		if (installed && from === null) continue;
		for (const name of dependenciesOf(entry, installed ? EDGE_FIELDS : DIRECT_FIELDS)) {
			const to = keyAt(resolve(path, name));
			if (to === null) continue;
			if (from === null) addRoot(graph, name, to);
			else (isObject(entry.peerDependencies) && Object.hasOwn(entry.peerDependencies, name) ? addPeer : addEdge)(graph, from, to);
		}
	}
	return graph;
}
