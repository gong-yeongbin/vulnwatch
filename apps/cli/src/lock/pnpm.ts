import { safeYamlParse } from '../io/safe-read';
import type { PackageRef } from '../name';
import { isObject, pushRegistry, registryKey, splitSpec } from './entry';
import { addEdge, addPeer, addRoot, type Graph, newGraph } from './graph';
import type { LockResult } from './npm';

// pnpm-lock.yaml(lockfileVersion 6·7·9)에서 이름·버전을 뽑는다. 아무것도 실행하지 않는다(safeYamlParse).
// 의존 그래프도 읽는다(직접 의존은 importers, 간접 의존은 snapshots(v9)·packages(v6·v7)의 dependencies).
// packages의 키를 읽는다: v9 "name@1.0.0", v6 "/name@1.0.0(peer@2.0.0)". 피어 접미사 "(...)"는 버린다.
// 별칭은 키에 실제 이름이 있다. registry 버전이 아닌 항목(file:·link:·git)과 이름 규칙에 어긋난 항목은 뺀다
export function parsePnpmLock(text: string): LockResult {
	const lock = safeYamlParse(text);
	if (!isObject(lock) || typeof lock.lockfileVersion !== 'string' || !/^[679]\./.test(lock.lockfileVersion)) return { ok: false };
	if (lock.packages === undefined) return { ok: true, packages: [] };
	if (!isObject(lock.packages)) return { ok: false };

	const result: Required<PackageRef>[] = [];
	for (const key of Object.keys(lock.packages)) {
		const paren = key.indexOf('(');
		const spec = splitSpec((paren === -1 ? key : key.slice(0, paren)).replace(/^\//, ''));
		if (spec) pushRegistry(result, spec.name, spec.version);
	}
	return { ok: true, packages: result, graph: graphOf(lock) };
}

const DIRECT_FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies'];
const EDGE_FIELDS = ['dependencies', 'optionalDependencies'];

// 피어 접미사 "(...)"와 맨 앞 "/"를 버린 "이름@버전". 의존 값은 버전("1.0.0") 또는 별칭("실제이름@1.0.0")이고, link:·file:·git은 null
function keyOf(name: string, value: unknown): string | null {
	if (typeof value !== 'string') return null;
	const paren = value.indexOf('(');
	const plain = (paren === -1 ? value : value.slice(0, paren)).replace(/^\//, '');
	const spec = plain.includes('@') ? splitSpec(plain) : { name, version: plain };
	return spec && registryKey(spec.name, spec.version);
}

function graphOf(lock: Record<string, unknown>): Graph {
	const graph = newGraph();
	// v6의 단일 프로젝트는 importers 없이 맨 위에 직접 의존이 있다
	const importers = isObject(lock.importers) ? Object.values(lock.importers) : [lock];
	for (const importer of importers) {
		if (!isObject(importer)) continue;
		for (const field of DIRECT_FIELDS) {
			if (!isObject(importer[field])) continue;
			for (const [name, entry] of Object.entries(importer[field])) {
				const key = keyOf(name, isObject(entry) ? entry.version : entry);
				if (key) addRoot(graph, name, key);
			}
		}
	}
	const nodes = isObject(lock.snapshots) ? lock.snapshots : lock.packages;
	if (!isObject(nodes)) return graph;
	for (const [spec, node] of Object.entries(nodes)) {
		const from = fromKey(spec);
		if (!from || !isObject(node)) continue;
		// pnpm은 풀린 피어도 dependencies·optionalDependencies에 적는다. 선언된 피어는 따로 둔다(graph.ts viaOf)
		const peers = peerNames(lock, spec, node);
		for (const field of EDGE_FIELDS) {
			if (!isObject(node[field])) continue;
			for (const [name, value] of Object.entries(node[field])) {
				const to = keyOf(name, value);
				if (to) (peers.has(name) ? addPeer : addEdge)(graph, from, to);
			}
		}
	}
	return graph;
}

// 그 패키지가 선언한 피어 의존 이름. v9는 packages(피어 접미사 없는 키)에, v6·v7은 항목 자신에 있다
function peerNames(lock: Record<string, unknown>, spec: string, node: Record<string, unknown>): Set<string> {
	const paren = spec.indexOf('(');
	const declared = isObject(lock.snapshots) && isObject(lock.packages) ? lock.packages[paren === -1 ? spec : spec.slice(0, paren)] : node;
	return new Set(isObject(declared) && isObject(declared.peerDependencies) ? Object.keys(declared.peerDependencies) : []);
}

// snapshots·packages의 키("/이름@버전(피어)")를 "이름@버전"으로
function fromKey(key: string): string | null {
	const paren = key.indexOf('(');
	const spec = splitSpec((paren === -1 ? key : key.slice(0, paren)).replace(/^\//, ''));
	return spec && registryKey(spec.name, spec.version);
}
