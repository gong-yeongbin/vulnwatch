import { type Finding, isRuntimeFinding } from '../api/client';

// 의존 그래프. roots: package.json에 직접 적은 의존(label: package.json에 적은 이름, key: 설치된 "이름@버전"),
// edges: "이름@버전" → 그 패키지가 쓰는 "이름@버전", peers: 그 패키지가 선언한 피어 의존이 풀린 "이름@버전".
// 워크스페이스 앱마다 직접 의존이 따로 있어 lock 안의 워크스페이스 정보에서 읽는다
export type Graph = { roots: Map<string, { label: string; key: string }>; edges: Map<string, Set<string>>; peers: Map<string, Set<string>> };

// "이름@버전" → 그 패키지를 끌고 오는 직접 의존 이름(정렬). 직접 의존 자신은 없다
export type Via = Map<string, string[]>;

export const newGraph = (): Graph => ({ roots: new Map(), edges: new Map(), peers: new Map() });

export function addRoot(graph: Graph, label: string, key: string): void {
	graph.roots.set(`${label}\0${key}`, { label, key });
}

const link = (map: Map<string, Set<string>>, from: string, to: string): void => {
	const targets = map.get(from);
	if (targets) targets.add(to);
	else map.set(from, new Set([to]));
};

export const addEdge = (graph: Graph, from: string, to: string): void => link(graph.edges, from, to);
export const addPeer = (graph: Graph, from: string, to: string): void => link(graph.peers, from, to);

// 직접 의존마다 next를 따라 닿는 패키지에 그 직접 의존의 이름을 단다(직접 의존 자신은 뺀다)
function reach(graph: Graph, next: (key: string) => Iterable<string>): Map<string, Set<string>> {
	const direct = new Set([...graph.roots.values()].map((root) => root.key));
	const labels = new Map<string, Set<string>>();
	for (const { label, key } of graph.roots.values()) {
		const seen = new Set([key]);
		const queue = [key];
		for (let i = 0; i < queue.length; i++) {
			for (const to of next(queue[i]!)) {
				if (seen.has(to)) continue;
				seen.add(to);
				queue.push(to);
				if (direct.has(to)) continue;
				const names = labels.get(to);
				if (names) names.add(label);
				else labels.set(to, new Set([label]));
			}
		}
	}
	return labels;
}

// 피어는 쓰는 쪽이 정한 것이라 끌고 온 쪽이 아니다. 그래서 먼저 피어를 빼고 따라가고,
// 그래도 닿지 않는 패키지(자동 설치된 피어 등)만 피어를 따라가 설치된 까닭이 되는 직접 의존을 단다
export function viaOf(graph: Graph): Via {
	const labels = reach(graph, (key) => graph.edges.get(key) ?? []);
	const withPeers = reach(graph, (key) => [...(graph.edges.get(key) ?? []), ...(graph.peers.get(key) ?? [])]);
	for (const [key, names] of withPeers) if (!labels.has(key)) labels.set(key, names);
	return new Map([...labels].map(([key, names]) => [key, [...names].sort()]));
}

// 결과마다 경유하는 직접 의존을 단다(없으면 뺀다). 서버에는 보내지 않고 로컬 캐시·화면에만 쓴다.
// Node.js 런타임 결과는 lock의 패키지가 아니므로 달지 않는다(npm node 패키지와 이름·버전이 같아도)
export function withVia(findings: Finding[], via: Via): Finding[] {
	return findings.map((finding) => {
		const names = isRuntimeFinding(finding) ? undefined : via.get(`${finding.package}@${finding.version ?? ''}`);
		const copy = { ...finding };
		delete copy.via;
		if (names) copy.via = names;
		return copy;
	});
}
