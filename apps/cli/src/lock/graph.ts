import type { Finding } from '../api/client';

// 의존 그래프. roots: package.json에 직접 적은 의존(label: package.json에 적은 이름, key: 설치된 "이름@버전"),
// edges: "이름@버전" → 그 패키지가 쓰는 "이름@버전". 워크스페이스 앱마다 직접 의존이 따로 있어 lock 안의 워크스페이스 정보에서 읽는다
export type Graph = { roots: Map<string, { label: string; key: string }>; edges: Map<string, Set<string>> };

// "이름@버전" → 그 패키지를 끌고 오는 직접 의존 이름(정렬). 직접 의존 자신은 없다
export type Via = Map<string, string[]>;

export const newGraph = (): Graph => ({ roots: new Map(), edges: new Map() });

export function addRoot(graph: Graph, label: string, key: string): void {
	graph.roots.set(`${label}\0${key}`, { label, key });
}

export function addEdge(graph: Graph, from: string, to: string): void {
	const targets = graph.edges.get(from);
	if (targets) targets.add(to);
	else graph.edges.set(from, new Set([to]));
}

// 직접 의존마다 닿는 패키지를 따라가 그 직접 의존의 이름을 단다
export function viaOf(graph: Graph): Via {
	const direct = new Set([...graph.roots.values()].map((root) => root.key));
	const labels = new Map<string, Set<string>>();
	for (const { label, key } of graph.roots.values()) {
		const seen = new Set([key]);
		const queue = [key];
		for (let i = 0; i < queue.length; i++) {
			for (const next of graph.edges.get(queue[i]!) ?? []) {
				if (seen.has(next)) continue;
				seen.add(next);
				queue.push(next);
				if (direct.has(next)) continue;
				const names = labels.get(next);
				if (names) names.add(label);
				else labels.set(next, new Set([label]));
			}
		}
	}
	return new Map([...labels].map(([key, names]) => [key, [...names].sort()]));
}

// 결과마다 경유하는 직접 의존을 단다(없으면 뺀다). 서버에는 보내지 않고 로컬 캐시·화면에만 쓴다
export function withVia(findings: Finding[], via: Via): Finding[] {
	return findings.map((finding) => {
		const names = via.get(`${finding.package}@${finding.version ?? ''}`);
		const copy = { ...finding };
		delete copy.via;
		if (names) copy.via = names;
		return copy;
	});
}
