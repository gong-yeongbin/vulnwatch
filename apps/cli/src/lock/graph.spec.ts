import type { Finding } from '../api/client';
import { addEdge, addRoot, newGraph, viaOf, withVia } from './graph';

describe('viaOf', () => {
	it('직접 의존마다 닿는 패키지에 그 이름을 달고, 직접 의존 자신은 뺀다', () => {
		const graph = newGraph();
		addRoot(graph, 'a', 'a@1.0.0');
		addRoot(graph, 'b', 'b@1.0.0');
		addRoot(graph, 'c', 'c@1.0.0');
		addEdge(graph, 'a@1.0.0', 'x@1.0.0');
		addEdge(graph, 'b@1.0.0', 'x@1.0.0');
		addEdge(graph, 'x@1.0.0', 'y@1.0.0');
		addEdge(graph, 'a@1.0.0', 'c@1.0.0');
		const via = viaOf(graph);
		expect(via.get('x@1.0.0')).toEqual(['a', 'b']);
		expect(via.get('y@1.0.0')).toEqual(['a', 'b']);
		expect(via.has('a@1.0.0')).toBe(false);
		expect(via.has('c@1.0.0')).toBe(false);
	});

	it('순환·같은 이름이 여러 워크스페이스에 있어도 한 번만 달고 끝난다', () => {
		const graph = newGraph();
		addRoot(graph, 'a', 'a@1.0.0');
		addRoot(graph, 'a', 'a@1.0.0');
		addEdge(graph, 'a@1.0.0', 'x@1.0.0');
		addEdge(graph, 'x@1.0.0', 'y@1.0.0');
		addEdge(graph, 'y@1.0.0', 'x@1.0.0');
		addEdge(graph, 'y@1.0.0', 'a@1.0.0');
		expect(viaOf(graph)).toEqual(
			new Map([
				['x@1.0.0', ['a']],
				['y@1.0.0', ['a']],
			]),
		);
	});

	it('직접 의존이 없으면 빈 맵', () => {
		expect(viaOf(newGraph())).toEqual(new Map());
	});
});

describe('withVia', () => {
	const finding = (extra: Partial<Finding> = {}): Finding => ({ verdict: 'vulnerable', package: 'x', version: '1.0.0', id: 'GHSA-1', severity: 'HIGH', fixed: '1.0.1', ...extra });

	it('이름@버전으로 찾아 달고, 없으면 이전 값을 지운다. 원본은 바꾸지 않는다', () => {
		const old = finding({ via: ['old'] });
		const result = withVia([finding(), finding({ package: 'z' }), old, finding({ package: 'n', version: null })], new Map([['x@1.0.0', ['a']]]));
		expect(result.map((f) => f.via)).toEqual([['a'], undefined, ['a'], undefined]);
		expect(old.via).toEqual(['old']);
		expect('via' in result[1]!).toBe(false);
	});
});
