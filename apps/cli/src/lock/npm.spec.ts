import * as childProcess from 'node:child_process';
import { readFixture } from '../../test/fixtures';
import { viaOf } from './graph';
import { parseNpmLock } from './npm';

// 파서가 아무것도 실행하지 않는지 본다
vi.mock('node:child_process', () => ({ spawn: vi.fn(), spawnSync: vi.fn(), exec: vi.fn(), execSync: vi.fn(), execFile: vi.fn(), execFileSync: vi.fn(), fork: vi.fn() }));

const lock = (version: 1 | 2 | 3) => readFixture('lock', `v${version}.json`);
const keyOf = (p: { name: string; version: string }) => `${p.name}@${p.version}`;

describe('parseNpmLock', () => {
	afterAll(() => {
		for (const fn of Object.values(childProcess)) if (vi.isMockFunction(fn)) expect(fn).not.toHaveBeenCalled();
	});

	it('실제 npm lock(v3): 루트를 뺀 항목 수만큼 나오고, 중첩 경로는 마지막 이름으로 (T52)', () => {
		const raw = JSON.parse(lock(3)) as { packages: Record<string, unknown> };
		const result = parseNpmLock(lock(3));

		if (!result.ok) throw new Error('파싱 실패');
		expect(result.packages).toHaveLength(Object.keys(raw.packages).filter((path) => path !== '').length);
		expect(result.packages).toContainEqual({ name: 'lodash', version: '4.17.20' });
		expect(result.packages).toContainEqual({ name: '@types/node', version: '20.11.0' });
		// node_modules/send/node_modules/ms
		expect(result.packages.filter((p) => p.name === 'ms').map((p) => p.version).sort()).toEqual(['2.0.0', '2.1.3']);
	});

	it('lockfileVersion 1·2·3에서 같은 의존성 집합 (T53)', () => {
		const sets = ([1, 2, 3] as const).map((v) => {
			const result = parseNpmLock(lock(v));
			if (!result.ok) throw new Error(`v${v} 파싱 실패`);
			return [...new Set(result.packages.map(keyOf))].sort();
		});
		expect(sets[0]).toEqual(sets[2]);
		expect(sets[1]).toEqual(sets[2]);
		expect(sets[2]!.length).toBeGreaterThan(50);
	});

	it('이름 규칙에 어긋난 항목·워크스페이스·링크·버전 없는 항목은 빼고, 별칭은 실제 이름으로 (T53)', () => {
		const text = JSON.stringify({
			lockfileVersion: 3,
			packages: {
				'': { name: 'root' },
				'packages/app': { version: '1.0.0' },
				'node_modules/app': { link: true, resolved: 'packages/app' },
				'node_modules/_bad': { version: '1.0.0' },
				'node_modules/no-version': {},
				'node_modules/alias': { name: 'real-pkg', version: '2.0.0' },
				'node_modules/ok': { version: '1.0.0' },
				'node_modules/broken': 'x',
			},
		});
		expect(parseNpmLock(text)).toMatchObject({
			ok: true,
			packages: [
				{ name: 'real-pkg', version: '2.0.0' },
				{ name: 'ok', version: '1.0.0' },
			],
		});

		const v1 = JSON.stringify({ lockfileVersion: 1, dependencies: { _bad: { version: '1.0.0' }, ok: { version: '1.0.0', dependencies: { inner: { version: '2.0.0' } } }, x: 1 } });
		expect(parseNpmLock(v1)).toEqual({ ok: true, packages: [{ name: 'ok', version: '1.0.0' }, { name: 'inner', version: '2.0.0' }] });
	});

	it('깨진 JSON·지원하지 않는 버전·빈 파일·위험 키는 예외 없이 "파싱 불가" (T54)', () => {
		for (const text of ['{', '', '[]', 'null', JSON.stringify({ lockfileVersion: 4, packages: {} }), JSON.stringify({ lockfileVersion: 3 }), JSON.stringify({ lockfileVersion: 1 })]) {
			expect(parseNpmLock(text)).toEqual({ ok: false });
		}
		expect(parseNpmLock('{"lockfileVersion": 3, "packages": {"node_modules/__proto__": {"version": "1.0.0"}, "__proto__": {"x": 1}}}')).toMatchObject({ ok: true, packages: [] });
	});
});

describe('parseNpmLock 의존 그래프', () => {
	const graphOf = (text: string) => {
		const result = parseNpmLock(text);
		if (!result.ok || !result.graph) throw new Error('그래프 없음');
		return result.graph;
	};

	it('실제 npm lock(v3): 직접 의존(별칭은 package.json 이름)과 간접 의존의 경유 직접 의존', () => {
		const graph = graphOf(readFixture('projects', 'npm', 'package-lock.json.txt'));
		const via = viaOf(graph);
		expect([...graph.roots.values()].map((r) => `${r.label}>${r.key}`)).toContain('lodash-alias>lodash@4.17.21');
		expect(via.get('ms@2.0.0')).toEqual(['express']);
		expect(via.get('ms@2.1.3')).toEqual(['express']);
		expect(via.has('lodash@4.17.20')).toBe(false);
	});

	it('v2도 읽고, v1은 그래프가 없다', () => {
		expect(viaOf(graphOf(lock(2))).get('ms@2.0.0')).toEqual(['express']);
		expect(parseNpmLock(lock(1))).toMatchObject({ ok: true });
		expect(parseNpmLock(lock(1))).not.toHaveProperty('graph');
	});

	it('워크스페이스·중첩 설치: 자기 node_modules에서 위로 올라가며 찾고, 링크는 따라가지 않는다', () => {
		const text = JSON.stringify({
			lockfileVersion: 3,
			packages: {
				'': { workspaces: ['apps/*'], devDependencies: { tool: '1.0.0' } },
				'apps/web': { dependencies: { 'app-lib': '2.0.0', shared: '*', missing: '1.0.0' } },
				'apps/web/node_modules/local': { version: '5.0.0' },
				'node_modules/shared': { resolved: 'apps/shared', link: true },
				'node_modules/tool': { version: '1.0.0', dependencies: { deep: '1.0.0' } },
				'node_modules/app-lib': { version: '2.0.0', dependencies: { deep: '^1' }, optionalDependencies: { opt: '1.0.0' }, peerDependencies: { 'peer-x': '*' } },
				'node_modules/deep': { version: '1.0.0', dependencies: { nested: '1.0.0' } },
				'node_modules/deep/node_modules/nested': { version: '1.0.0', dependencies: { deep: '1.0.0', up: '1.0.0', gone: '1.0.0' } },
				'node_modules/up': { version: '9.0.0' },
				'node_modules/opt': { version: '1.0.0', name: 'real-opt' },
				'node_modules/peer-x': { version: '3.0.0' },
				'node_modules/broken': 'nope',
			},
		});
		const via = viaOf(graphOf(text));
		expect(via.get('deep@1.0.0')).toEqual(['app-lib', 'tool']);
		expect(via.get('nested@1.0.0')).toEqual(['app-lib', 'tool']);
		expect(via.get('up@9.0.0')).toEqual(['app-lib', 'tool']);
		expect(via.get('real-opt@1.0.0')).toEqual(['app-lib']);
		// 다른 경로로 닿지 않는 피어(peer-x)만 선언한 쪽을 단다
		expect(via.get('peer-x@3.0.0')).toEqual(['app-lib']);
		expect([...via.keys()].some((key) => key.startsWith('shared') || key.startsWith('local'))).toBe(false);
	});
});
