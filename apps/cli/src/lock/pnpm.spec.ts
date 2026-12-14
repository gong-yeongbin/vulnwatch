import * as childProcess from 'node:child_process';
import { readFixture } from '../../test/fixtures';
import { viaOf } from './graph';
import { parsePnpmLock } from './pnpm';

// 파서가 아무것도 실행하지 않는지 본다
vi.mock('node:child_process', () => ({ spawn: vi.fn(), spawnSync: vi.fn(), exec: vi.fn(), execSync: vi.fn(), execFile: vi.fn(), execFileSync: vi.fn(), fork: vi.fn() }));

const keys = (text: string) => {
	const result = parsePnpmLock(text);
	if (!result.ok) throw new Error('파싱 실패');
	return result.packages.map((p) => `${p.name}@${p.version}`);
};

describe('parsePnpmLock', () => {
	afterAll(() => {
		for (const fn of Object.values(childProcess)) if (vi.isMockFunction(fn)) expect(fn).not.toHaveBeenCalled();
	});

	it('실제 pnpm lock(v9): 피어 접미사 없이 이름·버전, 스코프 이름과 별칭의 실제 이름 (T130)', () => {
		const result = keys(readFixture('projects', 'pnpm', 'pnpm-lock.yaml.txt'));
		expect(result).toEqual(expect.arrayContaining(['use-sync-external-store@1.2.0', '@types/node@20.11.0', 'lodash@4.17.20', 'lodash@4.17.21', 'ms@2.0.0', 'ms@2.1.3']));
		expect(result.some((key) => key.includes('('))).toBe(false);
		expect(new Set(result).size).toBe(result.length);
	});

	it('v6 키("/이름@버전(피어)"), 패키지 없는 lock, registry가 아닌 버전·이름 규칙 위반은 뺀다 (T130)', () => {
		const v6 = [
			"lockfileVersion: '6.0'",
			'packages:',
			'  /@scope/a@1.0.0(react@18.2.0)(b@2.0.0):',
			'    resolution: {integrity: x}',
			'  /b@2.0.0:',
			'    resolution: {integrity: x}',
			'  c@file:../c:',
			'    resolution: {directory: ../c}',
			'  /_bad@1.0.0:',
			'    resolution: {integrity: x}',
			'  /d@1.10.0-beta.1:',
			'    resolution: {integrity: x}',
		].join('\n');
		expect(keys(v6)).toEqual(['@scope/a@1.0.0', 'b@2.0.0', 'd@1.10.0-beta.1']);
		expect(keys("lockfileVersion: '9.0'\nimporters: {}\n")).toEqual([]);
	});

	it('지원하지 않는 버전·형식은 파싱 불가', () => {
		expect(parsePnpmLock('lockfileVersion: 5.4\npackages: {}')).toEqual({ ok: false });
		expect(parsePnpmLock("lockfileVersion: '9.0'\npackages: [a]")).toEqual({ ok: false });
		expect(parsePnpmLock('- a\n- b')).toEqual({ ok: false });
		expect(parsePnpmLock('a: [')).toEqual({ ok: false });
	});

	it('커스텀 태그는 실행하지 않고, 별칭 폭발은 파싱 불가, __proto__는 버린다 (T131)', () => {
		const tagged = ["lockfileVersion: '9.0'", 'x: !!js/function "function () { require(\'child_process\').execSync(\'id\') }"', 'packages:', '  a@1.0.0: {}'].join('\n');
		expect(keys(tagged)).toEqual(['a@1.0.0']);

		const laughs = ["lockfileVersion: '9.0'", 'a: &a [x, x, x, x, x, x, x, x, x]'];
		for (const name of 'bcdefghij') laughs.push(`${name}: &${name} [${Array(9).fill(`*${String.fromCharCode(name.charCodeAt(0) - 1)}`).join(', ')}]`);
		expect(parsePnpmLock(laughs.join('\n'))).toEqual({ ok: false });

		const proto = ["lockfileVersion: '9.0'", 'packages:', '  __proto__:', '    polluted: yes', '  a@1.0.0: {}'].join('\n');
		expect(keys(proto)).toEqual(['a@1.0.0']);
		expect(({} as Record<string, unknown>).polluted).toBeUndefined();
	});
});

describe('parsePnpmLock 의존 그래프', () => {
	const viaOfText = (text: string) => {
		const result = parsePnpmLock(text);
		if (!result.ok || !result.graph) throw new Error('그래프 없음');
		return viaOf(result.graph);
	};

	it('실제 pnpm lock(v9): 직접 의존(별칭은 package.json 이름)과 간접 의존의 경유 직접 의존', () => {
		const result = parsePnpmLock(readFixture('projects', 'pnpm', 'pnpm-lock.yaml.txt'));
		if (!result.ok || !result.graph) throw new Error('그래프 없음');
		expect([...result.graph.roots.values()].map((r) => `${r.label}>${r.key}`)).toEqual(
			expect.arrayContaining(['express>express@4.21.2', 'lodash-alias>lodash@4.17.21', 'use-sync-external-store>use-sync-external-store@1.2.0']),
		);
		const via = viaOf(result.graph);
		expect(via.get('ms@2.0.0')).toEqual(['express']);
		expect(via.has('lodash@4.17.20')).toBe(false);
		expect(via.has('express@4.21.2')).toBe(false);
	});

	it('워크스페이스: importers마다 직접 의존이고 link:는 따라가지 않는다. 피어 접미사·별칭·v6 키도 읽는다', () => {
		const text = [
			"lockfileVersion: '9.0'",
			'importers:',
			'  .:',
			'    devDependencies:',
			'      tool:',
			'        specifier: 1.0.0',
			'        version: 1.0.0',
			'  apps/web:',
			'    dependencies:',
			'      app-lib:',
			'        specifier: 2.0.0',
			'        version: 2.0.0(react@18.2.0)',
			'      shared:',
			'        specifier: workspace:*',
			'        version: link:../shared',
			'      alias:',
			'        specifier: npm:real@3.0.0',
			'        version: real@3.0.0',
			'packages:',
			'  app-lib@2.0.0:',
			'    peerDependencies:',
			'      react: ^18',
			'      other-peer: ^5',
			'snapshots:',
			'  tool@1.0.0:',
			'    dependencies:',
			'      deep: 1.0.0',
			'      other-peer: 5.0.0',
			'  app-lib@2.0.0(react@18.2.0):',
			'    dependencies:',
			'      deep: 1.0.0',
			'      react: 18.2.0',
			'      other-peer: 5.0.0',
			'    optionalDependencies:',
			'      opt: 1.0.0',
			'      prisma: 7.0.0',
			'  real@3.0.0:',
			'    dependencies:',
			'      bad: file:../bad',
			'      other: npm-alias@4.0.0',
		].join('\n');
		const via = viaOfText(text);
		expect(via.get('deep@1.0.0')).toEqual(['app-lib', 'tool']);
		// 풀린 피어(react)는 다른 경로로 닿지 않을 때만 설치된 까닭으로 단다
		expect(via.get('react@18.2.0')).toEqual(['app-lib']);
		expect(via.get('opt@1.0.0')).toEqual(['app-lib']);
		expect(via.get('prisma@7.0.0')).toEqual(['app-lib']);
		// tool이 직접 쓰는 other-peer는 app-lib의 피어로도 풀렸지만 tool만 단다
		expect(via.get('other-peer@5.0.0')).toEqual(['tool']);
		expect(via.get('npm-alias@4.0.0')).toEqual(['alias']);
		expect([...via.keys()].some((key) => key.includes('shared') || key.includes('bad'))).toBe(false);
	});

	it('v6: importers 없이 맨 위의 직접 의존과 packages의 dependencies("/이름@버전")', () => {
		const text = [
			"lockfileVersion: '6.0'",
			'dependencies:',
			'  a:',
			'    specifier: ^1.0.0',
			'    version: 1.0.0',
			'packages:',
			'  /a@1.0.0:',
			'    resolution: {integrity: x}',
			'    dependencies:',
			'      b: /b@2.0.0',
			'      c: 3.0.0',
			'      d: 4.0.0',
			'    peerDependencies:',
			'      d: ^4',
			'  /b@2.0.0:',
			'    resolution: {integrity: x}',
		].join('\n');
		expect(viaOfText(text)).toEqual(
			new Map([
				['b@2.0.0', ['a']],
				['c@3.0.0', ['a']],
				// 선언된 피어(d)는 다른 경로로 닿지 않아 피어로 단다
				['d@4.0.0', ['a']],
			]),
		);
	});

	it('형식이 이상한 항목(문자열이 아닌 값·객체가 아닌 노드)은 건너뛴다', () => {
		const text = ["lockfileVersion: '9.0'", 'packages: {}', 'importers:', '  .: nope', '  apps/x:', '    dependencies:', '      a: 1.0.0', '      b:', '        specifier: 1', 'snapshots:', '  a@1.0.0: nope', '  b@1.0.0:', '    dependencies: nope'].join('\n');
		expect(viaOfText(text)).toEqual(new Map());
		expect(viaOfText("lockfileVersion: '9.0'\npackages: {}\nimporters: {}\n")).toEqual(new Map());
	});
});
