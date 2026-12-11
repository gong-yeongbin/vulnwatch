import * as childProcess from 'node:child_process';
import { readFixture } from '../../test/fixtures';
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
			'  /Bad@1.0.0:',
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
