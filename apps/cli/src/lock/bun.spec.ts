import * as childProcess from 'node:child_process';
import { readFixture } from '../../test/fixtures';
import { parseBunLock } from './bun';

// 파서가 아무것도 실행하지 않는지 본다
vi.mock('node:child_process', () => ({ spawn: vi.fn(), spawnSync: vi.fn(), exec: vi.fn(), execSync: vi.fn(), execFile: vi.fn(), execFileSync: vi.fn(), fork: vi.fn() }));

const keys = (text: string) => {
	const result = parseBunLock(text);
	if (!result.ok) throw new Error('파싱 실패');
	return result.packages.map((p) => `${p.name}@${p.version}`);
};

describe('parseBunLock', () => {
	afterAll(() => {
		for (const fn of Object.values(childProcess)) if (vi.isMockFunction(fn)) expect(fn).not.toHaveBeenCalled();
	});

	it('실제 bun.lock: 끝 쉼표 형식, 별칭은 실제 이름, 중첩("send/ms")·스코프 이름 (T133)', () => {
		const result = keys(readFixture('projects', 'bun', 'bun.lock.txt'));
		expect(result).toEqual(expect.arrayContaining(['lodash@4.17.20', 'lodash@4.17.21', '@types/node@20.11.0', 'ms@2.0.0', 'ms@2.1.3', 'use-sync-external-store@1.2.0']));
		expect(result.some((key) => key.startsWith('lodash-alias'))).toBe(false);
	});

	it('workspace·file·git·버전 없는 항목·이름 규칙 위반은 빼고, 문자열 안의 쉼표·따옴표는 그대로 둔다 (T133)', () => {
		const text = `{
  "lockfileVersion": 1,
  "workspaces": { "": { "name": "app", "dependencies": { "a": "^1.0.0", }, }, },
  "packages": {
    "a": ["a@1.0.0", "", { "bin": { "x": "x,]" } }, "sha512-\\"q,}"],
    "@scope/b": ["@scope/b@2.0.0-rc.1", "", {}, "sha512-x"],
    "pkg": ["pkg@workspace:packages/pkg"],
    "c": ["c@file:../c", {}],
    "d": ["d@github:owner/d#abc", {}, "owner-d-abc"],
    "e": [],
    "f": "f@1.0.0",
    "Bad": ["Bad@1.0.0", "", {}, "x"],
  },
}`;
		expect(keys(text)).toEqual(['a@1.0.0', '@scope/b@2.0.0-rc.1']);
	});

	it('bun.lockb(바이너리)·깨진 JSON·형식이 다른 입력은 파싱 불가 (T133)', () => {
		expect(parseBunLock('\u0000\u0001bun-lockfile-format-v0\n\u0002')).toEqual({ ok: false });
		expect(parseBunLock('{')).toEqual({ ok: false });
		expect(parseBunLock('{"lockfileVersion": "1", "packages": {}}')).toEqual({ ok: false });
		expect(parseBunLock('{"lockfileVersion": 1, "packages": []}')).toEqual({ ok: false });
		expect(parseBunLock('{"lockfileVersion": 1, "packages": {"__proto__": ["x@1.0.0"]}}')).toEqual({ ok: true, packages: [] });
	});
});
