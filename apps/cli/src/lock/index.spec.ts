import { cp, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fixturePath, PROJECTS } from '../../test/fixtures';
import { MAX_LOCK_BYTES } from '../io/safe-read';
import { detectLock, readLockFile } from '.';

let dir: string;
beforeEach(async () => {
	dir = await mkdtemp(join(tmpdir(), 'vulnwatch-lock-'));
});
afterEach(() => rm(dir, { recursive: true, force: true }));

// 샘플 프로젝트를 임시 폴더에 원래 파일 이름으로 복사한다
const copyProject = async (project: keyof typeof PROJECTS) => {
	await cp(fixturePath('projects', project, 'package.json.txt'), join(dir, 'package.json'));
	await cp(fixturePath('projects', project, `${PROJECTS[project]}.txt`), join(dir, PROJECTS[project]));
};
const touch = (file: string, text = '') => writeFile(join(dir, file), text);

describe('detectLock (T129)', () => {
	it.each([
		['npm', 'npm', 'package-lock.json'],
		['pnpm', 'pnpm', 'pnpm-lock.yaml'],
		['yarn-classic', 'yarn', 'yarn.lock'],
		['yarn-berry', 'yarn', 'yarn.lock'],
		['bun', 'bun', 'bun.lock'],
	] as const)('%s 샘플은 %s 파서(%s)를 고른다', async (project, manager, file) => {
		await copyProject(project);
		expect(await detectLock(dir)).toEqual({ manager, file });
	});

	it('lock이 없으면 null, bun.lockb만 있으면 bun.lockb를 고른다', async () => {
		expect(await detectLock(dir)).toBeNull();
		await touch('bun.lockb');
		expect(await detectLock(dir)).toEqual({ manager: 'bun', file: 'bun.lockb' });
	});

	it('여럿이면 packageManager의 lock, 없거나 그 lock이 없으면 npm → pnpm → yarn → bun 순서', async () => {
		await touch('bun.lock');
		await touch('yarn.lock');
		await touch('pnpm-lock.yaml');
		expect((await detectLock(dir))?.file).toBe('pnpm-lock.yaml');

		await touch('package.json', JSON.stringify({ packageManager: 'yarn@4.9.2' }));
		expect((await detectLock(dir))?.file).toBe('yarn.lock');
		await touch('package.json', JSON.stringify({ packageManager: 'bun@1.2.0' }));
		expect((await detectLock(dir))?.file).toBe('bun.lock');
		// 가리키는 매니저의 lock이 없으면 순서대로
		await touch('package.json', JSON.stringify({ packageManager: 'npm@11.0.0' }));
		expect((await detectLock(dir))?.file).toBe('pnpm-lock.yaml');
		// 깨진 package.json·문자열이 아닌 값은 무시
		await touch('package.json', '{');
		expect((await detectLock(dir))?.file).toBe('pnpm-lock.yaml');
		await touch('package.json', JSON.stringify({ packageManager: 1 }));
		expect((await detectLock(dir))?.file).toBe('pnpm-lock.yaml');
	});

	it('같은 이름의 폴더는 lock으로 보지 않는다', async () => {
		await cp(fixturePath('projects', 'npm'), join(dir, 'package-lock.json'), { recursive: true });
		expect(await detectLock(dir)).toBeNull();
	});
});

describe('readLockFile (T129)', () => {
	it('없으면 missing, 읽지 못하면 고른 파일 이름과 unreadable', async () => {
		expect(await readLockFile(dir)).toEqual({ status: 'missing' });
		await touch('package-lock.json', '{');
		expect(await readLockFile(dir)).toEqual({ status: 'unreadable', file: 'package-lock.json' });
		await touch('package-lock.json', Buffer.alloc(MAX_LOCK_BYTES + 1, 0x20).toString());
		expect(await readLockFile(dir)).toEqual({ status: 'unreadable', file: 'package-lock.json' });
	});

	it('bun.lockb(바이너리)는 지원하지 않아 unreadable', async () => {
		await touch('bun.lockb', 'binary');
		expect(await readLockFile(dir)).toEqual({ status: 'unreadable', file: 'bun.lockb' });
	});

	it('npm 샘플: 이름·버전을 중복 없이 낸다', async () => {
		await copyProject('npm');
		const result = await readLockFile(dir);
		if (result.status !== 'ok') throw new Error('읽기 실패');
		expect(result.file).toBe('package-lock.json');
		const keys = result.packages.map((p) => `${p.name}@${p.version}`);
		expect(new Set(keys).size).toBe(keys.length);
		expect(keys).toEqual(expect.arrayContaining(['lodash@4.17.20', 'lodash@4.17.21', '@types/node@20.11.0', 'ms@2.1.3']));
	});
});

describe('매니저별로 같은 결과 (T134)', () => {
	it('다섯 샘플에서 같은 이름·버전 집합이 나온다', async () => {
		const sets: Record<string, string[]> = {};
		for (const project of Object.keys(PROJECTS) as (keyof typeof PROJECTS)[]) {
			await rm(dir, { recursive: true, force: true });
			dir = await mkdtemp(join(tmpdir(), 'vulnwatch-lock-'));
			await copyProject(project);
			const result = await readLockFile(dir);
			if (result.status !== 'ok') throw new Error(`${project} 읽기 실패`);
			sets[project] = result.packages.map((p) => `${p.name}@${p.version}`).sort();
		}
		expect(sets.npm!.length).toBeGreaterThan(60);
		for (const project of Object.keys(PROJECTS)) expect(sets[project], project).toEqual(sets.npm);
	});
});
