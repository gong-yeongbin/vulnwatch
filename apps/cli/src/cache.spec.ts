import { chmod, mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { cachePath, emptyCache, loadCache, saveCache } from './cache';

describe('로컬 캐시 (T154)', () => {
	let root: string;
	let home: string;
	let project: string;
	const REMOTE = 'github.com/owner/secret-repo';

	beforeEach(async () => {
		root = await mkdtemp(join(tmpdir(), 'vulnwatch-cli-cache-'));
		home = join(root, 'home');
		project = join(root, 'project-secret-dir');
		await mkdir(join(project, '.git'), { recursive: true });
		await writeFile(join(project, '.git', 'config'), `[remote "origin"]\n\turl = https://${REMOTE}.git\n`);
	});
	afterEach(() => rm(root, { recursive: true, force: true }));

	const cache = () => ({ checked: new Set(['lodash@4.17.20', 'a@^1.0.0']), shown: new Set(['k']), scannedAt: 1234, findings: [{ verdict: 'vulnerable' as const, package: 'lodash', version: '4.17.20', id: 'GHSA-1', severity: null, fixed: null }] });

	async function expectPrivate(path: string) {
		expect((await stat(path)).mode & 0o777).toBe(0o600);
		expect((await stat(join(path, '..'))).mode & 0o777).toBe(0o700);
		const text = await readFile(path, 'utf8');
		expect(path).not.toContain('project-secret-dir');
		expect(text).not.toContain('project-secret-dir');
		expect(text).not.toContain('secret-repo');
	}

	it('XDG_CACHE_HOME이 있으면 그 아래 vulnwatch/<해시>.json에 600으로 쓰고 다시 읽는다', async () => {
		const xdg = join(root, 'xdg');
		const path = await cachePath(project, { XDG_CACHE_HOME: xdg }, home);
		expect(path).toMatch(new RegExp(`^${xdg}/vulnwatch/[0-9a-f]{64}\\.json$`));

		await saveCache(path, cache());

		await expectPrivate(path);
		expect(await loadCache(path)).toEqual(cache());
	});

	it('XDG_CACHE_HOME이 없으면 홈/.cache/vulnwatch에 쓴다', async () => {
		const path = await cachePath(project, {}, home);
		expect(path).toMatch(new RegExp(`^${home}/\\.cache/vulnwatch/[0-9a-f]{64}\\.json$`));

		await saveCache(path, cache());

		await expectPrivate(path);
		expect((await readdir(join(home, '.cache', 'vulnwatch'))).filter((f) => f.endsWith('.tmp'))).toEqual([]);
	});

	it.each(['{', '[]', '{"__proto__":{}}', '{"checked":[1],"reported":[]}', '{"checked":[],"findings":["x"]}', '{"checked":[],"shown":[1]}', '{"checked":[],"scannedAt":"x"}', '{"checked":[],"findings":[{"verdict":"bad","package":"a"}]}', 'null'])('깨진 캐시 %s는 없는 것으로 읽는다', async (text) => {
		const path = await cachePath(project, {}, home);
		await mkdir(join(path, '..'), { recursive: true });
		await writeFile(path, text);

		expect(await loadCache(path)).toBeNull();
	});

	it('findings·shown·scannedAt이 없는 이전 형식(reported·pending)은 빈 목록·0으로 읽는다', async () => {
		const path = await cachePath(project, {}, home);
		await mkdir(join(path, '..'), { recursive: true });
		await writeFile(path, '{"checked":["a@1.0.0"],"reported":["x"],"pending":[]}');

		expect(await loadCache(path)).toEqual({ checked: new Set(['a@1.0.0']), findings: [], shown: new Set(), scannedAt: 0 });
	});

	it('캐시 파일이 없으면 null', async () => {
		expect(await loadCache(await cachePath(project, {}, home))).toBeNull();
	});

	it('쓸 수 없는 폴더여도 예외 없이 끝난다', async () => {
		const dir = join(home, '.cache', 'vulnwatch');
		await mkdir(dir, { recursive: true });
		await chmod(dir, 0o500);
		const path = await cachePath(project, {}, home);

		await expect(saveCache(path, emptyCache())).resolves.toBeUndefined();
		await chmod(dir, 0o700);
	});
});
