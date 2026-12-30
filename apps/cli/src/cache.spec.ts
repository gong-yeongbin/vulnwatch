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

	const cache = () => ({ checked: new Set(['lodash@4.17.20', 'a@^1.0.0']), shown: new Set(['k']), scannedAt: 1234, findings: [{ verdict: 'vulnerable' as const, package: 'lodash', version: '4.17.20', id: 'GHSA-1', severity: null, fixed: null, known_exploited: false }] });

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

	it.each(['{', '[]', '{"__proto__":{}}', '{"checked":[1],"reported":[]}', '{"checked":[],"findings":["x"]}', '{"checked":[],"shown":[1]}', '{"checked":[],"scannedAt":"x"}', '{"checked":[],"rescanAt":"x"}', '{"checked":[],"findings":[{"verdict":"bad","package":"a"}]}', 'null'])('깨진 캐시 %s는 없는 것으로 읽는다', async (text) => {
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

	it('rescanAt을 쓰고 읽는다. 없는 이전 형식도 findings·shown을 유지한다 (T4, T5)', async () => {
		const path = await cachePath(project, {}, home);
		const full = { ...cache(), runtime: { node: '24.1.0', project: null }, rescanAt: 5678 };
		await saveCache(path, full);
		expect(await loadCache(path)).toEqual(full);

		await saveCache(path, cache());
		expect(await readFile(path, 'utf8')).not.toContain('rescanAt');
		const loaded = await loadCache(path);
		expect(loaded).toEqual(cache());
		await saveCache(path, loaded!);
		expect(await loadCache(path)).toEqual(cache());
	});

	it('known_exploited가 없는 이전 형식 findings는 false로 읽고, 다시 쓰면 파일에 false가 들어간다 (T22)', async () => {
		const path = await cachePath(project, {}, home);
		await mkdir(join(path, '..'), { recursive: true });
		const old = { verdict: 'vulnerable', package: 'lodash', version: '4.17.20', id: 'GHSA-1', severity: null, fixed: null };
		await writeFile(path, JSON.stringify({ checked: ['lodash@4.17.20'], findings: [old, { ...old, id: 'GHSA-2', known_exploited: 'true' }, { ...old, id: 'GHSA-3', known_exploited: true }] }));

		const loaded = await loadCache(path);
		expect(loaded?.findings.map((f) => f.known_exploited)).toEqual([false, false, true]);
		await saveCache(path, loaded!);
		expect(await readFile(path, 'utf8')).toContain('"id":"GHSA-1","severity":null,"fixed":null,"known_exploited":false');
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

	it('런타임 결과(source 포함)가 든 캐시를 읽고, 런타임 결과에 source가 없으면 깨진 캐시다 (T27)', async () => {
		const path = await cachePath(project, {}, home);
		await mkdir(join(path, '..'), { recursive: true });
		const runtime = { verdict: 'runtime-eol', package: 'node', version: '18', id: null, severity: null, fixed: null, known_exploited: false, source: '.nvmrc' };
		const npm = { verdict: 'vulnerable', package: 'lodash', version: '4.17.20', id: 'GHSA-1', severity: null, fixed: null, known_exploited: false };
		await writeFile(path, JSON.stringify({ checked: ['lodash@4.17.20'], findings: [runtime, npm] }));
		expect((await loadCache(path))?.findings).toEqual([runtime, npm]);

		await writeFile(path, JSON.stringify({ checked: [], findings: [{ ...runtime, source: undefined }] }));
		expect(await loadCache(path)).toBeNull();
	});

	describe('Node.js 기록 (T32)', () => {
		const write = async (body: object) => {
			const path = await cachePath(project, {}, home);
			await mkdir(join(path, '..'), { recursive: true });
			await writeFile(path, JSON.stringify(body));
			return path;
		};

		it('(1)(2) Node 버전·프로젝트 기록 왕복, 프로젝트 없음(null)은 기록 없음과 구별된다', async () => {
			const path = await cachePath(project, {}, home);
			await saveCache(path, { ...cache(), runtime: { node: '24.1.0', project: { version: '18', source: '.nvmrc' } } });
			expect((await loadCache(path))?.runtime).toEqual({ node: '24.1.0', project: { version: '18', source: '.nvmrc' } });

			await saveCache(path, { ...cache(), runtime: { node: '24.1.0', project: null } });
			const loaded = await loadCache(path);
			expect(loaded?.runtime).toEqual({ node: '24.1.0', project: null });
			expect(loaded).toHaveProperty('runtime');
		});

		it('(3) 기록 필드가 없는 캐시는 기존 값 그대로, 기록 없음(runtime 키 없음)', async () => {
			const path = await write({ checked: ['a@1.0.0'], findings: [], shown: ['k'], scannedAt: 5 });
			const loaded = await loadCache(path);
			expect(loaded).toEqual({ checked: new Set(['a@1.0.0']), findings: [], shown: new Set(['k']), scannedAt: 5 });
			expect(loaded).not.toHaveProperty('runtime');
		});

		it.each([{ node: 24 }, { node: '24.1.0' }, { node: '24.1.0', project: { version: 18, source: '.nvmrc' } }, { node: '24.1.0', project: { version: '18', source: 'nvm' } }, null, 'x'])(
			'(4) 기록 형식이 틀리면(%j) 깨진 캐시',
			async (runtime) => {
				expect(await loadCache(await write({ checked: [], runtime }))).toBeNull();
			},
		);
	});
});
