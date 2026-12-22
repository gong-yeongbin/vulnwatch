import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { lockText, NOW, readCacheFile, runHookCommand, SERVER } from '../../test/hook-harness';
import { cachePath, loadCache, saveCache } from '../cache';
import { findingKey } from './output';

type Body = { packages: { name: string; version?: string }[]; runtime?: { node: string; project?: { version: string; source: string } } };
const LODASH = { verdict: 'vulnerable', package: 'lodash', version: '4.17.20', id: 'GHSA-35jh-r3h4-6jhm', severity: 'HIGH', fixed: '4.17.21', known_exploited: false };
const nodeResult = (version: string, source = 'runtime') => ({ verdict: 'runtime-vulnerable', package: 'node', version, id: 'CVE-2099-7001', severity: 'HIGH', fixed: null, known_exploited: false, source });

// SessionStart·/vulnwatch:scan이 Node.js 버전(실행 중·cwd 지정)을 함께 보내고 캐시에 기록하며, 기록이 바뀌면 간격·쿨다운 안이어도 다시 검사한다
describe('SessionStart·/vulnwatch:scan의 Node.js 검사 (T33~T36, T61, T51)', () => {
	let root: string;
	let project: string;
	let cache: string;
	const bodies: Body[] = [];
	const server = setupServer(
		http.post(`${SERVER}/api/check`, async ({ request }) => {
			const body = (await request.json()) as Body;
			bodies.push(body);
			const results: object[] = body.packages.some((p) => p.name === 'lodash') ? [LODASH] : [];
			if (body.runtime) results.push(nodeResult(body.runtime.node));
			return HttpResponse.json({ results });
		}),
	);
	const home = () => join(root, 'home');
	const start = (nodeVersion?: string) => runHookCommand('session-start', { hook_event_name: 'SessionStart', source: 'startup', cwd: project }, { home: home(), cache, nodeVersion });
	const scanCommand = (nodeVersion?: string) => runHookCommand('user-prompt-submit', { cwd: project, prompt: '/vulnwatch:scan', session_id: 's1' }, { home: home(), cache, nodeVersion });
	const nvmrc = (text: string) => writeFile(join(project, '.nvmrc'), text);
	const runtimeOf = (body?: Body) => body?.runtime;

	beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
	beforeEach(async () => {
		root = await mkdtemp(join(tmpdir(), 'vulnwatch-cli-node-'));
		project = join(root, 'project');
		cache = join(root, 'cache');
		await mkdir(project);
		await writeFile(join(project, 'package-lock.json'), lockText({ lodash: '4.17.20' }));
		await nvmrc('18');
		bodies.length = 0;
	});
	afterEach(async () => {
		server.resetHandlers();
		await rm(root, { recursive: true, force: true });
	});
	afterAll(() => server.close());

	describe('runtime 전송과 기록 (T33)', () => {
		it('(1)(2) 캐시 없이 SessionStart면 runtime을 보내고 기록한다, 곧바로 다시면 요청 없음', async () => {
			await start();
			expect(bodies).toHaveLength(1);
			expect(runtimeOf(bodies[0])).toEqual({ node: '24.1.0', project: { version: '18', source: '.nvmrc' } });
			const file = await readCacheFile(cache);
			expect(file?.runtime).toEqual({ node: '24.1.0', project: { version: '18', source: '.nvmrc' } });
			expect(file?.findings).toContainEqual(nodeResult('24.1.0'));

			await start();
			expect(bodies).toHaveLength(1);
		});

		it('(3) 출처가 없으면 runtime에 project 키가 없고 기록은 프로젝트 없음', async () => {
			await rm(join(project, '.nvmrc'));
			await start();
			expect(runtimeOf(bodies[0])).toEqual({ node: '24.1.0' });
			expect((await readCacheFile(cache))?.runtime).toEqual({ node: '24.1.0', project: null });
		});

		it('(4) Node 버전 문자열은 그대로 보낸다', async () => {
			await start('24.3.0-nightly');
			expect(runtimeOf(bodies[0])?.node).toBe('24.3.0-nightly');
		});

		it('(5) /vulnwatch:scan도 같은 runtime을 보내고 기록한다', async () => {
			await scanCommand();
			expect(runtimeOf(bodies[0])).toEqual({ node: '24.1.0', project: { version: '18', source: '.nvmrc' } });
			expect((await readCacheFile(cache))?.runtime).toEqual({ node: '24.1.0', project: { version: '18', source: '.nvmrc' } });
		});
	});

	describe('기록이 다르면 간격·쿨다운 안이어도 재검사 (T34)', () => {
		it('SessionStart: (1) Node 버전 (2) .nvmrc 값 (3) 출처 없음', async () => {
			await start();
			await start('24.2.0');
			expect(bodies).toHaveLength(2);
			expect(bodies[1]!.packages.map((p) => p.name)).toEqual(['lodash']);
			expect((await readCacheFile(cache))?.runtime?.node).toBe('24.2.0');

			await nvmrc('20');
			await start('24.2.0');
			expect(runtimeOf(bodies[2])?.project).toEqual({ version: '20', source: '.nvmrc' });

			await rm(join(project, '.nvmrc'));
			await start('24.2.0');
			expect(bodies).toHaveLength(4);
			expect(runtimeOf(bodies[3])).toEqual({ node: '24.2.0' });
			// 값이 그대로면(6시간 안) 묻지 않는다
			await start('24.2.0');
			expect(bodies).toHaveLength(4);
		});

		it('/vulnwatch:scan: (4) 그대로면 재사용 (5) Node 버전 (6) .nvmrc 값', async () => {
			await scanCommand();
			const reused = (await scanCommand()).json[0]!.stopReason!;
			expect(reused).toContain('reusing the results');
			expect(bodies).toHaveLength(1);

			const changed = (await scanCommand('24.2.0')).json[0]!.stopReason!;
			expect(changed).not.toContain('reusing the results');
			expect(runtimeOf(bodies[1])).toEqual({ node: '24.2.0', project: { version: '18', source: '.nvmrc' } });

			await nvmrc('20');
			await scanCommand('24.2.0');
			expect(bodies).toHaveLength(3);
			expect(runtimeOf(bodies[2])?.project).toEqual({ version: '20', source: '.nvmrc' });
		});
	});

	it('lock이 없으면 Node.js도 묻지 않는다 (T35)', async () => {
		await rm(join(project, 'package-lock.json'));
		expect((await start()).json).toEqual([]);
		expect((await scanCommand()).json[0]!.stopReason).toContain('no lock file in this folder');
		expect(bodies).toEqual([]);
	});

	it('기록 필드가 없는 옛 캐시는 한 번 다시 검사하고 기록을 남긴다 (T36)', async () => {
		const path = await cachePath(project, { XDG_CACHE_HOME: cache }, home());
		await saveCache(path, { checked: new Set(['lodash@4.17.20']), findings: [], shown: new Set(), scannedAt: NOW });

		await start();
		expect(bodies).toHaveLength(1);
		expect((await loadCache(path))?.runtime).toEqual({ node: '24.1.0', project: { version: '18', source: '.nvmrc' } });
		await start();
		expect(bodies).toHaveLength(1);
	});

	it('패키지 0개 lock: lock FileChanged는 묻지 않고, SessionStart·/vulnwatch:scan은 런타임만 묻는다 (T61)', async () => {
		await rm(join(project, '.nvmrc'));
		await writeFile(join(project, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': {} } }));
		await runHookCommand('file-changed', { hook_event_name: 'FileChanged', cwd: project, file_path: join(project, 'package-lock.json'), event: 'change' }, { home: home(), cache });
		expect(bodies).toEqual([]);

		await start();
		await rm(cache, { recursive: true, force: true });
		await scanCommand();
		expect(bodies).toEqual([
			{ packages: [], runtime: { node: '24.1.0' } },
			{ packages: [], runtime: { node: '24.1.0' } },
		]);
	});

	it('lock이 바뀐 FileChanged 뒤에도 런타임 결과는 캐시에 남는다 (T51)', async () => {
		const path = await cachePath(project, { XDG_CACHE_HOME: cache }, home());
		const eol = { verdict: 'runtime-eol' as const, package: 'node', version: '18', id: null, severity: null, fixed: null, known_exploited: false, source: '.nvmrc' as const };
		const runtime = { ...nodeResult('24.1.0'), verdict: 'runtime-vulnerable' as const, source: 'runtime' as const };
		await saveCache(path, { checked: new Set(['lodash@4.17.20']), findings: [runtime, eol, LODASH as never], shown: new Set(), scannedAt: NOW });

		await writeFile(join(project, 'package-lock.json'), lockText({ a: '1.0.0' }));
		await runHookCommand('file-changed', { hook_event_name: 'FileChanged', cwd: project, file_path: join(project, 'package-lock.json'), event: 'change' }, { home: home(), cache });

		expect((await loadCache(path))?.findings).toEqual([runtime, eol]);
	});

	it('lock FileChanged 뒤 npm node 패키지와 런타임 결과가 섞이지 않고 런타임 결과에는 via가 없다 (T54)', async () => {
		const npmNode = { ...LODASH, package: 'node', version: '24.1.0', id: 'CVE-2099-7001' };
		const runtime = nodeResult('24.1.0');
		server.use(http.post(`${SERVER}/api/check`, () => HttpResponse.json({ results: [npmNode, runtime] })));
		const lock = { lockfileVersion: 3, packages: { '': { dependencies: { express: '1.0.0' } }, 'node_modules/express': { version: '1.0.0', dependencies: { node: '24.1.0' } }, 'node_modules/node': { version: '24.1.0' } } };
		await writeFile(join(project, 'package-lock.json'), JSON.stringify(lock));
		await runHookCommand('file-changed', { hook_event_name: 'FileChanged', cwd: project, file_path: join(project, 'package-lock.json'), event: 'change' }, { home: home(), cache });

		const findings = (await readCacheFile(cache))?.findings;
		expect(findings).toHaveLength(2);
		expect(findings).toContainEqual({ ...npmNode, via: ['express'] });
		expect(findings).toContainEqual(runtime);
	});

	describe('프롬프트 반복 규칙 (T43, T46, T63)', () => {
		const rt = (id: string, over: object = {}) => ({ verdict: 'runtime-vulnerable' as const, package: 'node', version: '24.1.0', id, severity: 'HIGH', fixed: null, known_exploited: false, source: 'runtime' as const, ...over });
		const rv = rt('CVE-rv');
		const rk = rt('CVE-rk', { known_exploited: true });
		const re = { ...rt('x'), verdict: 'runtime-eol' as const, id: null, severity: null };
		const pe = { ...re, version: '18', source: '.nvmrc' as const };
		const prompt = (env: Record<string, string> = {}) => runHookCommand('user-prompt-submit', { cwd: project, prompt: 'hi', session_id: 's1' }, { home: home(), cache, env });
		const ids = async (env?: Record<string, string>) =>
			((await prompt(env)).json[0]?.hookSpecificOutput?.additionalContext ?? '')
				.split('\n')
				.filter(Boolean)
				.map((line) => line.split(' ').slice(1, 3).join(' '));
		const seed = async (findings: object[], shown: string[] = []) =>
			saveCache(await cachePath(project, { XDG_CACHE_HOME: cache }, home()), { checked: new Set(['lodash@4.17.20']), findings: findings as never, shown: new Set(shown), scannedAt: NOW, runtime: { node: '24.1.0', project: { version: '18', source: '.nvmrc' } } });
		const shownKeys = async () => [...((await loadCache(await cachePath(project, { XDG_CACHE_HOME: cache }, home())))?.shown ?? [])];

		it('(1)(3) 기본: 첫 번째 넷 다, 그 뒤 KEV 런타임 취약만. shown에는 rk 말고 셋', async () => {
			await seed([rv, rk, re, pe]);
			expect(await ids()).toEqual(['node@24.1.0 CVE-rk', 'node@24.1.0 CVE-rv', 'node@24.1.0 source=runtime', 'node@18 source=.nvmrc']);
			expect(await ids()).toEqual(['node@24.1.0 CVE-rk']);
			expect(await ids()).toEqual(['node@24.1.0 CVE-rk']);
			expect((await shownKeys()).sort()).toEqual([findingKey(rv), findingKey(re), findingKey(pe)].sort());
		});

		it('(2) always: 런타임 취약은 프롬프트마다, EOL은 설정과 상관없이 한 번만', async () => {
			const always = { VULNWATCH_WARN_VULNERABLE: 'always' };
			await seed([rv, rk, re, pe]);
			expect(await ids(always)).toHaveLength(4);
			expect(await ids(always)).toEqual(['node@24.1.0 CVE-rk', 'node@24.1.0 CVE-rv']);
			expect(await ids(always)).toEqual(['node@24.1.0 CVE-rk', 'node@24.1.0 CVE-rv']);
		});

		it('(4) /vulnwatch:scan 뒤 프롬프트는 KEV 런타임 취약만', async () => {
			await seed([rv, rk, re, pe]);
			await runHookCommand('user-prompt-submit', { cwd: project, prompt: '/vulnwatch:scan', session_id: 's1' }, { home: home(), cache });
			expect(await ids()).toEqual(['node@24.1.0 CVE-rk']);
		});

		it('source만 다른 두 결과는 따로 보이고 shown에 따로 남는다 (T43)', async () => {
			const other = { ...rv, source: '.nvmrc' as const };
			await seed([rv, other]);
			expect(await ids()).toHaveLength(2);
			expect((await shownKeys()).sort()).toEqual([findingKey(rv), findingKey(other)].sort());
		});

		it('이전 형식으로 저장된 shown 키는 그대로 맞는다 (T63)', async () => {
			const old = '["vulnerable","lodash","4.17.20","GHSA-35jh-r3h4-6jhm"]';
			await seed([LODASH], [old]);
			expect((await prompt()).json).toEqual([]);
			expect(await shownKeys()).toEqual([old]);
		});
	});
});
