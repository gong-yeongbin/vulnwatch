import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { lockText, NOW, runHookCommand, SERVER } from '../../test/hook-harness';
import { cachePath, loadCache, saveCache } from '../cache';

type Body = { packages: { name: string; version?: string }[]; runtime?: { node: string; project?: { version: string; source: string } } };
const LODASH = { verdict: 'vulnerable' as const, package: 'lodash', version: '4.17.20', id: 'GHSA-35jh-r3h4-6jhm', severity: 'HIGH', fixed: '4.17.21', known_exploited: false };
const EOL_20 = { verdict: 'runtime-eol' as const, package: 'node', version: '20', id: null, severity: null, fixed: null, known_exploited: false, source: '.nvmrc' as const };
const vulnerable22 = (source: string) => ({ verdict: 'runtime-vulnerable', package: 'node', version: '22.11.0', id: 'CVE-2099-7001', severity: 'HIGH', fixed: null, known_exploited: false, source });

// FileChanged(.nvmrc·.node-version·package.json)가 Node.js를 다시 검사하는 경우와 보내지 않는 경우
describe('FileChanged의 Node.js 검사 (T39~T41)', () => {
	let root: string;
	let project: string;
	let cache: string;
	const bodies: Body[] = [];
	let respond: (body: Body) => Response = (body) => HttpResponse.json({ results: body.runtime?.project ? [vulnerable22(body.runtime.project.source)] : [] });
	const server = setupServer(
		http.post(`${SERVER}/api/check`, async ({ request }) => {
			const body = (await request.json()) as Body;
			bodies.push(body);
			return respond(body);
		}),
	);
	const home = () => join(root, 'home');
	const path = () => cachePath(project, { XDG_CACHE_HOME: cache }, home());
	const changed = (name: string, event = 'change', dir = project) =>
		runHookCommand('file-changed', { hook_event_name: 'FileChanged', cwd: dir, file_path: join(dir, name), event }, { home: home(), cache });

	beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
	beforeEach(async () => {
		root = await mkdtemp(join(tmpdir(), 'vulnwatch-cli-fc-node-'));
		project = join(root, 'project');
		cache = join(root, 'cache');
		await mkdir(project);
		await writeFile(join(project, 'package-lock.json'), lockText({ lodash: '4.17.20' }));
		bodies.length = 0;
	});
	afterEach(async () => {
		server.resetHandlers();
		respond = (body) => HttpResponse.json({ results: body.runtime?.project ? [vulnerable22(body.runtime.project.source)] : [] });
		await rm(root, { recursive: true, force: true });
	});
	afterAll(() => server.close());

	describe('.nvmrc·.node-version (T39)', () => {
		beforeEach(async () => {
			await writeFile(join(project, '.nvmrc'), '20');
			await saveCache(await path(), { checked: new Set(['lodash@4.17.20']), findings: [LODASH, EOL_20], shown: new Set(), scannedAt: 1234, runtime: { node: '24.1.0', project: { version: '20', source: '.nvmrc' } } });
		});

		it('(1) 런타임만 다시 묻고 캐시의 런타임 결과·기록만 바꾼다', async () => {
			await writeFile(join(project, '.nvmrc'), '22.11.0');
			const { out } = await changed('.nvmrc');

			expect(out).toEqual([]);
			expect(bodies).toEqual([{ packages: [], runtime: { node: '24.1.0', project: { version: '22.11.0', source: '.nvmrc' } } }]);
			const after = await loadCache(await path());
			expect(after?.findings).toEqual([LODASH, vulnerable22('.nvmrc')]);
			expect(after?.runtime).toEqual({ node: '24.1.0', project: { version: '22.11.0', source: '.nvmrc' } });
			expect(after?.checked).toEqual(new Set(['lodash@4.17.20']));
			expect(after?.scannedAt).toBe(1234);
		});

		it('(2) .nvmrc를 지우고 .node-version을 만들면 그 출처로', async () => {
			await rm(join(project, '.nvmrc'));
			await writeFile(join(project, '.node-version'), '22.11.0');
			await changed('.node-version', 'add');
			expect(bodies[0]?.runtime?.project).toEqual({ version: '22.11.0', source: '.node-version' });
		});

		it('(3) lock이 없는 폴더면 묻지 않고 출력도 없다', async () => {
			const other = join(root, 'other');
			await mkdir(other);
			await writeFile(join(other, '.nvmrc'), '22.11.0');
			expect((await changed('.nvmrc', 'change', other)).out).toEqual([]);
			expect(bodies).toEqual([]);
		});

		it('(4) 서버 500이면 건너뜀 한 줄, 캐시 파일 그대로', async () => {
			respond = () => new HttpResponse(null, { status: 500 });
			const before = await readFile(await path(), 'utf8');
			await writeFile(join(project, '.nvmrc'), '22.11.0');
			expect((await changed('.nvmrc')).out).toHaveLength(1);
			expect(await readFile(await path(), 'utf8')).toBe(before);
		});
	});

	it('package.json: 프로젝트 값이 기록과 다를 때만 runtime (T40)', async () => {
		const pkg = (extra: object, deps: Record<string, string> = { lodash: '^4.17.0' }) => writeFile(join(project, 'package.json'), JSON.stringify({ dependencies: deps, ...extra }));
		await pkg({ engines: { node: '>=20' } });
		await saveCache(await path(), { checked: new Set(['lodash@4.17.20', 'lodash@^4.17.0']), findings: [], shown: new Set(), scannedAt: NOW, runtime: { node: '24.1.0', project: { version: '20', source: 'engines' } } });

		// (1) engines만
		await pkg({ engines: { node: '>=22' } });
		await changed('package.json');
		expect(bodies[0]).toEqual({ packages: [], runtime: { node: '24.1.0', project: { version: '22', source: 'engines' } } });
		expect((await loadCache(await path()))?.runtime?.project).toEqual({ version: '22', source: 'engines' });

		// (2) engines와 의존을 함께
		await pkg({ engines: { node: '>=24' } }, { lodash: '^4.17.0', 'left-pad': '^1.3.0' });
		await changed('package.json');
		expect(bodies[1]).toEqual({ packages: [{ name: 'left-pad', version: '^1.3.0' }], runtime: { node: '24.1.0', project: { version: '24', source: 'engines' } } });

		// (3) volta.node가 생기면 그 값
		await pkg({ engines: { node: '>=24' }, volta: { node: '22.11.0' } }, { lodash: '^4.17.0', 'left-pad': '^1.3.0' });
		await changed('package.json');
		expect(bodies[2]?.runtime?.project).toEqual({ version: '22.11.0', source: 'volta' });

		// (4) 의존만 더하면 packages뿐 (T41)
		await pkg({ engines: { node: '>=24' }, volta: { node: '22.11.0' } }, { lodash: '^4.17.0', 'left-pad': '^1.3.0', ms: '^2.0.0' });
		await changed('package.json');
		expect(bodies).toHaveLength(4);
		expect(Object.keys(bodies[3]!)).toEqual(['packages']);
	});

	it('package.json: .nvmrc가 우선이면 engines만 바뀌어도 runtime을 보내지 않는다 (T40 (5))', async () => {
		await writeFile(join(project, '.nvmrc'), '18');
		await writeFile(join(project, 'package.json'), JSON.stringify({ dependencies: { lodash: '^4.17.0' }, engines: { node: '>=20' } }));
		await saveCache(await path(), { checked: new Set(['lodash@4.17.20', 'lodash@^4.17.0']), findings: [], shown: new Set(), scannedAt: NOW, runtime: { node: '24.1.0', project: { version: '18', source: '.nvmrc' } } });

		await writeFile(join(project, 'package.json'), JSON.stringify({ dependencies: { lodash: '^4.17.0' }, engines: { node: '>=22' } }));
		await changed('package.json');
		expect(bodies).toEqual([]);
	});

	it('package.json: lock이 없으면 기록이 다르더라도 Node.js는 보지 않는다', async () => {
		await writeFile(join(project, 'package.json'), JSON.stringify({ dependencies: { lodash: '^4.17.0' }, engines: { node: '>=20' } }));
		await saveCache(await path(), { checked: new Set(['lodash@^4.17.0']), findings: [], shown: new Set(), scannedAt: NOW, runtime: { node: '24.1.0', project: { version: '20', source: 'engines' } } });
		await rm(join(project, 'package-lock.json'));

		await writeFile(join(project, 'package.json'), JSON.stringify({ dependencies: { lodash: '^4.17.0' }, engines: { node: '>=22' } }));
		await changed('package.json');
		expect(bodies).toEqual([]);
		expect((await loadCache(await path()))?.runtime?.project).toEqual({ version: '20', source: 'engines' });
	});

	it('package.json: 기록이 없는 캐시면 Node.js는 보지 않는다', async () => {
		await writeFile(join(project, 'package.json'), JSON.stringify({ dependencies: { lodash: '^4.17.0', ms: '^2.0.0' }, engines: { node: '>=22' } }));
		await saveCache(await path(), { checked: new Set(['lodash@^4.17.0']), findings: [], shown: new Set(), scannedAt: NOW });
		await changed('package.json');
		expect(bodies).toEqual([{ packages: [{ name: 'ms', version: '^2.0.0' }] }]);
	});

	it('lock FileChanged는 기록이 같아도 다르더라도 runtime을 보내지 않는다 (T41)', async () => {
		await writeFile(join(project, '.nvmrc'), '18');
		await saveCache(await path(), { checked: new Set(['lodash@4.17.20']), findings: [], shown: new Set(), scannedAt: NOW, runtime: { node: '24.1.0', project: { version: '18', source: '.nvmrc' } } });
		await writeFile(join(project, 'package-lock.json'), lockText({ lodash: '4.17.20', a: '1.0.0' }));
		await changed('package-lock.json');
		expect(bodies.map((b) => Object.keys(b))).toEqual([['packages']]);
	});
});
