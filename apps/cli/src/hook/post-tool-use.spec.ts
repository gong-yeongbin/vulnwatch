import { cp, mkdir, mkdtemp, readdir, rm, truncate, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { fixturePath, PROJECTS } from '../../test/fixtures';
import { lockText, readCacheFile, runHookCommand, SERVER } from '../../test/hook-harness';
import { cachePath, loadCache, saveCache } from '../cache';
import { MAX_LOCK_BYTES } from '../io/safe-read';

type Sent = { name: string; version?: string };
const LODASH = { verdict: 'vulnerable', package: 'lodash', version: '4.17.20', id: 'GHSA-35jh-r3h4-6jhm', severity: 'HIGH', fixed: '4.17.21', epss: null };
const LINE = 'vulnerable lodash@4.17.20 GHSA-35jh-r3h4-6jhm HIGH fixed=4.17.21';
const SKIPPED = [{ systemMessage: '검사를 건너뛰었습니다' }];

describe('PostToolUse 훅 (T103, T104)', () => {
	let root: string;
	let project: string;
	let other: string;
	let home: string;
	let cache: string;
	const sent: Sent[][] = [];
	const server = setupServer(
		http.post(`${SERVER}/api/check`, async ({ request }) => {
			const { packages } = (await request.json()) as { packages: Sent[] };
			sent.push(packages);
			return HttpResponse.json({ results: packages.some((p) => p.name === 'lodash') ? [LODASH] : [] });
		}),
	);
	const env = () => ({ XDG_CACHE_HOME: cache });
	const post = (cwd: string, tool_name: string, tool_input: Record<string, unknown>) =>
		runHookCommand('post-tool-use', { hook_event_name: 'PostToolUse', cwd, tool_name, tool_input }, { home, cache });
	const setChecked = async (dir: string, checked: string[]) => {
		const path = await cachePath(dir, env(), home);
		const current = await loadCache(path);
		await saveCache(path, { checked: new Set(checked), reported: current?.reported ?? new Set() });
	};
	const sentRefs = () => sent.flat().map((p) => `${p.name}@${p.version ?? ''}`);

	beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
	beforeEach(async () => {
		root = await mkdtemp(join(tmpdir(), 'vulnwatch-cli-post-'));
		project = join(root, 'project');
		other = join(root, 'other');
		home = join(root, 'home');
		cache = join(root, 'cache');
		await mkdir(project);
		await mkdir(other);
		sent.length = 0;
	});
	afterEach(() => rm(root, { recursive: true, force: true }));
	afterAll(() => server.close());

	it('package.json 수정은 그 폴더 캐시 (a)에 없는 이름@범위만 보낸다 (T103)', async () => {
		const pkg = join(project, 'package.json');
		await writeFile(pkg, JSON.stringify({ dependencies: { a: '^1.0.0', b: '^2.0.0' } }));
		await setChecked(project, ['a@^1.0.0', 'b@^2.0.0']);
		const edit = (tool_name = 'Edit', file_path = pkg) => post(other, tool_name, { file_path });
		await writeFile(pkg, JSON.stringify({ dependencies: { a: '^1.0.0', b: '^2.0.0', lodash: '4.17.20' } }));

		// (1) lodash만 가고 한 줄. 캐시는 package.json 폴더 기준이고 cwd 기준 파일은 없다
		const first = await edit();
		expect(first.code).toBe(0);
		expect(sentRefs()).toEqual(['lodash@4.17.20']);
		expect(first.json).toEqual([{ systemMessage: LINE, hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: LINE } }]);
		expect(await readdir(join(cache, 'vulnwatch'))).toEqual([basename(await cachePath(project, env(), home))]);

		// (2) Write 같은 내용, (3) package.json이 아닌 파일: 요청·출력 없음
		sent.length = 0;
		expect((await edit('Write')).out).toEqual([]);
		expect((await edit('Edit', join(project, 'index.js'))).out).toEqual([]);
		expect(sent).toEqual([]);

		// (4) (a)만 비우면 세 개를 보내지만 (b)에 있어 출력 없음
		await setChecked(project, []);
		expect((await edit()).out).toEqual([]);
		expect(new Set(sentRefs())).toEqual(new Set(['a@^1.0.0', 'b@^2.0.0', 'lodash@4.17.20']));

		// (5) 캐시가 없으면 첫 실행처럼 세 개, 한 줄이 다시
		sent.length = 0;
		await rm(cache, { recursive: true });
		expect((await edit()).json.map((j) => j.systemMessage)).toEqual([LINE]);
		expect(new Set(sentRefs())).toEqual(new Set(['a@^1.0.0', 'b@^2.0.0', 'lodash@4.17.20']));

		// (6) 깨진 package.json: 요청 없음
		sent.length = 0;
		await writeFile(pkg, '{');
		const broken = await edit();
		expect(broken.code).toBe(0);
		expect(broken.out).toEqual([]);
		expect(sent).toEqual([]);

		// (7) 범위 바뀜·별칭·다른 필드만, 레지스트리 값이 아닌 것은 보내지 않는다
		await writeFile(
			pkg,
			JSON.stringify({
				dependencies: { a: '^1.0.0', b: '^2.1.0', w: 'workspace:*', f: 'file:../f', g: 'github:o/r', u: 'https://x.example/u.tgz', l: './local', k: 'link:../k', al: 'npm:real-pkg@^1.0.0' },
				optionalDependencies: { o: '^1.0.0' },
				peerDependencies: { p: '^2.0.0' },
				bundleDependencies: ['bd'],
			}),
		);
		expect((await edit()).code).toBe(0);
		expect(sentRefs()).toEqual(['b@^2.1.0', 'real-pkg@^1.0.0', 'o@^1.0.0', 'p@^2.0.0']);
	});

	it('npm 설치 뒤 cwd lock에서 (a)에 없는 이름@버전만 보낸다 (T104)', async () => {
		const lock = join(project, 'package-lock.json');
		const writeLock = () => writeFile(lock, lockText({ a: '1.1.0', b: '2.0.0', lodash: '4.17.20' }));
		await writeLock();
		await setChecked(project, ['a@1.0.0', 'b@2.0.0']);
		const bash = (command: string) => post(project, 'Bash', { command });

		const first = await bash('npm i lodash@4.17.20');
		expect(first.code).toBe(0);
		expect(new Set(sentRefs())).toEqual(new Set(['lodash@4.17.20', 'a@1.1.0']));
		expect(first.json.map((j) => j.systemMessage)).toEqual([LINE]);

		sent.length = 0;
		expect((await bash('npm i lodash@4.17.20')).out).toEqual([]);
		expect(sent).toEqual([]);

		// 깨진 lock·크기 초과: 건너뜀 한 줄, 캐시 그대로. lock 없음: 출력 없음. 설치 아닌 명령: 요청 없음
		const before = await readCacheFile(cache);
		await writeFile(lock, '{');
		expect((await bash('npm i lodash@4.17.20')).json).toEqual(SKIPPED);
		await truncate(lock, MAX_LOCK_BYTES + 1);
		expect((await bash('npm i lodash@4.17.20')).json).toEqual(SKIPPED);
		expect(await readCacheFile(cache)).toEqual(before);
		await rm(lock);
		expect((await bash('npm i lodash@4.17.20')).out).toEqual([]);
		await writeLock();
		await setChecked(project, []);
		expect((await bash('ls')).out).toEqual([]);
		expect(sent).toEqual([]);

		// 이름 없는 설치 명령도 cwd lock 전체를 보낸다
		for (const command of ['npm install', 'npm ci', 'npm update', 'npm add lodash']) {
			sent.length = 0;
			await setChecked(project, []);
			const { code } = await bash(command);
			expect(code).toBe(0);
			expect(new Set(sentRefs())).toEqual(new Set(['a@1.1.0', 'b@2.0.0', 'lodash@4.17.20']));
		}

		// cd는 따라가지 않는다: cwd lock은 모두 (a)에 있어 요청 없음
		sent.length = 0;
		await mkdir(join(project, 'app'));
		await writeFile(join(project, 'app', 'package-lock.json'), lockText({ c: '1.0.0' }));
		expect((await bash('cd app && npm i c')).out).toEqual([]);
		expect(sent).toEqual([]);
	});

	it.each([
		['pnpm', 'pnpm add lodash@4.17.20'],
		['yarn-classic', 'yarn'],
		['yarn-berry', 'yarn add lodash@4.17.20'],
		['bun', 'bun add lodash@4.17.20'],
	] as const)('%s 프로젝트에서 %s 뒤 그 매니저의 lock을 본다 (작업 89a)', async (name, command) => {
		const dir = join(project, name);
		await mkdir(dir);
		await cp(fixturePath('projects', name, `${PROJECTS[name]}.txt`), join(dir, PROJECTS[name]));
		await setChecked(dir, []);

		expect((await post(dir, 'Bash', { command })).code).toBe(0);
		expect(sentRefs()).toEqual(expect.arrayContaining(['lodash@4.17.20', 'lodash@4.17.21', '@types/node@20.11.0']));
	});

	it('서버 장애면 건너뜀 한 줄이고 (a)를 고치지 않는다', async () => {
		await writeFile(join(project, 'package-lock.json'), lockText({ lodash: '4.17.20' }));
		server.use(http.post(`${SERVER}/api/check`, () => new HttpResponse(null, { status: 500 })));
		expect((await post(project, 'Bash', { command: 'npm i' })).json).toEqual(SKIPPED);
		expect(await readCacheFile(cache)).toBeNull();
		server.resetHandlers();
	});
});
