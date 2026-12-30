import { cp, mkdir, mkdtemp, readdir, rm, truncate, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { fixturePath, PROJECTS } from '../../test/fixtures';
import { type HookJson, lockText, NOW, readCacheFile, runHookCommand, SERVER } from '../../test/hook-harness';
import { formatFinding } from '../cli/output';
import { findingsMessage } from './output';
import { cachePath, loadCache, saveCache } from '../cache';
import { MAX_LOCK_BYTES } from '../io/safe-read';

type Sent = { name: string; version?: string };
const LODASH = { verdict: 'vulnerable', package: 'lodash', version: '4.17.20', id: 'GHSA-35jh-r3h4-6jhm', severity: 'HIGH', fixed: '4.17.21', known_exploited: false };
const LINE = 'vulnerable lodash@4.17.20 GHSA-35jh-r3h4-6jhm HIGH fixed=4.17.21';
const SKIPPED = [{ systemMessage: '\nScan skipped' }];

describe('FileChanged 훅 (T103, T104)', () => {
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
	// cwd는 다른 폴더여도 바뀐 파일의 폴더가 기준이다
	const changed = (file_path: string, event = 'change') => runHookCommand('file-changed', { hook_event_name: 'FileChanged', cwd: other, file_path, event }, { home, cache });
	// 취약 경고의 기본은 once라, 반복을 보는 테스트는 always로 부른다(once·기본값은 warn을 직접 넘긴다)
	const prompt = (cwd = project, warn: Record<string, string> = { VULNWATCH_WARN_VULNERABLE: 'always' }) =>
		runHookCommand('user-prompt-submit', { hook_event_name: 'UserPromptSubmit', cwd, prompt: 'hi', session_id: 's1' }, { home, cache, env: warn });
	const setChecked = async (dir: string, checked: string[]) => {
		const path = await cachePath(dir, env(), home);
		const current = await loadCache(path);
		await saveCache(path, { checked: new Set(checked), findings: current?.findings ?? [], shown: current?.shown ?? new Set(), scannedAt: current?.scannedAt ?? 0 });
	};
	// 캐시의 결과. 비교는 Claude에 넘기는 줄 형식으로
	const pending = async (dir: string) => (await loadCache(await cachePath(dir, env(), home)))?.findings.map(formatFinding);
	const context = (json: HookJson[]) => json.map((j) => j.hookSpecificOutput?.additionalContext);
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
	afterEach(async () => {
		server.resetHandlers();
		await rm(root, { recursive: true, force: true });
	});
	afterAll(() => server.close());

	it('결과는 출력하지 않고, 설치되어 있는 동안 프롬프트마다 보인다', async () => {
		const lock = join(project, 'package-lock.json');
		await writeFile(lock, lockText({ lodash: '4.17.20' }));

		expect(await changed(lock)).toMatchObject({ code: 0, out: [] });
		expect(await pending(project)).toEqual([LINE]);

		const expected = [{ systemMessage: findingsMessage([LODASH as never]), hookSpecificOutput: { hookEventName: 'UserPromptSubmit', additionalContext: LINE } }];
		expect((await prompt()).json).toEqual(expected);
		expect((await prompt()).json).toEqual(expected);
		// FileChanged 한 번, 전체 검사 기록이 없어 첫 프롬프트의 자동 재검사 한 번
		expect(sent).toHaveLength(2);

		// 다시 검사해도 같은 결과가 겹치지 않고, 다른 폴더의 프롬프트에는 보이지 않는다
		await setChecked(project, []);
		await changed(lock);
		expect(await pending(project)).toEqual([LINE]);
		expect((await prompt(other)).out).toEqual([]);
	});

	it('lock에서 빠지면 더 보이지 않고, 다시 들어오면 다시 보인다', async () => {
		const lock = join(project, 'package-lock.json');
		await writeFile(join(project, 'package.json'), JSON.stringify({ dependencies: { a: '^1.0.0' } }));
		await writeFile(lock, lockText({ a: '1.0.0', lodash: '4.17.20' }));
		await changed(lock);
		expect(await pending(project)).toEqual([LINE]);

		// 지움: 보낼 것이 없어 요청은 없지만 (a)·결과에서 빠진다. package.json 항목은 남는다
		sent.length = 0;
		await writeFile(lock, lockText({ a: '1.0.0' }));
		await changed(lock);
		expect(sent).toEqual([]);
		expect(new Set((await readCacheFile(cache))?.checked)).toEqual(new Set(['a@1.0.0', 'a@^1.0.0']));
		expect((await prompt()).out).toEqual([]);

		// 다시 설치: 다시 보내고 다시 보인다(위 프롬프트의 자동 재검사 요청은 세지 않는다)
		sent.length = 0;
		await writeFile(lock, lockText({ a: '1.0.0', lodash: '4.17.20' }));
		await changed(lock);
		expect(sentRefs()).toEqual(['lodash@4.17.20']);
		expect(context((await prompt()).json)).toEqual([LINE]);
	});

	it('악성은 always, 취약은 once가 기본이고 VULNWATCH_WARN_*로 바꾼다. once는 지웠다가 다시 설치하면 다시 보인다. 모르는 값은 기본을 따른다', async () => {
		const path = await cachePath(project, env(), home);
		const lock = join(project, 'package-lock.json');
		const evil = { verdict: 'malicious' as const, package: 'evil', version: '1.0.0', id: 'MAL-1', severity: null, fixed: null, known_exploited: false };
		await writeFile(lock, lockText({ lodash: '4.17.20', evil: '1.0.0' }));
		await saveCache(path, { checked: new Set(['lodash@4.17.20', 'evil@1.0.0']), findings: [LODASH as never, evil], shown: new Set(), scannedAt: NOW });
		const MAL = 'malicious evil@1.0.0 MAL-1';

		// 기본(악성 always, 취약 once): 첫 프롬프트는 둘 다, 다음부터 악성만
		const byDefault = {};
		expect(context((await prompt(project, byDefault)).json)).toEqual([`${MAL}\n${LINE}`]);
		// shown 키 형식은 그대로다(known_exploited 없음) (T37)
		expect([...((await loadCache(path))?.shown ?? [])]).toEqual([JSON.stringify(['vulnerable', 'lodash', '4.17.20', 'GHSA-35jh-r3h4-6jhm'])]);
		expect(context((await prompt(project, byDefault)).json)).toEqual([MAL]);
		// 악성도 once: 악성은 아직 보이지 않은 것으로 남아 있어 한 번 더, 그 뒤 출력 없음
		const bothOnce = { VULNWATCH_WARN_MALICIOUS: 'once', VULNWATCH_WARN_VULNERABLE: 'once' };
		expect(context((await prompt(project, bothOnce)).json)).toEqual([MAL]);
		expect((await prompt(project, bothOnce)).out).toEqual([]);
		// 취약도 always: 이미 보인 것도 프롬프트마다
		expect(context((await prompt()).json)).toEqual([`${MAL}\n${LINE}`]);
		// 모르는 값은 기본을 따른다: 악성은 반복, 취약은 한 번만(이미 보였으니 악성만)
		expect(context((await prompt(project, { VULNWATCH_WARN_MALICIOUS: 'never', VULNWATCH_WARN_VULNERABLE: 'ALWAYS' })).json)).toEqual([MAL]);

		// lodash를 지우면 shown에서도 빠지고, 다시 설치하면 once여도 다시 보인다
		await writeFile(lock, lockText({ evil: '1.0.0' }));
		await changed(lock);
		expect([...((await loadCache(path))?.shown ?? [])]).toEqual([JSON.stringify(['malicious', 'evil', '1.0.0', 'MAL-1'])]);
		await writeFile(lock, lockText({ lodash: '4.17.20', evil: '1.0.0' }));
		await changed(lock);
		expect(context((await prompt(project, bothOnce)).json)).toEqual([LINE]);
		expect((await prompt(project, bothOnce)).out).toEqual([]);
	});

	it('세션 시작 검사는 결과를 내지 않고 캐시에 새로 쓴다. 프롬프트가 보인다', async () => {
		const lock = join(project, 'package-lock.json');
		await writeFile(lock, lockText({ lodash: '4.17.20' }));
		expect((await runHookCommand('session-start', { cwd: project }, { home, cache })).out).toEqual([]);
		expect(context((await prompt()).json)).toEqual([LINE]);
	});

	it('캐시 파일의 결과는 이름 규칙에 어긋난 항목을 버리고 제어 문자를 지우고, 악성을 먼저 보인다', async () => {
		const path = await cachePath(project, env(), home);
		const bad = { verdict: 'vulnerable' as const, package: 'x', version: '1.0.0', id: 'GHSA-\u202ey\u0007', severity: null, fixed: null, known_exploited: false };
		const evil = { ...bad, verdict: 'malicious' as const, package: 'evil', id: 'MAL-1' };
		await saveCache(path, { checked: new Set(), findings: [bad, { ...bad, package: '_bad_name' }, evil], shown: new Set(), scannedAt: 0 });
		expect(context((await prompt()).json)).toEqual(['malicious evil@1.0.0 MAL-1\nvulnerable x@1.0.0 GHSA-y']);

		await saveCache(path, { checked: new Set(), findings: [{ ...bad, package: '_bad_name' }], shown: new Set(), scannedAt: 0 });
		expect((await prompt()).out).toEqual([]);
	});

	it('package.json이 바뀌면 그 폴더 캐시 (a)에 없는 이름@범위만 보낸다 (T103)', async () => {
		const pkg = join(project, 'package.json');
		await writeFile(pkg, JSON.stringify({ dependencies: { a: '^1.0.0', b: '^2.0.0' } }));
		await setChecked(project, ['a@^1.0.0', 'b@^2.0.0']);
		await writeFile(pkg, JSON.stringify({ dependencies: { a: '^1.0.0', b: '^2.0.0', lodash: '4.17.20' } }));

		// (1) lodash만 가고 결과 한 줄. 캐시는 package.json 폴더 기준이고 cwd 기준 파일은 없다
		const first = await changed(pkg, 'add');
		expect(first).toMatchObject({ code: 0, out: [] });
		expect(sentRefs()).toEqual(['lodash@4.17.20']);
		expect(await pending(project)).toEqual([LINE]);
		expect(await readdir(join(cache, 'vulnwatch'))).toEqual([basename(await cachePath(project, env(), home))]);

		// (2) 같은 내용으로 다시: 요청 없음
		sent.length = 0;
		await changed(pkg);
		expect(sent).toEqual([]);

		// (3) (a)만 비우면 세 개를 보내지만 같은 결과는 겹치지 않는다
		await setChecked(project, []);
		await changed(pkg);
		expect(await pending(project)).toEqual([LINE]);
		expect(new Set(sentRefs())).toEqual(new Set(['a@^1.0.0', 'b@^2.0.0', 'lodash@4.17.20']));

		// (4) 캐시가 없으면 첫 실행처럼 세 개, 한 줄이 다시
		sent.length = 0;
		await rm(cache, { recursive: true });
		await changed(pkg);
		expect(await pending(project)).toEqual([LINE]);
		expect(new Set(sentRefs())).toEqual(new Set(['a@^1.0.0', 'b@^2.0.0', 'lodash@4.17.20']));

		// (5) 깨진 package.json: 요청·출력 없음
		sent.length = 0;
		await writeFile(pkg, '{');
		expect(await changed(pkg)).toMatchObject({ code: 0, out: [] });
		expect(sent).toEqual([]);

		// (6) 범위 바뀜·별칭·다른 필드만, 레지스트리 값이 아닌 것은 보내지 않는다
		await writeFile(
			pkg,
			JSON.stringify({
				dependencies: { a: '^1.0.0', b: '^2.1.0', w: 'workspace:*', f: 'file:../f', g: 'github:o/r', u: 'https://x.example/u.tgz', l: './local', k: 'link:../k', al: 'npm:real-pkg@^1.0.0' },
				optionalDependencies: { o: '^1.0.0' },
				peerDependencies: { p: '^2.0.0' },
				bundleDependencies: ['bd'],
			}),
		);
		expect((await changed(pkg)).code).toBe(0);
		expect(sentRefs()).toEqual(['b@^2.1.0', 'real-pkg@^1.0.0', 'o@^1.0.0', 'p@^2.0.0']);
	});

	it('lock이 바뀌면 그 폴더 lock에서 (a)에 없는 이름@버전만 보낸다 (T104)', async () => {
		const lock = join(project, 'package-lock.json');
		const writeLock = () => writeFile(lock, lockText({ a: '1.1.0', b: '2.0.0', lodash: '4.17.20' }));
		await writeLock();
		await setChecked(project, ['a@1.0.0', 'b@2.0.0']);

		expect(await changed(lock)).toMatchObject({ code: 0, out: [] });
		expect(new Set(sentRefs())).toEqual(new Set(['lodash@4.17.20', 'a@1.1.0']));
		expect(await pending(project)).toEqual([LINE]);

		sent.length = 0;
		expect((await changed(lock)).out).toEqual([]);
		expect(sent).toEqual([]);

		// 깨진 lock·크기 초과: 건너뜀 한 줄, 캐시 그대로. lock이 사라졌으면 출력 없음
		const before = await readCacheFile(cache);
		await writeFile(lock, '{');
		expect((await changed(lock)).json).toEqual(SKIPPED);
		await truncate(lock, MAX_LOCK_BYTES + 1);
		expect((await changed(lock)).json).toEqual(SKIPPED);
		expect(await readCacheFile(cache)).toEqual(before);
		await rm(lock);
		expect((await changed(lock)).out).toEqual([]);
		expect(sent).toEqual([]);
	});

	it.each(['pnpm'] as const)('%s 프로젝트에서 lock이 바뀌면 그 매니저의 lock을 본다 (작업 89a)', async (name) => {
		const dir = join(project, name);
		await mkdir(dir);
		await cp(fixturePath('projects', name, `${PROJECTS[name]}.txt`), join(dir, PROJECTS[name]));
		await setChecked(dir, []);

		expect((await changed(join(dir, PROJECTS[name]))).code).toBe(0);
		expect(sentRefs()).toEqual(expect.arrayContaining(['lodash@4.17.20', 'lodash@4.17.21', '@types/node@20.11.0']));
	});

	it('FileChanged는 캐시에 있는 결과의 known_exploited를 덮지 않는다(다음 전체 검사에서 바뀐다) (T48)', async () => {
		const a = { verdict: 'vulnerable' as const, package: 'a', version: '1.0.0', id: 'GHSA-a', severity: 'HIGH', fixed: '1.0.1', known_exploited: false };
		server.use(
			http.post(`${SERVER}/api/check`, async ({ request }) => {
				sent.push(((await request.json()) as { packages: Sent[] }).packages);
				return HttpResponse.json({ results: [{ ...a, known_exploited: true }] });
			}),
		);
		const lock = join(project, 'package-lock.json');
		await writeFile(lock, lockText({ a: '1.0.0' }));
		await saveCache(await cachePath(project, env(), home), { checked: new Set(), findings: [a], shown: new Set(), scannedAt: 0 });

		await changed(lock);
		expect(sentRefs()).toEqual(['a@1.0.0']);
		expect((await readCacheFile(cache))?.findings).toEqual([a]);
	});

	it('서버 장애면 건너뜀 한 줄이고 (a)를 고치지 않는다', async () => {
		const lock = join(project, 'package-lock.json');
		await writeFile(lock, lockText({ lodash: '4.17.20' }));
		server.use(http.post(`${SERVER}/api/check`, () => new HttpResponse(null, { status: 500 })));
		expect((await changed(lock)).json).toEqual(SKIPPED);
		expect(await readCacheFile(cache)).toBeNull();
		server.resetHandlers();
	});
});
