import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { delay, http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { DEVICE_CODE, HARNESS_NODE, HOOK_LOGIN, lockText, loggedIn, NOW, readCacheFile, runHookCommand, SERVER } from '../../test/hook-harness';
import { MemoryStore } from '../../test/memory-store';
import type { Finding } from '../api/client';
import { type Cache, cachePath, loadCache, saveCache } from '../cache';
import { findingKey } from './output';
import { isOutdated, RESCAN_RETRY_MS, SCAN_COOLDOWN_MS } from './session-start';

const MINUTE = 60_000;
const kst = (text: string) => Date.parse(`${text}+09:00`);
// NOW는 2026-12-10 09:00 KST. 가장 최근 기준은 같은 날 06:00 KST다
const YESTERDAY = kst('2026-12-09T15:00:00');
const AFTER_REFRESH = kst('2026-12-10T07:00:00');

const finding = (name: string, extra: Partial<Finding> = {}): Finding => ({ verdict: 'vulnerable', package: name, version: '1.0.0', id: `ID-${name}`, severity: 'HIGH', fixed: null, known_exploited: false, ...extra });
const EVIL = finding('evil', { verdict: 'malicious', severity: null });
const EVIL_LINE = 'malicious evil@1.0.0 ID-evil';

describe('갱신 기준 시각 판정 (T1~T3)', () => {
	afterEach(() => vi.unstubAllEnvs());

	it.each(['UTC', 'Asia/Seoul', 'America/Los_Angeles'])('TZ=%s: 가장 최근 06:00 KST보다 이르거나 미래면 true', (tz) => {
		vi.stubEnv('TZ', tz);
		expect(Intl.DateTimeFormat().resolvedOptions().timeZone).toBe(tz);
		const cases: [string, string, boolean][] = [
			['2026-12-09T15:00:00', '2026-12-10T09:00:00', true],
			['2026-12-10T07:00:00', '2026-12-10T15:00:00', false],
			['2026-12-09T15:00:00', '2026-12-10T05:00:00', false],
			['2026-12-10T06:00:00.000', '2026-12-10T09:00:00', false],
			['2026-12-10T05:59:59.999', '2026-12-10T09:00:00', true],
			['2026-12-10T05:59:59.999', '2026-12-10T06:00:00.000', true],
			['2026-12-10T06:00:00.000', '2026-12-10T06:00:00.000', false],
			['2026-12-09T06:00:00.000', '2026-12-10T05:59:59.999', false],
			['2026-12-10T09:00:01', '2026-12-10T09:00:00', true],
		];
		for (const [scannedAt, now, expected] of cases) expect([scannedAt, now, isOutdated(kst(scannedAt), kst(now))]).toEqual([scannedAt, now, expected]);
		expect(isOutdated(0, NOW)).toBe(true);
	});
});

describe('프롬프트 자동 재검사', () => {
	let root: string;
	let project: string;
	let home: string;
	let cache: string;
	let results: Finding[];
	const sent: { packages: { name: string; version: string }[]; runtime?: unknown }[] = [];
	const server = setupServer();

	const store = (now = NOW) => {
		const memory = loggedIn();
		memory.entries.get(SERVER)!.expires_at = now + 3600_000;
		return memory;
	};
	const hook = (event: string, text: string, now = NOW, memory = store(now)) => runHookCommand(event, { cwd: project, prompt: text, session_id: 's1' }, { home, cache, now, store: memory });
	const prompt = (now?: number, memory?: MemoryStore) => hook('user-prompt-submit', 'hi', now, memory);
	const lines = (result: Awaited<ReturnType<typeof prompt>>) => result.json.map((j) => j.hookSpecificOutput?.additionalContext);
	const path = () => cachePath(project, { XDG_CACHE_HOME: cache }, home);
	const refs = ['evil@1.0.0', 'a@1.0.0'];
	const seed = async (over: Partial<Cache> = {}) =>
		saveCache(await path(), { checked: new Set(refs), findings: [], shown: new Set(), scannedAt: YESTERDAY, runtime: { node: HARNESS_NODE, project: null }, ...over });
	const writeLock = (packages: Record<string, string> = { evil: '1.0.0', a: '1.0.0' }) => writeFile(join(project, 'package-lock.json'), lockText(packages));
	const respond = (handler: () => Response | Promise<Response>) =>
		server.use(
			http.post(`${SERVER}/api/check`, async ({ request }) => {
				sent.push((await request.json()) as (typeof sent)[number]);
				return handler();
			}),
		);
	const fail = () => respond(() => new HttpResponse(null, { status: 500 }));

	beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
	beforeEach(async () => {
		root = await mkdtemp(join(tmpdir(), 'vulnwatch-cli-rescan-'));
		project = join(root, 'project');
		home = join(root, 'home');
		cache = join(root, 'cache');
		await mkdir(project);
		await writeLock();
		results = [];
		sent.length = 0;
		respond(() => HttpResponse.json({ results }));
		server.use(http.post(`${SERVER}/oauth/device/code`, () => HttpResponse.json(DEVICE_CODE)));
	});
	afterEach(async () => {
		server.resetHandlers();
		await rm(root, { recursive: true, force: true });
	});
	afterAll(() => server.close());

	it('기준 시각이 지났으면 lock 전체와 Node.js를 검사해 캐시를 새로 쓰고, 다음 프롬프트는 묻지 않는다 (T11, T12)', async () => {
		await writeFile(join(project, '.nvmrc'), '18\n');
		await seed({ findings: [finding('a')], runtime: { node: '20.0.0', project: null } });
		results = [EVIL];

		expect(lines(await prompt())).toEqual([EVIL_LINE]);
		const project18 = { version: '18', source: '.nvmrc' };
		expect(sent).toEqual([
			{
				packages: [
					{ name: 'evil', version: '1.0.0' },
					{ name: 'a', version: '1.0.0' },
				],
				runtime: { node: HARNESS_NODE, project: project18 },
			},
		]);
		expect(await readCacheFile(cache)).toMatchObject({ findings: [EVIL], scannedAt: NOW, runtime: { node: HARNESS_NODE, project: project18 } });

		expect(lines(await prompt())).toEqual([EVIL_LINE]);
		expect(sent).toHaveLength(1);
	});

	it.each(['캐시 없음', '{"checked":[],"scannedAt":0}', '{"checked":[]}'])('검사 기록이 없어도 검사한다: %s (T13)', async (text) => {
		if (text.startsWith('{')) {
			await seed();
			await writeFile(await path(), text);
		}
		await prompt();
		expect(sent).toHaveLength(1);
		expect((await readCacheFile(cache))?.scannedAt).toBe(NOW);
	});

	it('lock이 없으면 묻지 않고, 캐시 파일을 만들지 않고, 남은 경고만 낸다 (T14)', async () => {
		await rm(join(project, 'package-lock.json'));
		expect(await prompt()).toMatchObject({ code: 0, out: [] });
		expect(await readCacheFile(cache)).toBeNull();

		await seed({ findings: [EVIL] });
		const result = await prompt();
		expect(result.code).toBe(0);
		expect(lines(result)).toEqual([EVIL_LINE]);
		expect(sent).toEqual([]);
	});

	it('기준 시각 뒤에 검사했으면 lock·Node.js가 바뀌었거나 6시간이 지나도 캐시 결과만 낸다 (T15, T36)', async () => {
		await seed({ scannedAt: AFTER_REFRESH, findings: [EVIL] });
		expect(lines(await prompt())).toEqual([EVIL_LINE]);
		expect(lines(await prompt(kst('2026-12-10T15:00:00')))).toEqual([EVIL_LINE]);
		await writeLock({ evil: '1.0.0', a: '1.0.0', b: '1.0.0' });
		await prompt();
		await seed({ scannedAt: AFTER_REFRESH, runtime: { node: '20.0.0', project: null } });
		await prompt();
		expect(sent).toEqual([]);
	});

	it('새 취약점은 바로 보이고, 이미 보인 일반 취약은 다시 보이지 않는다 (T16, T17)', async () => {
		await seed();
		results = [finding('a')];
		const first = await prompt();
		expect(first.json).toHaveLength(1);
		expect(first.json[0]!.systemMessage).toContain('ID-a');
		expect(lines(first)).toEqual(['vulnerable a@1.0.0 ID-a HIGH']);

		const seen = { findings: [finding('a')], shown: new Set([findingKey(finding('a'))]) };
		await seed(seen);
		expect((await prompt()).out).toEqual([]);
		await seed(seen);
		results = [finding('a'), finding('evil')];
		expect(lines(await prompt())).toEqual(['vulnerable evil@1.0.0 ID-evil HIGH']);
		expect(sent).toHaveLength(3);
	});

	it('악성과 known_exploited 취약은 프롬프트마다 보인다 (T18)', async () => {
		await writeLock({ evil: '1.0.0', a: '1.0.0', k: '1.0.0' });
		await seed();
		results = [EVIL, finding('k', { known_exploited: true }), finding('a')];
		const always = `${EVIL_LINE}\nvulnerable k@1.0.0 ID-k HIGH known_exploited`;
		expect(lines(await prompt())).toEqual([`${always}\nvulnerable a@1.0.0 ID-a HIGH`]);
		expect(lines(await prompt())).toEqual([always]);
		expect(lines(await prompt())).toEqual([always]);
		expect(sent).toHaveLength(1);
	});

	it('낼 결과가 없으면 출력이 없다 (T19)', async () => {
		await seed();
		expect(await prompt()).toMatchObject({ code: 0, out: [] });
		expect(sent).toHaveLength(1);
	});

	it('간접 의존의 경유 이름(via)을 남긴다 (T37)', async () => {
		const packages = { '': { name: 'app', dependencies: { a: '^1.0.0' } }, 'node_modules/a': { version: '1.0.0', dependencies: { evil: '^1.0.0' } }, 'node_modules/evil': { version: '1.0.0' } };
		await writeFile(join(project, 'package-lock.json'), JSON.stringify({ name: 'app', lockfileVersion: 3, packages }));
		await seed();
		results = [finding('evil')];
		expect(lines(await prompt())).toEqual(['vulnerable evil@1.0.0 ID-evil HIGH via=a']);
		expect((await readCacheFile(cache))?.findings).toEqual([{ ...finding('evil'), via: ['a'] }]);
	});

	describe('실패', () => {
		it.each([
			['500', () => new HttpResponse(null, { status: 500 })],
			['연결 실패', () => HttpResponse.error()],
			['응답 없음', async () => (await delay(20_000), HttpResponse.json({ results: [] }))],
		])('%s: 건너뜀을 알리지 않고 기존 경고만 낸다 (T20)', async (_name, handler) => {
			await seed({ findings: [EVIL] });
			respond(handler);
			const began = Date.now();
			const result = await prompt();
			expect(Date.now() - began).toBeLessThan(9000);
			expect(result.code).toBe(0);
			expect(lines(result)).toEqual([EVIL_LINE]);
			expect(result.out[0]).not.toContain('Scan skipped');
			expect(result.json[0]!.decision).toBeUndefined();
			expect(sent).toHaveLength(1);
		}, 15_000);

		it('낼 경고도 없으면 출력이 없다 (T21)', async () => {
			fail();
			await seed();
			expect(await prompt()).toMatchObject({ code: 0, out: [] });
			await rm(cache, { recursive: true });
			expect(await prompt()).toMatchObject({ code: 0, out: [] });
			expect(sent).toHaveLength(2);
		});

		it('검사 기록은 그대로 두고 shown만 바뀐다 (T22)', async () => {
			fail();
			await seed({ findings: [finding('a')] });
			const before = (await loadCache(await path()))!;
			await prompt();
			const after = (await loadCache(await path()))!;
			expect(after).toEqual({ ...before, shown: new Set([findingKey(finding('a'))]), rescanAt: NOW });
		});

		it('로그인이 만료됐으면 막지 않는 로그인 안내만 낸다 (T23)', async () => {
			respond(() => new HttpResponse(null, { status: 401 }));
			server.use(http.post(`${SERVER}/oauth/token`, () => HttpResponse.json({ error: 'invalid_grant' }, { status: 400 })));
			await seed({ findings: [EVIL] });
			const { code, json } = await prompt();
			expect(code).toBe(0);
			expect(json).toHaveLength(1);
			expect(json[0]!.systemMessage).toContain(HOOK_LOGIN);
			expect(json[0]!.decision).toBeUndefined();
			expect(await readCacheFile(cache)).toMatchObject({ findings: [EVIL], scannedAt: YESTERDAY, runtime: { node: HARNESS_NODE, project: null } });
		});

		it('lock을 읽지 못하면 묻지 않고 기존 경고만 낸다 (T24)', async () => {
			await writeFile(join(project, 'package-lock.json'), '{');
			expect((await prompt()).out).toEqual([]);
			await seed({ findings: [EVIL] });
			expect(lines(await prompt())).toEqual([EVIL_LINE]);
			expect(sent).toEqual([]);
		});

		it('토큰을 재발급하지 못하면 검사 없이 기존 경고만 낸다 (T39)', async () => {
			server.use(http.post(`${SERVER}/oauth/token`, () => new HttpResponse(null, { status: 500 })));
			await seed({ findings: [EVIL] });
			const result = await prompt(NOW, store(NOW - 2 * 3600_000));
			expect(result.code).toBe(0);
			expect(lines(result)).toEqual([EVIL_LINE]);
			expect(sent).toEqual([]);
		});
	});

	describe('재시도 제한', () => {
		it('실패한 뒤 10분 동안 다시 시도하지 않는다. 캐시가 없던 프로젝트도 같다 (T25, T27)', async () => {
			fail();
			await prompt();
			expect(await readCacheFile(cache)).toMatchObject({ rescanAt: NOW, scannedAt: 0 });
			await prompt();
			await prompt(NOW + RESCAN_RETRY_MS - 1);
			expect(sent).toHaveLength(1);
			await prompt(NOW + RESCAN_RETRY_MS);
			expect(sent).toHaveLength(2);
		});

		it('성공한 시도에도 적용한다 (T25)', async () => {
			await seed({ scannedAt: kst('2026-12-08T15:00:00') });
			await prompt(kst('2026-12-10T05:55:00'));
			await prompt(kst('2026-12-10T06:01:00'));
			expect(sent).toHaveLength(1);
			await prompt(kst('2026-12-10T06:05:00'));
			expect(sent).toHaveLength(2);
		});

		it('시도 시각이 미래면 제한하지 않는다 (T26)', async () => {
			await seed({ rescanAt: NOW + 1000 });
			await prompt();
			expect(sent).toHaveLength(1);
		});

		it.each([
			['session-start', ''],
			['user-prompt-submit', '/vulnwatch:scan'],
		])('%s %s는 제한을 받지 않는다 (T28)', async (event, text) => {
			await seed({ rescanAt: NOW - MINUTE });
			await hook(event, text);
			expect(sent).toHaveLength(1);
			expect((await readCacheFile(cache))?.scannedAt).toBe(NOW);
		});
	});

	describe('SessionStart·/vulnwatch:scan의 재사용 조건', () => {
		it('6시간·5분 안이어도 06:00 KST가 지났으면 검사한다 (T7, T8)', async () => {
			await seed({ scannedAt: kst('2026-12-10T05:00:00') });
			await hook('session-start', '');
			expect(sent).toHaveLength(1);
			expect((await readCacheFile(cache))?.scannedAt).toBe(NOW);

			await seed({ scannedAt: kst('2026-12-10T05:58:00') });
			const { json } = await hook('user-prompt-submit', '/vulnwatch:scan', kst('2026-12-10T06:01:00'));
			expect(sent).toHaveLength(2);
			expect(json[0]!.stopReason).not.toContain('reusing the results');
		});

		it('scan은 5분 경계와 Node.js 조건을 그대로 지킨다 (T10)', async () => {
			await seed({ scannedAt: NOW - SCAN_COOLDOWN_MS + 1 });
			expect((await hook('user-prompt-submit', '/vulnwatch:scan')).json[0]!.stopReason).toContain('reusing the results');
			expect(sent).toEqual([]);
			await seed({ scannedAt: NOW - SCAN_COOLDOWN_MS });
			await hook('user-prompt-submit', '/vulnwatch:scan');
			expect(sent).toHaveLength(1);
			await seed({ scannedAt: NOW - MINUTE, runtime: { node: '20.0.0', project: null } });
			await hook('user-prompt-submit', '/vulnwatch:scan');
			expect(sent).toHaveLength(2);
		});
	});

	it('로그인 명령과 로그인 전 프롬프트는 검사하지 않는다 (T33)', async () => {
		await seed();
		server.use(http.post(`${SERVER}/oauth/token`, () => HttpResponse.json({ access_token: 'new', refresh_token: 'r2', expires_in: 3600, token_type: 'Bearer' })));
		for (const command of ['/vulnwatch:login', '/vulnwatch:status']) expect((await hook('user-prompt-submit', command)).json[0]!.continue).toBe(false);
		const memory = new MemoryStore();
		server.use(http.post(`${SERVER}/oauth/token`, () => HttpResponse.json({ error: 'authorization_pending' }, { status: 400 })));
		const [blocked] = (await prompt(NOW, memory)).json;
		expect(blocked!.decision).toBe('block');
		expect(blocked!.reason).toContain(HOOK_LOGIN);
		expect((await prompt(NOW, memory)).out).toEqual([]);
		expect(sent).toEqual([]);
	});

	it.each([
		['악성', 200],
		['장애', 500],
	])('연동 직후 프롬프트는 한 번만 검사한다: %s (T32)', async (_name, status) => {
		const memory = new MemoryStore();
		server.use(http.post(`${SERVER}/oauth/token`, () => HttpResponse.json({ error: 'authorization_pending' }, { status: 400 })));
		await prompt(NOW, memory);
		server.use(http.post(`${SERVER}/oauth/token`, () => HttpResponse.json({ access_token: 'new', refresh_token: 'r2', expires_in: 3600, token_type: 'Bearer' })));
		results = [EVIL];
		if (status === 500) fail();
		const result = await prompt(NOW + MINUTE, memory);
		expect(result.json).toHaveLength(1);
		if (status === 500) expect(result.json).toEqual([{ systemMessage: '\nScan skipped' }]);
		else expect(lines(result)).toEqual([EVIL_LINE]);
		expect(sent).toHaveLength(1);
	});

	it('FileChanged는 시도 시각과 마지막 검사 시각을 바꾸지 않는다 (T34)', async () => {
		await seed({ rescanAt: NOW - MINUTE });
		await writeLock({ evil: '1.0.0', a: '1.0.0', b: '1.0.0' });
		await runHookCommand('file-changed', { cwd: project, file_path: join(project, 'package-lock.json'), event: 'change' }, { home, cache });
		expect(sent.map((s) => s.packages)).toEqual([[{ name: 'b', version: '1.0.0' }]]);
		expect(await readCacheFile(cache)).toMatchObject({ rescanAt: NOW - MINUTE, scannedAt: YESTERDAY });
	});

	it('SessionStart 실패는 지금처럼 알리고 캐시를 만들지 않는다 (T35)', async () => {
		fail();
		expect((await hook('session-start', '')).json).toEqual([{ systemMessage: '\nScan skipped' }]);
		expect(await readCacheFile(cache)).toBeNull();
	});
});
