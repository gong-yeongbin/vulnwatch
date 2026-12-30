import { cp, mkdir, mkdtemp, readFile, rm, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { delay, http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { DEVICE_CODE, HOOK_LOGIN, lockText, NOW, readCacheFile, runHookCommand, SERVER } from '../../test/hook-harness';
import { fakeJwt, MemoryStore } from '../../test/memory-store';
import { type Io, run } from '../cli/run';
import { Link } from './link';
import { DEVICE_CODE_GRANT } from './oauth';
import { Session } from './session';

const NEW = fakeJwt({ email: 'dev@example.com' });
const EVIL = { verdict: 'malicious', package: 'evil', version: '1.0.0', id: 'MAL-1', severity: null, fixed: null, known_exploited: false };
const EVIL_LINE = 'malicious evil@1.0.0 MAL-1';
const UNREACHABLE = [{ continue: false, stopReason: '\nCould not reach the server to start login. Try again later' }];
const CONNECTED = [{ continue: false, stopReason: '\nAlready connected to vulnwatch: dev@example.com' }];

type Reply = () => Response | Promise<Response>;
const issue: Reply = () => HttpResponse.json({ access_token: NEW, refresh_token: 'r2', expires_in: 3600, token_type: 'Bearer' });
const refuse =
	(error: string): Reply =>
	() =>
		HttpResponse.json({ error }, { status: 400 });
const down: Reply = () => new HttpResponse(null, { status: 503 });
const offline: Reply = () => HttpResponse.error();
const hang: Reply = async () => (await delay(20_000), new HttpResponse(null, { status: 500 }));

describe('로그인 만료·폐기 뒤 링크 승인 적용', () => {
	let root: string;
	let home: string;
	let cache: string;
	let project: string;
	// 서버 흉내: grant별 응답, 서버가 받아 주는 access 토큰, 검사 결과
	let device: Reply;
	let refresh: Reply;
	let issueLink: Reply;
	let check: Reply | null;
	let accepted: string[];
	let results: unknown[];
	const calls = { device: 0, refresh: 0, link: 0, checks: [] as string[] };
	const server = setupServer(
		http.post(`${SERVER}/oauth/token`, async ({ request }) => {
			const kind = new URLSearchParams(await request.text()).get('grant_type') === DEVICE_CODE_GRANT ? 'device' : 'refresh';
			calls[kind]++;
			return kind === 'device' ? device() : refresh();
		}),
		http.post(`${SERVER}/oauth/device/code`, () => {
			calls.link++;
			return issueLink();
		}),
		http.post(`${SERVER}/api/check`, ({ request }) => {
			const token = request.headers.get('authorization')!.replace('Bearer ', '');
			calls.checks.push(token);
			if (check) return check();
			return accepted.includes(token) ? HttpResponse.json({ results }) : new HttpResponse(null, { status: 401 });
		}),
	);

	const stored = (expiresAt: number) => {
		const store = new MemoryStore();
		store.entries.set(SERVER, { access_token: 'old', refresh_token: 'r1', expires_at: expiresAt, email: null });
		return store;
	};
	const EXPIRED = NOW - 1000;
	const FRESH = NOW + 3600_000;
	// 만료: access 만료 + 재발급 거부. 폐기: access 만료 시각은 남았지만 서버가 401 + 재발급 거부
	const states: [string, number][] = [
		['만료', EXPIRED],
		['폐기', FRESH],
	];
	const tokenOf = (store: MemoryStore) => store.entries.get(SERVER)?.access_token;
	const pendingFile = (dir = home) => join(dir, '.config', 'vulnwatch', 'pending.json');
	const wait = async (expiresAt = NOW + 300_000) => {
		await mkdir(join(home, '.config', 'vulnwatch'), { recursive: true });
		await writeFile(pendingFile(), JSON.stringify({ [SERVER]: { device_code: 'dc', user_code: 'BCDF-GHJK', url: DEVICE_CODE.verification_uri_complete, expires_at: expiresAt } }));
	};
	const pending = async (dir = home) => (JSON.parse(await readFile(pendingFile(dir), 'utf8').catch(() => '{}')) as Record<string, unknown>)[SERVER];
	const hook = (event: string, store: MemoryStore, prompt = 'hi', cwd = project) => runHookCommand(event, { cwd, prompt, session_id: 's1' }, { home, cache, store });
	const prompt = (store: MemoryStore, text?: string, cwd?: string) => hook('user-prompt-submit', store, text, cwd);
	const start = (store: MemoryStore) => hook('session-start', store);
	const lines = (result: Awaited<ReturnType<typeof hook>>) => result.json.map((j) => j.hookSpecificOutput?.additionalContext);
	const reset = async () => {
		await rm(home, { recursive: true, force: true });
		await rm(cache, { recursive: true, force: true });
		Object.assign(calls, { device: 0, refresh: 0, link: 0, checks: [] });
	};
	// 기다리는 시간이 긴 훅들을 동시에 돌리려고 홈·캐시 폴더를 따로 쓴다(지금 홈의 내용을 복사)
	const separate = async (event: string, store: MemoryStore) => {
		const dir = await mkdtemp(join(root, 'h-'));
		await mkdir(home, { recursive: true });
		await cp(home, dir, { recursive: true });
		return { home: dir, ...(await runHookCommand(event, { cwd: project, prompt: 'hi', session_id: 's1' }, { home: dir, cache: join(dir, 'cache'), store })) };
	};
	const within9s = async <T>(work: Promise<T>): Promise<T> => {
		const began = Date.now();
		const result = await work;
		expect(Date.now() - began).toBeLessThan(9000);
		return result;
	};

	beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
	beforeEach(async () => {
		root = await mkdtemp(join(tmpdir(), 'vulnwatch-relogin-'));
		home = join(root, 'home');
		cache = join(root, 'cache');
		project = join(root, 'project');
		await mkdir(project);
		await writeFile(join(project, 'package-lock.json'), lockText({ evil: '1.0.0' }));
		await reset();
		device = refuse('authorization_pending');
		refresh = refuse('invalid_grant');
		issueLink = () => HttpResponse.json(DEVICE_CODE);
		check = null;
		accepted = [NEW];
		results = [EVIL];
	});
	afterEach(() => rm(root, { recursive: true, force: true }));
	afterAll(() => server.close());

	describe('승인 뒤 (R1)', () => {
		it.each(states)('%s: 첫 프롬프트가 새 토큰을 저장하고 그 토큰으로 검사해 결과를 낸다 (T4, T5)', async (_name, expiresAt) => {
			const store = stored(expiresAt);
			await wait();
			device = issue;
			expect(lines(await prompt(store))).toEqual([EVIL_LINE]);
			expect(tokenOf(store)).toBe(NEW);
			expect(await pending()).toBeUndefined();
			expect(lines(await prompt(store))).toEqual([EVIL_LINE]);
			expect(calls).toEqual({ device: 1, refresh: 0, link: 0, checks: [NEW] });
		});

		it.each(states)('%s: SessionStart가 먼저 와도 새 토큰으로 검사하고 다음 프롬프트가 결과를 낸다 (T6)', async (_name, expiresAt) => {
			const store = stored(expiresAt);
			await wait();
			device = issue;
			expect((await start(store)).out).toEqual([]);
			expect(tokenOf(store)).toBe(NEW);
			expect(calls.checks).toEqual([NEW]);
			expect((await readCacheFile(cache))?.findings).toEqual([EVIL]);
			expect(lines(await prompt(store))).toEqual([EVIL_LINE]);
		});

		it('낼 결과가 없으면 연결 안내를 낸다 (T7)', async () => {
			device = issue;
			results = [];
			for (const cwd of [root, project]) {
				await reset();
				await wait();
				const store = stored(EXPIRED);
				expect((await prompt(store, 'hi', cwd)).json).toEqual([{ systemMessage: '\nConnected to vulnwatch' }]);
				expect(tokenOf(store)).toBe(NEW);
			}
		});

		it('안내 → 승인 → 프롬프트까지 링크는 하나이고, 승인 뒤에는 로그인 안내가 없다 (T8)', async () => {
			const store = stored(EXPIRED);
			expect((await start(store)).json).toEqual([{ systemMessage: `\n${HOOK_LOGIN}` }]);
			await prompt(store);
			expect(tokenOf(store)).toBe('old');
			device = issue;
			expect(lines(await prompt(store))).toEqual([EVIL_LINE]);
			expect(tokenOf(store)).toBe(NEW);
			expect(lines(await prompt(store))).toEqual([EVIL_LINE]);
			expect(calls.link).toBe(1);
		});

		it('FileChanged와 /vulnwatch:scan도 승인된 토큰을 쓴다 (T26)', async () => {
			device = issue;
			await wait();
			const changed = stored(EXPIRED);
			const result = await runHookCommand('file-changed', { cwd: project, file_path: join(project, 'package-lock.json'), event: 'change' }, { home, cache, store: changed });
			expect(result.out).toEqual([]);
			expect((await readCacheFile(cache))?.findings).toEqual([EVIL]);
			expect(tokenOf(changed)).toBe(NEW);
			expect(calls.checks).toEqual([NEW]);

			await reset();
			await wait();
			const scanned = stored(EXPIRED);
			const { json } = await prompt(scanned, '/vulnwatch:scan');
			expect(json[0]!.stopReason).toContain('MAL-1');
			expect(json[0]!.stopReason).not.toContain(HOOK_LOGIN);
			expect(tokenOf(scanned)).toBe(NEW);
			expect(calls.checks).toEqual([NEW]);
		});
	});

	describe('기존 로그인 유지 (R2)', () => {
		it('기다리는 요청이 없으면 승인을 묻지 않는다 (T9)', async () => {
			accepted = ['old', NEW];
			expect((await start(stored(FRESH))).out).toEqual([]);
			expect(calls).toEqual({ device: 0, refresh: 0, link: 0, checks: ['old'] });

			await reset();
			refresh = issue;
			expect((await start(stored(EXPIRED))).out).toEqual([]);
			expect(calls).toEqual({ device: 0, refresh: 1, link: 0, checks: [NEW] });

			await reset();
			refresh = refuse('invalid_grant');
			expect((await start(stored(EXPIRED))).json).toEqual([{ systemMessage: `\n${HOOK_LOGIN}` }]);
			expect(calls).toEqual({ device: 0, refresh: 1, link: 1, checks: [] });
		});

		it.each([
			['authorization_pending', refuse('authorization_pending')],
			['slow_down', refuse('slow_down')],
			['503', down],
			['연결 실패', offline],
		])('승인 확인이 %s면 저장된 토큰으로 검사하고 요청은 남는다 (T10)', async (_name, reply) => {
			device = reply;
			refresh = issue;
			accepted = ['old', NEW];
			for (const [expiresAt, token] of [
				[FRESH, 'old'],
				[EXPIRED, NEW],
			] as const) {
				await reset();
				await wait();
				const before = await pending();
				expect((await start(stored(expiresAt))).out).toEqual([]);
				expect(calls.checks).toEqual([token]);
				expect(await pending()).toEqual(before);
			}
		});

		it('승인 전이고 재발급이 거부되면 같은 링크를 안내한다 (T11)', async () => {
			await wait();
			expect((await start(stored(EXPIRED))).json).toEqual([{ systemMessage: `\n${HOOK_LOGIN}` }]);
			expect(calls.link).toBe(0);
			expect(await pending()).toBeDefined();
		});

		it.each([
			['만료 시각 지남', NOW - 1, refuse('authorization_pending'), 0],
			['access_denied', NOW + 300_000, refuse('access_denied'), 1],
			['expired_token', NOW + 300_000, refuse('expired_token'), 1],
		])('링크가 끝났으면(%s) 요청을 지우고 저장된 토큰으로 검사한다 (T12)', async (_name, expiresAt, reply, asked) => {
			device = reply;
			accepted = ['old'];
			await wait(expiresAt);
			expect((await start(stored(FRESH))).out).toEqual([]);
			expect(await pending()).toBeUndefined();
			expect(calls).toEqual({ device: asked, refresh: 0, link: 0, checks: ['old'] });
		});

		it('훅 한 번에 승인 확인은 한 번만 보낸다 (T14)', async () => {
			accepted = ['old'];
			await wait();
			expect(lines(await prompt(stored(FRESH)))).toEqual([EVIL_LINE]);
			expect(calls).toEqual({ device: 1, refresh: 0, link: 0, checks: ['old'] });
		});
	});

	describe('훅 제한 시간 (R1, R2)', () => {
		it('재발급이 늦게 거부되고 링크 요청이 응답하지 않아도 제시간에 끝난다 (T1)', async () => {
			refresh = async () => (await delay(4500), HttpResponse.json({ error: 'invalid_grant' }, { status: 400 }));
			issueLink = hang;
			const [prompted, started] = await within9s(Promise.all([separate('user-prompt-submit', stored(EXPIRED)), separate('session-start', stored(EXPIRED))]));
			expect(prompted.code).toBe(0);
			expect(prompted.json[0]!.decision).toBe('block');
			expect(prompted.json[0]!.reason).toContain('Could not reach the vulnwatch server');
			expect(started.code).toBe(0);
			expect(started.json[0]!.systemMessage).toContain('vulnwatch login required; scan skipped');
		}, 15_000);

		it('잠금을 기다린 뒤 재발급이 응답하지 않아도 제시간에 끝난다 (T2)', async () => {
			refresh = hang;
			const dir = join(home, '.config', 'vulnwatch');
			await mkdir(dir, { recursive: true });
			await writeFile(join(dir, 'refresh.lock'), '');
			const release = delay(7000).then(() => unlink(join(dir, 'refresh.lock')));
			const store = stored(EXPIRED);
			expect(await within9s(prompt(store))).toMatchObject({ code: 0, out: [] });
			await release;
			expect(calls.refresh).toBe(1);
			expect(tokenOf(store)).toBe('old');
		}, 15_000);

		it('남은 시간이 없으면 보내지 않는다 (T3)', async () => {
			const past = Date.now() - 1;
			const link = new Link(SERVER, home, () => NOW, past);
			expect(await link.start()).toBeNull();
			await wait();
			expect(await link.complete()).toEqual({ kind: 'waiting' });
			expect(await pending()).toBeDefined();
			expect(await new Session(SERVER, stored(EXPIRED), () => NOW, null, null, past).accessToken()).toEqual({ kind: 'unavailable' });
			expect(calls).toEqual({ device: 0, refresh: 0, link: 0, checks: [] });
		});

		it('승인 확인·재발급·검사가 모두 응답하지 않아도 제시간에 끝난다 (T13)', async () => {
			device = hang;
			refresh = hang;
			check = hang;
			await wait();
			const before = await pending();
			const runs = states.flatMap(([, expiresAt]) => (['user-prompt-submit', 'session-start'] as const).map((event) => ({ event, store: stored(expiresAt) })));
			const done = await within9s(Promise.all(runs.map(({ event, store }) => separate(event, store))));
			for (const [i, { event, store }] of runs.entries()) {
				expect(done[i]!.code).toBe(0);
				expect(done[i]!.json).toEqual(event === 'session-start' ? [{ systemMessage: '\nScan skipped' }] : []);
				expect(tokenOf(store)).toBe('old');
				expect(await pending(done[i]!.home)).toEqual(before);
			}
		}, 15_000);

		it('/vulnwatch:login도 제시간에 끝난다 (T20)', async () => {
			device = hang;
			refresh = hang;
			await wait();
			const store = stored(FRESH);
			const result = await within9s(prompt(store, '/vulnwatch:login'));
			expect(result.code).toBe(0);
			expect(result.json).toEqual(UNREACHABLE);
			expect(tokenOf(store)).toBe('old');
		}, 15_000);

		it('끝 시각이 없으면(터미널 명령) 요청 하나를 5초 기다린다 (T24)', async () => {
			refresh = hang;
			const began = Date.now();
			expect(await new Session(SERVER, stored(EXPIRED), () => NOW).accessToken()).toEqual({ kind: 'unavailable' });
			expect(Date.now() - began).toBeGreaterThan(4900);
			expect(Date.now() - began).toBeLessThan(6000);
		}, 10_000);
	});

	describe('/vulnwatch:login (R3)', () => {
		const login = (store: MemoryStore) => prompt(store, '/vulnwatch:login');
		const LINK = [{ continue: false, stopReason: `\n${HOOK_LOGIN}` }];
		const URL_ = DEVICE_CODE.verification_uri_complete;

		it.each([FRESH, EXPIRED])('재발급되면 새 토큰을 저장하고 계정을 알린다 (T15)', async (expiresAt) => {
			refresh = issue;
			const store = stored(expiresAt);
			const { json, opened } = await login(store);
			expect(json).toEqual(CONNECTED);
			expect(opened).toEqual([]);
			expect(tokenOf(store)).toBe(NEW);
			expect(calls).toMatchObject({ device: 0, refresh: 1, link: 0 });
		});

		it('재발급이 거부되면 링크를 내고 브라우저를 연다. 기다리는 요청이 있으면 같은 링크 (T16)', async () => {
			const store = stored(FRESH);
			expect(await login(store)).toMatchObject({ json: LINK, opened: [URL_] });
			expect(calls.link).toBe(1);
			expect(await login(store)).toMatchObject({ json: LINK, opened: [URL_] });
			expect(calls.link).toBe(1);
		});

		it.each([...states, ['저장된 토큰 없음', null] as const])('%s: 이미 승인된 링크면 토큰을 저장하고 계정을 알린다 (T17, T19)', async (_name, expiresAt) => {
			device = issue;
			await wait();
			const store = expiresAt === null ? new MemoryStore() : stored(expiresAt);
			const { json, opened } = await login(store);
			expect(json).toEqual(CONNECTED);
			expect(opened).toEqual([]);
			expect(tokenOf(store)).toBe(NEW);
			expect(await pending()).toBeUndefined();
		});

		it.each([
			['500', () => new HttpResponse(null, { status: 500 })],
			['연결 실패', offline],
		])('서버에 닿지 못하면(%s) 연결됐다고 하지 않는다 (T18)', async (_name, reply: Reply) => {
			device = reply;
			refresh = reply;
			for (const waiting of [false, true]) {
				await reset();
				if (waiting) await wait();
				const store = stored(FRESH);
				expect(await login(store)).toMatchObject({ json: UNREACHABLE, opened: [] });
				expect(tokenOf(store)).toBe('old');
			}
		});

		it('저장된 토큰이 없으면 지금처럼 링크를, 서버에 닿지 못하면 다시 시도 안내를 낸다 (T19)', async () => {
			const store = new MemoryStore();
			expect(await login(store)).toMatchObject({ json: LINK, opened: [URL_] });
			expect(await login(store)).toMatchObject({ json: LINK, opened: [URL_] });
			expect(calls.link).toBe(1);
			await reset();
			issueLink = offline;
			expect(await login(store)).toMatchObject({ json: UNREACHABLE, opened: [] });
		});
	});

	describe('/vulnwatch:status (R4)', () => {
		const status = async (store: MemoryStore) => (await prompt(store, '/vulnwatch:status')).json[0]!.stopReason!;

		it.each([FRESH, EXPIRED])('저장된 토큰이 있어도 기다리는 링크를 함께 낸다 (T21)', async (expiresAt) => {
			await wait();
			const text = await status(stored(expiresAt));
			for (const part of ['Account:', 'Access token expires:', 'Stored in:', HOOK_LOGIN]) expect(text).toContain(part);
			expect(calls).toEqual({ device: 0, refresh: 0, link: 0, checks: [] });
		});

		it('유효한 요청이 없으면 링크를 내지 않는다 (T22)', async () => {
			expect(await status(stored(FRESH))).not.toContain(HOOK_LOGIN);
			expect(await status(new MemoryStore())).toBe('\nNot logged in. Run /vulnwatch:login to log in');
			await wait(NOW - 1);
			const text = await status(stored(FRESH));
			expect(text).toContain('Account:');
			expect(text).not.toContain(HOOK_LOGIN);
			await wait();
			expect(await status(new MemoryStore())).toBe(`\nNot logged in. Run /vulnwatch:login to log in\n${HOOK_LOGIN}`);
			expect(calls).toEqual({ device: 0, refresh: 0, link: 0, checks: [] });
		});
	});

	it('터미널 scan·status는 훅 로그인 요청을 보지 않는다 (T24)', async () => {
		await wait();
		device = issue;
		const out: string[] = [];
		const io: Io = { out: (l) => out.push(l), err: (l) => out.push(l), env: { VULNWATCH_URL: SERVER }, cwd: project, store: stored(EXPIRED), sleep: () => Promise.resolve(), now: () => NOW, stdin: () => Promise.resolve(''), home, openUrl: () => false, nodeVersion: '24.1.0' };
		expect(await run(['scan'], io)).toBe(0);
		expect(out).toEqual(['Login required; scan skipped. Run vulnwatch login to log in']);
		out.length = 0;
		await run(['status'], io);
		expect(out.join('\n')).toContain('Account:');
		expect(out.join('\n')).not.toContain(DEVICE_CODE.user_code);
		expect(calls.device).toBe(0);
	});
});
