import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { DEVICE_CODE, HOOK_LOGIN, lockText, loggedIn, NOW, runHookCommand, SERVER } from '../../test/hook-harness';
import { MemoryStore } from '../../test/memory-store';
import { login } from '../cli/login';
import { Link } from './link';
import { userAgent } from './oauth';
import { Session } from './session';

const fakeJwt = (payload: object) => `h.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.s`;
const TOKENS = { access_token: fakeJwt({ email: 'dev@example.com' }), refresh_token: 'r', expires_in: 3600, token_type: 'Bearer' };

// 서버 흉내: 기기 코드 발급 횟수를 세고, 폴링 응답은 tokenResponse가 정한다
let issued = 0;
let tokenResponse: () => Response = () => HttpResponse.json({ error: 'authorization_pending' }, { status: 400 });
let checked: string[][] = [];
let agents: (string | null)[] = [];
const server = setupServer(
	http.post(`${SERVER}/oauth/device/code`, ({ request }) => {
		issued += 1;
		agents.push(request.headers.get('user-agent'));
		return HttpResponse.json({ ...DEVICE_CODE, device_code: `dc-${issued}` });
	}),
	http.post(`${SERVER}/oauth/token`, () => tokenResponse()),
	http.post(`${SERVER}/api/check`, async ({ request }) => {
		const body = (await request.json()) as { packages: { name: string }[] };
		checked.push(body.packages.map((p) => p.name));
		return HttpResponse.json({ results: [{ verdict: 'malicious', package: 'evil', version: '1.0.0', id: 'MAL-1', severity: null, fixed: null, known_exploited: false }] });
	}),
);

let home: string;
let cache: string;
let now = NOW;
const pendingFile = () => join(home, '.config', 'vulnwatch', 'pending.json');
const readPending = async () => JSON.parse(await readFile(pendingFile(), 'utf8')) as Record<string, Record<string, unknown>>;
const URL_ = DEVICE_CODE.verification_uri_complete;

beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterAll(() => server.close());
beforeEach(async () => {
	home = await mkdtemp(join(tmpdir(), 'vulnwatch-link-'));
	cache = await mkdtemp(join(tmpdir(), 'vulnwatch-link-cache-'));
	issued = 0;
	checked = [];
	now = NOW;
	tokenResponse = () => HttpResponse.json({ error: 'authorization_pending' }, { status: 400 });
});
afterEach(async () => {
	server.resetHandlers();
	await rm(home, { recursive: true, force: true });
	await rm(cache, { recursive: true, force: true });
});

describe('Link: 훅 로그인 요청', () => {
	it('요청을 만들어 서버 주소별로 기기 코드·사용자 코드·링크·만료 시각만 저장한다(파일 600). 유효한 요청이 있으면 같은 링크를 created false로', async () => {
		const link = new Link(SERVER, home, () => now);
		expect(await link.pending()).toBeNull();
		agents = [];
		expect(await link.start()).toEqual({ user_code: 'BCDF-GHJK', url: URL_, created: true });
		expect(await link.start()).toEqual({ user_code: 'BCDF-GHJK', url: URL_, created: false });
		expect(issued).toBe(1);
		// 승인 화면의 기기 정보: OS·CPU·Node 버전만
		expect(agents).toEqual([userAgent(process.platform, process.arch, process.versions.node)]);
		expect(await readPending()).toEqual({ [SERVER]: { device_code: 'dc-1', user_code: 'BCDF-GHJK', url: URL_, expires_at: NOW + 300_000 } });
		expect((await stat(pendingFile())).mode & 0o777).toBe(0o600);

		now = NOW + 300_000;
		expect(await link.pending()).toBeNull();
		expect((await link.start())?.created).toBe(true);
		expect(issued).toBe(2);
	});

	it('링크(verification_uri_complete)가 없으면 verification_uri를 쓴다. 발급 실패·형식 오류면 저장하지 않고 null', async () => {
		const link = new Link(SERVER, home, () => now);
		server.use(http.post(`${SERVER}/oauth/device/code`, () => HttpResponse.json({ ...DEVICE_CODE, verification_uri_complete: undefined })));
		expect(await link.start()).toEqual({ user_code: 'BCDF-GHJK', url: `${SERVER}/device`, created: true });
		await link.clear();
		for (const response of [HttpResponse.json({ error: 'invalid_client' }, { status: 401 }), HttpResponse.json({ ...DEVICE_CODE, user_code: 1 })]) {
			server.use(http.post(`${SERVER}/oauth/device/code`, () => response.clone()));
			expect(await link.start()).toBeNull();
			expect(await link.pending()).toBeNull();
		}
	});

	it('승인 전·간격 초과·서버 장애는 waiting(요청 유지), 승인되면 linked, 만료·거부·잘못된 응답이면 요청을 지우고 none', async () => {
		const link = new Link(SERVER, home, () => now);
		expect(await link.complete()).toEqual({ kind: 'none' });
		await link.start();
		for (const response of [
			() => HttpResponse.json({ error: 'authorization_pending' }, { status: 400 }),
			() => HttpResponse.json({ error: 'slow_down' }, { status: 400 }),
			() => HttpResponse.json({}, { status: 503 }),
			() => HttpResponse.error(),
		]) {
			tokenResponse = response;
			expect(await link.complete()).toEqual({ kind: 'waiting' });
		}
		tokenResponse = () => HttpResponse.json(TOKENS);
		expect(await link.complete()).toMatchObject({ kind: 'linked', credentials: { refresh_token: 'r', email: 'dev@example.com', expires_at: NOW + 3600_000 } });
		expect(await link.pending()).toBeNull();

		for (const response of [() => HttpResponse.json({ error: 'access_denied' }, { status: 400 }), () => HttpResponse.json({ access_token: 1 })]) {
			await link.start();
			tokenResponse = response;
			expect(await link.complete()).toEqual({ kind: 'none' });
			expect(await link.pending()).toBeNull();
		}

		await link.start();
		now = NOW + 300_000;
		expect(await link.complete()).toEqual({ kind: 'none' });
		expect(Object.keys(await readPending())).toEqual([]);
	});

	it('다른 서버 주소의 요청은 건드리지 않고, 깨진 파일·옛 형식은 없는 것으로 본다', async () => {
		const link = new Link(SERVER, home, () => now);
		await link.start();
		await writeFile(pendingFile(), JSON.stringify({ ...(await readPending()), 'https://other.example': { device_code: 'x', expires_at: NOW + 1 } }));
		await link.clear();
		await link.clear();
		expect(Object.keys(await readPending())).toEqual(['https://other.example']);

		await writeFile(pendingFile(), JSON.stringify({ [SERVER]: { device_code: 'x', expires_at: NOW + 1000 } }));
		expect(await link.pending()).toBeNull();
		await writeFile(pendingFile(), '[1]');
		expect(await link.pending()).toBeNull();
		await writeFile(pendingFile(), '{');
		expect(await link.pending()).toBeNull();
	});

	it('Session: 저장된 토큰이 없으면 요청으로 토큰을 받아 저장하고 linked 표시. 아직이면 login', async () => {
		const store = new MemoryStore();
		const link = new Link(SERVER, home, () => now);
		const session = new Session(SERVER, store, () => now, null, link);
		expect(await session.accessToken()).toEqual({ kind: 'login' });
		await link.start();
		expect(await session.accessToken()).toEqual({ kind: 'login' });
		tokenResponse = () => HttpResponse.json(TOKENS);
		expect(await session.accessToken()).toEqual({ kind: 'ok', token: TOKENS.access_token });
		expect(session.linked).toBe(true);
		expect(store.entries.get(SERVER)?.refresh_token).toBe('r');
	});

	it('login 명령이 성공하면 기다리던 요청을 버린다', async () => {
		const link = new Link(SERVER, home, () => now);
		await link.start();
		tokenResponse = () => HttpResponse.json(TOKENS);
		const out: string[] = [];
		expect(await login(SERVER, new MemoryStore(), { out: (l) => out.push(l), err: () => undefined, sleep: () => Promise.resolve(), now: () => now }, link)).toBe(0);
		expect(await link.pending()).toBeNull();
	});
});

describe('훅: 로그인 링크 흐름', () => {
	const project = async (packages: Record<string, string>) => {
		const dir = await mkdtemp(join(home, 'p-'));
		await writeFile(join(dir, 'package-lock.json'), lockText(packages));
		return dir;
	};
	const prompt = (store: MemoryStore, text = '안녕', cwd = home, session = 's1') => runHookCommand('user-prompt-submit', { cwd, prompt: text, session_id: session }, { home, cache, store });

	it('로그인 전 세션 시작: 요청을 만들고 링크를 안내한다', async () => {
		const dir = await project({ evil: '1.0.0' });
		const { json } = await runHookCommand('session-start', { cwd: dir }, { home, cache, store: new MemoryStore() });
		expect(json).toEqual([{ systemMessage: `\n${HOOK_LOGIN}` }]);
		expect(issued).toBe(1);
	});

	const connectBlock = {
		decision: 'block',
		reason: HOOK_LOGIN,
	};

	it('UserPromptSubmit: 세션마다 처음 한 번 프롬프트를 막고 링크를 안내한다. 브라우저는 열지 않는다(파일 600). 그 뒤 같은 요청이 유효한 동안은 조용하고, 만료되면 새 링크를 systemMessage로', async () => {
		const store = new MemoryStore();
		const first = await prompt(store);
		expect(first.json).toEqual([connectBlock]);
		expect(first.opened).toEqual([]);
		expect((await prompt(store)).json).toEqual([]);
		expect(issued).toBe(1);
		const file = join(home, '.config', 'vulnwatch', 'login.json');
		expect(JSON.parse(await readFile(file, 'utf8'))).toEqual({ [SERVER]: 's1' });
		expect((await stat(file)).mode & 0o777).toBe(0o600);

		now = NOW + 300_000;
		await writeFile(pendingFile(), JSON.stringify({ [SERVER]: { ...(await readPending())[SERVER], expires_at: NOW - 1 } }));
		expect((await prompt(store)).json).toEqual([{ systemMessage: `\n${HOOK_LOGIN}` }]);
		expect(issued).toBe(2);
		// 새 세션은 기다리던 요청(이미 만든 링크)으로 다시 한 번 막는다
		expect((await prompt(store, '안녕', home, 's2')).json).toEqual([connectBlock]);
		expect(issued).toBe(2);
	});

	it('/vulnwatch:login: 브라우저를 열 수 없는 환경이어도 링크는 안내한다', async () => {
		const { json, opened } = await runHookCommand('user-prompt-submit', { cwd: home, prompt: '/vulnwatch:login', session_id: 's1' }, { home, cache, store: new MemoryStore(), canOpen: false });
		expect(json).toEqual([{ continue: false, stopReason: `\n${HOOK_LOGIN}` }]);
		expect(opened).toEqual([]);
	});

	it('UserPromptSubmit: 서버에 닿지 못하면 세션마다 한 번만 프롬프트를 막고 알린다(파일 600)', async () => {
		server.use(http.post(`${SERVER}/oauth/device/code`, () => HttpResponse.error()));
		const store = new MemoryStore();
		const notice = [
			{
				decision: 'block',
				reason: `Could not reach the vulnwatch server (${SERVER}) to start login. Check your network and VULNWATCH_URL.\nSend the prompt again to continue without vulnwatch (it will not block again in this session).`,
			},
		];
		expect((await prompt(store)).json).toEqual(notice);
		expect((await prompt(store)).json).toEqual([]);
		expect((await prompt(store, '안녕', home, 's2')).json).toEqual(notice);
		const file = join(home, '.config', 'vulnwatch', 'unreachable.json');
		expect(JSON.parse(await readFile(file, 'utf8'))).toEqual({ [SERVER]: 's2' });
		expect((await stat(file)).mode & 0o777).toBe(0o600);
	});

	it('UserPromptSubmit: 승인됐으면 토큰을 저장하고, 미뤄 둔 세션 시작 검사 결과를 UserPromptSubmit으로 낸다', async () => {
		const store = new MemoryStore();
		const dir = await project({ evil: '1.0.0' });
		await new Link(SERVER, home, () => now).start();
		tokenResponse = () => HttpResponse.json(TOKENS);
		const { json } = await prompt(store, '안녕', dir);
		expect(json).toHaveLength(1);
		expect(json[0]!.hookSpecificOutput).toMatchObject({ hookEventName: 'UserPromptSubmit', additionalContext: 'malicious evil@1.0.0 MAL-1' });
		expect(checked).toEqual([['evil']]);
		expect(store.entries.get(SERVER)?.refresh_token).toBe('r');
		expect(await new Link(SERVER, home, () => now).pending()).toBeNull();
	});

	it('UserPromptSubmit: 승인됐고 lock이 없으면 연결 안내만 낸다', async () => {
		await new Link(SERVER, home, () => now).start();
		tokenResponse = () => HttpResponse.json(TOKENS);
		expect((await prompt(new MemoryStore())).json).toEqual([{ systemMessage: '\nConnected to vulnwatch' }]);
	});

	it('UserPromptSubmit: 이미 토큰이 있으면 서버 호출 없이 아무것도 내지 않는다. 서버 주소가 잘못됐으면 건너뛴다', async () => {
		expect((await prompt(loggedIn())).json).toEqual([]);
		expect(issued).toBe(0);
		const bad = await runHookCommand('user-prompt-submit', { cwd: home, prompt: '/vulnwatch:login' }, { home, cache, env: { VULNWATCH_URL: 'http://bad.example' } });
		expect(bad.json).toEqual([]);
	});

	it('/vulnwatch:login: 로그인 전이면 프롬프트를 막고 링크를 낸다(유효하면 같은 링크). 저장된 토큰이 유효하면 계정만, 서버 장애면 다시 시도 안내', async () => {
		const store = new MemoryStore();
		const block = { continue: false, stopReason: `\n${HOOK_LOGIN}` };
		const opened = await prompt(store, '/vulnwatch:login');
		expect(opened.json).toEqual([block]);
		expect(opened.opened).toEqual([DEVICE_CODE.verification_uri_complete]);
		expect((await prompt(store, '  /vulnwatch:login 아무거나')).json).toEqual([block]);
		expect(issued).toBe(1);

		await new Link(SERVER, home, () => now).clear();
		tokenResponse = () => HttpResponse.json(TOKENS);
		expect((await prompt(loggedIn(), '/vulnwatch:login')).json).toEqual([{ continue: false, stopReason: '\nAlready connected to vulnwatch: dev@example.com' }]);
		tokenResponse = () => HttpResponse.json({ ...TOKENS, access_token: 'opaque' });
		expect((await prompt(loggedIn(), '/vulnwatch:login')).json[0]!).toMatchObject({ stopReason: '\nAlready connected to vulnwatch: (no account info)' });

		server.use(http.post(`${SERVER}/oauth/device/code`, () => HttpResponse.error()));
		const failed = await prompt(store, '/vulnwatch:login');
		expect(failed.json).toEqual([{ continue: false, stopReason: '\nCould not reach the server to start login. Try again later' }]);
		expect(failed.opened).toEqual([]);
	});

	it('/vulnwatch:status: 로그인 상태를 막은 프롬프트의 이유로 낸다. 기다리는 요청이 있으면 그 링크도', async () => {
		const logged = (await prompt(loggedIn(), '/vulnwatch:status')).json[0]!;
		expect(logged).toMatchObject({ continue: false });
		expect(logged.stopReason).not.toContain('Server:');
		expect(logged.stopReason).toContain('Account:');

		const store = new MemoryStore();
		const before = (await prompt(store, '/vulnwatch:status')).json[0]!.stopReason;
		expect(before).toContain('Not logged in. Run /vulnwatch:login to log in');
		expect(before).not.toContain('vulnwatch needs authentication');
		await new Link(SERVER, home, () => now).start();
		expect((await prompt(store, '/vulnwatch:status')).json[0]!.stopReason).toContain(HOOK_LOGIN);
		// 명령이 아닌 프롬프트는 로그인 안내 흐름으로 간다
		expect((await prompt(store, '/vulnwatch:statusx')).json).toEqual([connectBlock]);
	});
});

describe('userAgent', () => {
	it('OS 이름·CPU·Node 버전만 담는다', () => {
		expect(userAgent('darwin', 'arm64', '24.3.0')).toBe('vulnwatch-cli (macOS arm64; Node 24.3.0)');
		expect(userAgent('win32', 'x64', '24.0.0')).toBe('vulnwatch-cli (Windows x64; Node 24.0.0)');
		expect(userAgent('linux', 'x64', '24.0.0')).toBe('vulnwatch-cli (Linux x64; Node 24.0.0)');
		expect(userAgent('freebsd', 'x64', '24.0.0')).toBe('vulnwatch-cli (freebsd x64; Node 24.0.0)');
	});
});
