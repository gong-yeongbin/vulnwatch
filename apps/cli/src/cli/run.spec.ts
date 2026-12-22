import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { fakeJwt, MemoryStore } from '../../test/memory-store';
import { HELP, type Io, run } from './run';
import { SKIPPED_MESSAGE } from './scan';
import { NOT_LOGGED_IN_MESSAGE } from './status';

const SERVER = 'https://vulnwatch.example.test';
const NOW = Date.parse('2026-12-10T00:00:00Z');

function io(env: Record<string, string | undefined> = {}, cwd = '/nonexistent-dir', store = new MemoryStore()) {
	const out: string[] = [];
	const err: string[] = [];
	const value: Io = {
		out: (line) => out.push(line),
		err: (line) => err.push(line),
		env,
		cwd,
		store,
		sleep: () => Promise.resolve(),
		now: () => NOW,
		stdin: () => Promise.resolve(''),
		home: '/nonexistent-home',
		openUrl: () => false,
		nodeVersion: '99.1.2',
	};
	return { value, out, err, store };
}

describe('login·status', () => {
	const ACCESS = fakeJwt({ email: 'dev@example.com' });
	let poll: () => Response = () => HttpResponse.json({ access_token: ACCESS, refresh_token: 'refresh-secret', expires_in: 3600, token_type: 'Bearer' });
	const server = setupServer(
		http.post(`${SERVER}/oauth/device/code`, () =>
			HttpResponse.json({ device_code: 'dc', user_code: 'BCDF-GHJK', verification_uri: `${SERVER}/device`, verification_uri_complete: `${SERVER}/device?user_code=BCDF-GHJK`, expires_in: 600, interval: 5 }),
		),
		http.post(`${SERVER}/oauth/token`, () => poll()),
	);
	const env = { VULNWATCH_URL: SERVER };
	beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
	afterAll(() => server.close());

	it('login: 주소와 코드를 보여 주고, 승인되면 토큰을 저장하고 계정·저장 위치를 낸다 (T89)', async () => {
		const { value, out, store } = io(env);
		expect(await run(['login'], value)).toBe(0);
		expect(out[0]).toContain(`${SERVER}/device?user_code=BCDF-GHJK`);
		expect(out[0]).toContain('BCDF-GHJK');
		expect(out.slice(1)).toEqual(['Logged in: dev@example.com', `Stored in: ${store.filePath}`]);
		expect(store.entries.get(SERVER)).toEqual({ access_token: ACCESS, refresh_token: 'refresh-secret', expires_at: NOW + 3600_000, email: 'dev@example.com' });

		const keychain = io(env, undefined, new MemoryStore('keychain'));
		expect(await run(['login'], keychain.value)).toBe(0);
		expect(keychain.out.at(-1)).toBe('Stored in: macOS Keychain');
	});

	it('login: 거부되면 안내를 stderr에 내고 종료 코드 1, 저장하지 않는다 (T90)', async () => {
		poll = () => HttpResponse.json({ error: 'access_denied' }, { status: 400 });
		const { value, err, store } = io(env);
		expect(await run(['login'], value)).toBe(1);
		expect(err).toEqual(['Login was denied in the browser']);
		expect(store.saves).toBe(0);
	});

	it('status: 로그인 여부·계정·만료 시각을 내고 토큰 원문은 내지 않는다 (T92)', async () => {
		const store = new MemoryStore('keychain');
		store.entries.set(SERVER, { access_token: ACCESS, refresh_token: 'refresh-secret', expires_at: NOW + 3600_000, email: 'dev@example.com' });
		const loggedIn = io(env, undefined, store);
		expect(await run(['status'], loggedIn.value)).toBe(0);
		expect(loggedIn.out).toEqual(['Account: dev@example.com', 'Access token expires: 2026-12-10T01:00:00.000Z', 'Stored in: macOS Keychain']);
		expect(loggedIn.out.join('\n')).not.toContain(ACCESS);
		expect(loggedIn.out.join('\n')).not.toContain('refresh-secret');

		store.entries.set(SERVER, { access_token: ACCESS, refresh_token: 'r', expires_at: NOW, email: null });
		const expired = io(env, undefined, store);
		await run(['status'], expired.value);
		expect(expired.out.slice(0, 2)).toEqual(['Account: (no account info)', 'Access token expires: 2026-12-10T00:00:00.000Z (expired; will refresh on the next scan)']);
	});

	it('status: 로그인하지 않았으면 login 안내와 종료 코드 1 (T92)', async () => {
		const { value, out } = io(env);
		expect(await run(['status'], value)).toBe(1);
		expect(out).toEqual([NOT_LOGGED_IN_MESSAGE]);
	});

	it('login·status는 서버 주소가 잘못되면 종료 코드 1', async () => {
		for (const command of ['login', 'status']) {
			const { value, err } = io({ VULNWATCH_URL: 'http://vulnwatch.example' });
			expect(await run([command], value)).toBe(1);
			expect(err[0]).toContain('https');
		}
	});
});

describe('run', () => {
	it('--help와 명령 없음은 login·scan·status가 있는 도움말', async () => {
		for (const argv of [['--help'], ['-h'], [], ['help']]) {
			const { value, out } = io();
			expect(await run(argv, value)).toBe(0);
			expect(out).toEqual([HELP]);
		}
		expect(HELP).toMatch(/login[\s\S]*scan[\s\S]*status/);
	});

	it('도움말에 hook과 세 이벤트가 있고, hook <알 수 없는 이벤트>는 stderr 한 줄·종료 코드 0 (T155)', async () => {
		expect(HELP).toMatch(/hook[\s\S]*session-start\|user-prompt-submit\|file-changed/);
		const { value, out, err } = io();
		expect(await run(['hook', 'nope'], value)).toBe(0);
		expect(out).toEqual([]);
		expect(err).toHaveLength(1);
	});

	it('알 수 없는 명령·옵션은 종료 코드 2', async () => {
		const unknown = io();
		expect(await run(['nope'], unknown.value)).toBe(2);
		expect(unknown.err[0]).toBe('Unknown command: nope');

		const badOption = io();
		expect(await run(['scan', '--what'], badOption.value)).toBe(2);
	});

	it('scan은 폴더 인자 또는 현재 폴더를 쓰고, 잘못된 서버 주소면 이유를 stderr에 내고 건너뛴다(종료 코드 0)', async () => {
		const dir = await mkdtemp(join(tmpdir(), 'vulnwatch-cli-run-'));
		const withArg = io();
		expect(await run(['scan', dir], withArg.value)).toBe(0);
		expect(withArg.out).toEqual([`No lock file found. ${SKIPPED_MESSAGE}`]);

		const inCwd = io({}, dir);
		expect(await run(['scan'], inCwd.value)).toBe(0);
		expect(inCwd.out).toHaveLength(1);

		const badUrl = io({ VULNWATCH_URL: 'http://vulnwatch.example' }, dir);
		expect(await run(['scan'], badUrl.value)).toBe(0);
		expect(badUrl.err[0]).toContain('https');
		expect(badUrl.out).toEqual([SKIPPED_MESSAGE]);
		await rm(dir, { recursive: true, force: true });
	});
});
