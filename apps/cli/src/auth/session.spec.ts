import { cp, mkdir, mkdtemp, rm, stat, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { delay, http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { fixturePath } from '../../test/fixtures';
import { lockText, runHookCommand } from '../../test/hook-harness';
import { HOOK_BUDGET_MS } from '../hook/check';
import { type Io, run } from '../cli/run';
import { SKIPPED_MESSAGE } from '../cli/scan';
import { LOCK_WAIT_MS, lockDir } from './refresh-lock';
import type { Runner } from './runner';
import { Session } from './session';
import { createTokenStore, type TokenStore } from './token-store';

const SERVER = 'https://vulnwatch.example.test';
const NOW = Date.parse('2026-12-10T00:00:00Z');
const expired = { access_token: 'old', refresh_token: 'r1', expires_at: NOW, email: null };

// 키체인 흉내(security 명령)
function keychainRunner(): Runner {
	const items = new Map<string, string>();
	return (_command, args, input) => {
		if (args[0] === '-i') {
			const match = /^add-generic-password -U -s \S+ -a (\S+) -w (\S+)\n$/.exec(input ?? '');
			if (match) items.set(match[1]!, match[2]!);
			return Promise.resolve({ code: 0, stdout: '' });
		}
		const value = items.get(args[4]!);
		return Promise.resolve(value ? { code: 0, stdout: `${value}\n` } : { code: 44, stdout: '' });
	};
}

describe('재발급 파일 잠금 (T167)', () => {
	let home: string;
	let lockSeen: boolean[] = [];
	const tokens: string[] = [];
	const server = setupServer(
		http.post(`${SERVER}/oauth/token`, async ({ request }) => {
			const refresh = new URLSearchParams(await request.text()).get('refresh_token')!;
			tokens.push(refresh);
			lockSeen.push(
				await stat(join(lockDir(home), 'refresh.lock')).then(
					() => true,
					() => false,
				),
			);
			if (refresh !== 'r1' || tokens.filter((t) => t === 'r1').length > 1) return HttpResponse.json({ error: 'invalid_grant' }, { status: 400 });
			await delay(100);
			return HttpResponse.json({ access_token: 'new', refresh_token: 'r2', expires_in: 3600, token_type: 'Bearer' });
		}),
		http.post(`${SERVER}/api/check`, () => HttpResponse.json({ results: [] })),
	);
	const fileStore = () => createTokenStore({ platform: 'linux', homedir: home, runner: () => Promise.reject(new Error('키체인을 쓰면 안 된다')) });
	const session = (store: TokenStore, waitMs = 2000) => new Session(SERVER, store, () => NOW, { dir: lockDir(home), waitUntil: () => Date.now() + waitMs });
	const holdLock = async (ageMs = 0) => {
		await mkdir(lockDir(home), { recursive: true, mode: 0o700 });
		const path = join(lockDir(home), 'refresh.lock');
		await writeFile(path, '');
		const at = new Date(Date.now() - ageMs);
		await utimes(path, at, at);
	};
	const lockExists = () =>
		stat(join(lockDir(home), 'refresh.lock')).then(
			() => true,
			() => false,
		);

	beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
	beforeEach(async () => {
		home = await mkdtemp(join(tmpdir(), 'vulnwatch-cli-lock-'));
		tokens.length = 0;
		lockSeen = [];
	});
	afterEach(() => rm(home, { recursive: true, force: true }));
	afterAll(() => server.close());

	it('(1) 두 Session이 동시에 재발급해도 서버에는 한 번만 가고 둘 다 새 토큰을 쓴다', async () => {
		const store = fileStore();
		await store.save(SERVER, expired);

		const results = await Promise.all([session(store).accessToken(), session(store).accessToken()]);

		expect(results).toEqual([
			{ kind: 'ok', token: 'new' },
			{ kind: 'ok', token: 'new' },
		]);
		expect(tokens).toEqual(['r1']);
		expect(lockSeen).toEqual([true]);
		expect((await store.load(SERVER))?.credentials.refresh_token).toBe('r2');
		expect(await lockExists()).toBe(false);
		expect((await stat(lockDir(home))).mode & 0o777).toBe(0o700);
	});

	it('(2) 다른 프로세스가 잠금을 쥐고 있으면 기다린 끝 시각에 unavailable, 서버 요청 없음', async () => {
		const store = fileStore();
		await store.save(SERVER, expired);
		await holdLock();

		const started = Date.now();
		expect(await session(store, 300).accessToken()).toEqual({ kind: 'unavailable' });
		expect(Date.now() - started).toBeGreaterThanOrEqual(300);
		expect(Date.now() - started).toBeLessThan(1500);
		expect(tokens).toEqual([]);
		expect(await lockExists()).toBe(true);
	});

	it('(3) 15초보다 오래된 잠금은 지우고 다시 잡는다', async () => {
		const store = fileStore();
		await store.save(SERVER, expired);
		await holdLock(16_000);

		expect(await session(store, 300).accessToken()).toEqual({ kind: 'ok', token: 'new' });
		expect(tokens).toEqual(['r1']);
		expect(await lockExists()).toBe(false);
	});

	it('(5) 키체인 저장소를 써도 잠금 파일은 ~/.config/vulnwatch에 생긴다', async () => {
		const store = createTokenStore({ platform: 'darwin', homedir: home, runner: keychainRunner() });
		expect(await store.save(SERVER, expired)).toBe('keychain');

		const results = await Promise.all([session(store).accessToken(), session(store).accessToken()]);

		expect(results.map((r) => r.kind)).toEqual(['ok', 'ok']);
		expect(tokens).toEqual(['r1']);
		expect(lockSeen).toEqual([true]);
	});

	it('잠금 폴더를 만들 수 없으면 기다리지 않고 unavailable', async () => {
		const store = fileStore();
		await store.save(SERVER, expired);
		const blocked = new Session(SERVER, store, () => NOW, { dir: '/dev/null/vulnwatch', waitUntil: () => Date.now() + 2000 });

		expect(await blocked.accessToken()).toEqual({ kind: 'unavailable' });
		expect(tokens).toEqual([]);
	});

	const hookInstall = async (store: TokenStore) => {
		const project = join(home, 'hook-project');
		await mkdir(project, { recursive: true });
		await writeFile(join(project, 'package-lock.json'), lockText({ lodash: '4.17.20' }));
		return runHookCommand('file-changed', { cwd: project, file_path: join(project, 'package-lock.json'), event: 'change' }, { home, cache: join(home, 'cache'), store, env: { VULNWATCH_URL: SERVER } });
	};

	it(
		'(2) 훅은 잠금을 기다리다 8초 안에 건너뜀 한 줄로 끝나고 재발급 요청이 없다',
		async () => {
			const store = fileStore();
			await store.save(SERVER, expired);
			await holdLock();

			const started = Date.now();
			const { code, json } = await hookInstall(store);
			expect(Date.now() - started).toBeLessThan(HOOK_BUDGET_MS + 1000);
			expect(code).toBe(0);
			expect(json).toEqual([{ systemMessage: `\n${SKIPPED_MESSAGE}` }]);
			expect(tokens).toEqual([]);
		},
		15_000,
	);

	it('(3) 훅도 오래된 잠금은 지우고 재발급해 정상 처리한다', async () => {
		const store = fileStore();
		await store.save(SERVER, expired);
		await holdLock(16_000);

		const { code, out } = await hookInstall(store);
		expect(code).toBe(0);
		expect(out).toEqual([]);
		expect(tokens).toEqual(['r1']);
		expect(await lockExists()).toBe(false);
	});

	it(
		'(4) scan은 잠금을 최대 8초 기다린 뒤 건너뛴다(종료 코드 0, 재발급 요청 없음)',
		async () => {
			const project = join(home, 'project');
			await mkdir(project);
			await cp(fixturePath('lock', 'v3.json'), join(project, 'package-lock.json'));
			const store = fileStore();
			await store.save(SERVER, expired);
			await holdLock();
			const out: string[] = [];
			const io: Io = {
				out: (line) => out.push(line),
				err: () => {},
				env: { VULNWATCH_URL: SERVER },
				cwd: project,
				store,
				sleep: () => Promise.resolve(),
				now: () => NOW,
				stdin: () => Promise.resolve(''),
				home,
				openUrl: () => false,
				nodeVersion: '24.1.0',
			};

			const started = Date.now();
			expect(await run(['scan'], io)).toBe(0);
			const elapsed = Date.now() - started;

			expect(elapsed).toBeGreaterThanOrEqual(LOCK_WAIT_MS);
			expect(elapsed).toBeLessThan(9000);
			expect(out).toEqual([SKIPPED_MESSAGE]);
			expect(tokens).toEqual([]);
		},
		15_000,
	);
});
