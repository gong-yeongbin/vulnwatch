import { cp, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { fixturePath } from '../../test/fixtures';
import { fakeJwt, MemoryStore } from '../../test/memory-store';
import { REFRESH_MARGIN_MS, Session } from '../auth/session';
import { LOGIN_REQUIRED_MESSAGE, scan, SKIPPED_MESSAGE } from './scan';

const SERVER = 'https://vulnwatch.example.test';
const NOW = Date.parse('2026-12-10T00:00:00Z');

// 실제 Session + msw로 토큰 재발급과 401 재시도를 본다 (T91)
describe('scan 토큰 갱신·재시도', () => {
	let project: string;
	let store: MemoryStore;
	const checks: string[] = [];
	const refreshes: string[] = [];
	// 순서대로 쓰고 마지막 값을 유지한다
	let checkStatuses: number[] = [];
	let refreshResponse: () => Response = () => HttpResponse.json({});
	let issued = 0;

	const server = setupServer(
		http.post(`${SERVER}/api/check`, ({ request }) => {
			checks.push(request.headers.get('authorization')!);
			const status = checkStatuses.length > 1 ? checkStatuses.shift()! : checkStatuses[0]!;
			return status === 200 ? HttpResponse.json({ results: [] }) : new HttpResponse(null, { status });
		}),
		http.post(`${SERVER}/oauth/token`, async ({ request }) => {
			const form = new URLSearchParams(await request.text());
			expect(form.get('grant_type')).toBe('refresh_token');
			expect(form.get('client_id')).toBe('vulnwatch-cli');
			refreshes.push(form.get('refresh_token')!);
			return refreshResponse();
		}),
	);
	const issue = () => {
		issued++;
		return HttpResponse.json({ access_token: fakeJwt({ email: 'dev@example.com', n: issued }), refresh_token: `r${issued}`, expires_in: 3600, token_type: 'Bearer' });
	};
	const saveToken = (expiresInMs: number) =>
		store.entries.set(SERVER, { access_token: 'a0', refresh_token: 'r0', expires_at: NOW + expiresInMs, email: 'dev@example.com' });
	const runScan = async () => {
		const lines: string[] = [];
		const code = await scan(project, SERVER, { out: (line) => lines.push(line) }, new Session(SERVER, store, () => NOW));
		return { code, lines };
	};

	beforeAll(async () => {
		server.listen({ onUnhandledRequest: 'error' });
		project = await mkdtemp(join(tmpdir(), 'vulnwatch-cli-scan-auth-'));
		await cp(fixturePath('lock', 'v3.json'), join(project, 'package-lock.json'));
	});
	beforeEach(() => {
		store = new MemoryStore();
		checks.length = 0;
		refreshes.length = 0;
		checkStatuses = [200];
		refreshResponse = issue;
		issued = 0;
	});
	afterAll(async () => {
		server.close();
		await rm(project, { recursive: true, force: true });
	});

	it('만료가 넉넉하면 저장된 토큰을 그대로 쓴다', async () => {
		saveToken(REFRESH_MARGIN_MS + 1000);
		expect(await runScan()).toEqual({ code: 0, lines: [] });
		expect(refreshes).toEqual([]);
		expect(new Set(checks)).toEqual(new Set(['Bearer a0']));
	});

	it('만료가 임박하면 요청 전에 한 번 재발급하고 새 토큰을 저장한다 (T91)', async () => {
		saveToken(REFRESH_MARGIN_MS - 1000);
		expect(await runScan()).toEqual({ code: 0, lines: [] });
		expect(refreshes).toEqual(['r0']);
		const saved = store.entries.get(SERVER)!;
		expect(saved).toMatchObject({ refresh_token: 'r1', expires_at: NOW + 3600_000, email: 'dev@example.com' });
		expect(new Set(checks)).toEqual(new Set([`Bearer ${saved.access_token}`]));
	});

	it('401이면 재발급 후 한 번만 다시 보낸다 (T91)', async () => {
		saveToken(3600_000);
		checkStatuses = [401, 200];
		expect(await runScan()).toEqual({ code: 0, lines: [] });
		expect(refreshes).toEqual(['r0']);
		expect(checks[0]).toBe('Bearer a0');
		expect(checks[1]).toBe(`Bearer ${store.entries.get(SERVER)!.access_token}`);
	});

	it('재시도도 401이면 login 안내, 재시도는 한 번뿐 (T91)', async () => {
		saveToken(3600_000);
		checkStatuses = [401];
		expect(await runScan()).toEqual({ code: 0, lines: [LOGIN_REQUIRED_MESSAGE] });
		expect(checks).toHaveLength(2);
		expect(refreshes).toHaveLength(1);
	});

	it('리프레시가 거부되면(invalid_grant) login 안내, 서버에 닿지 못하면 건너뜀. 종료 코드는 0', async () => {
		saveToken(0);
		refreshResponse = () => HttpResponse.json({ error: 'invalid_grant', error_description: 'x' }, { status: 400 });
		expect(await runScan()).toEqual({ code: 0, lines: [LOGIN_REQUIRED_MESSAGE] });

		refreshResponse = () => HttpResponse.error() as Response;
		expect(await runScan()).toEqual({ code: 0, lines: [SKIPPED_MESSAGE] });
		refreshResponse = () => new HttpResponse(null, { status: 503 });
		expect(await runScan()).toEqual({ code: 0, lines: [SKIPPED_MESSAGE] });
		// 형식이 틀린 성공 응답도 다시 로그인해야 한다
		refreshResponse = () => HttpResponse.json({ access_token: 'x' });
		expect(await runScan()).toEqual({ code: 0, lines: [LOGIN_REQUIRED_MESSAGE] });
		expect(checks).toEqual([]);
	});

	it('401 뒤 재발급이 거부되면 login 안내', async () => {
		saveToken(3600_000);
		checkStatuses = [401];
		refreshResponse = () => HttpResponse.json({ error: 'invalid_grant' }, { status: 400 });
		expect(await runScan()).toEqual({ code: 0, lines: [LOGIN_REQUIRED_MESSAGE] });
		expect(checks).toHaveLength(1);
	});

	it('저장된 토큰이 없으면 서버를 부르지 않고 login 안내', async () => {
		expect(await runScan()).toEqual({ code: 0, lines: [LOGIN_REQUIRED_MESSAGE] });
		expect(checks).toEqual([]);
		expect(await new Session(SERVER, store).refresh()).toEqual({ kind: 'login' });
	});
});
