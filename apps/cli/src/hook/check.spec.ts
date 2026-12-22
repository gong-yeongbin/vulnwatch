import { delay, http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { MemoryStore } from '../../test/memory-store';
import { Session } from '../auth/session';
import { checkOrNotify, checkWithin, type HookContext } from './check';

const SERVER = 'https://vulnwatch.example.test';
const NOW = Date.parse('2026-12-10T00:00:00Z');
const LODASH = { verdict: 'vulnerable', package: 'lodash', version: '4.17.20', id: 'GHSA-35jh-r3h4-6jhm', severity: 'HIGH', fixed: '4.17.21', known_exploited: false };
const PACKAGES = [{ name: 'lodash', version: '4.17.20' }];

describe('훅 검사: 시간 제한·fail-open·401 재시도', () => {
	const checks: string[] = [];
	const tokens: string[] = [];
	let check: (auth: string | null) => Response | Promise<Response> = () => HttpResponse.json({ results: [LODASH] });
	let token: () => Response | Promise<Response> = () => HttpResponse.json({ access_token: 'new', refresh_token: 'r2', expires_in: 3600, token_type: 'Bearer' });
	const server = setupServer(
		http.post(`${SERVER}/api/check`, ({ request }) => {
			const auth = request.headers.get('authorization');
			checks.push(auth ?? '');
			return check(auth);
		}),
		http.post(`${SERVER}/oauth/token`, () => {
			tokens.push('refresh');
			return token();
		}),
	);
	const session = (expiresAt = NOW + 3600_000) => {
		const store = new MemoryStore();
		store.entries.set(SERVER, { access_token: 'old', refresh_token: 'r1', expires_at: expiresAt, email: null });
		return { store, auth: new Session(SERVER, store, () => NOW) };
	};

	beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
	afterEach(() => {
		checks.length = 0;
		tokens.length = 0;
		check = () => HttpResponse.json({ results: [LODASH] });
		token = () => HttpResponse.json({ access_token: 'new', refresh_token: 'r2', expires_in: 3600, token_type: 'Bearer' });
	});
	afterAll(() => server.close());

	it('정상 응답이면 ok와 결과', async () => {
		expect(await checkWithin(PACKAGES, SERVER, session().auth)).toEqual({ status: 'ok', findings: [LODASH] });
	});

	it('보낼 패키지가 없으면 서버에 묻지 않는다', async () => {
		expect(await checkWithin([], SERVER, session().auth)).toEqual({ status: 'ok', findings: [] });
		expect(checks).toEqual([]);
	});

	describe('runtime이 있으면 패키지 0개여도 요청 한 번 (T30)', () => {
		const EOL = { verdict: 'runtime-eol', package: 'node', version: '24.1.0', id: null, severity: null, fixed: null, known_exploited: false, source: 'runtime' };
		const context = (out: string[]): HookContext => {
			const { auth, store } = session();
			return { server: { url: SERVER, auth, store, link: { start: () => Promise.resolve(null) } as never }, deadline: Date.now() + 8000, env: {}, home: '/nonexistent', nodeVersion: '24.1.0', now: () => NOW, out: (l) => out.push(l), openUrl: () => false };
		};

		it('checkWithin·checkOrNotify', async () => {
			check = () => HttpResponse.json({ results: [EOL] });
			expect(await checkWithin([], SERVER, session().auth, undefined, { node: '24.1.0' })).toEqual({ status: 'ok', findings: [EOL] });
			expect(checks).toHaveLength(1);
			expect(await checkOrNotify([], context([]), { node: '24.1.0' })).toEqual([EOL]);
			expect(checks).toHaveLength(2);
		});

		it('서버 500이면 checkOrNotify는 건너뜀 한 줄과 null', async () => {
			check = () => new HttpResponse(null, { status: 500 });
			const out: string[] = [];
			expect(await checkOrNotify([], context(out), { node: '24.1.0' })).toBeNull();
			expect(out).toHaveLength(1);
		});
	});

	it.each([
		['500', () => new HttpResponse(null, { status: 500 })],
		['연결 실패', () => HttpResponse.error()],
		['형식 오류', () => HttpResponse.json({ nope: 1 })],
	])('서버 %s면 skipped (T98)', async (_, response) => {
		check = response;
		expect(await checkWithin(PACKAGES, SERVER, session().auth)).toEqual({ status: 'skipped' });
	});

	it('전체 제한을 넘으면 기다리지 않고 skipped (T98)', async () => {
		check = async () => {
			await delay(2000);
			return HttpResponse.json({ results: [] });
		};
		const started = Date.now();
		expect(await checkWithin(PACKAGES, SERVER, session().auth, 200)).toEqual({ status: 'skipped' });
		expect(Date.now() - started).toBeLessThan(1000);
	});

	it('만료된 토큰의 재발급 서버가 500이면 skipped, 거부(400)면 login (T98)', async () => {
		token = () => new HttpResponse(null, { status: 500 });
		expect(await checkWithin(PACKAGES, SERVER, session(NOW).auth)).toEqual({ status: 'skipped' });
		token = () => HttpResponse.json({ error: 'invalid_grant' }, { status: 400 });
		expect(await checkWithin(PACKAGES, SERVER, session(NOW).auth)).toEqual({ status: 'login' });
		expect(checks).toEqual([]);
	});

	it('저장된 토큰이 없으면 서버에 묻지 않고 login', async () => {
		expect(await checkWithin(PACKAGES, SERVER, new Session(SERVER, new MemoryStore(), () => NOW))).toEqual({ status: 'login' });
		expect(checks).toEqual([]);
	});

	it('401이면 재발급 후 한 번 다시 보낸다 (T166)', async () => {
		check = (auth) => (auth === 'Bearer old' ? new HttpResponse(null, { status: 401 }) : HttpResponse.json({ results: [LODASH] }));
		const { store, auth } = session();

		expect(await checkWithin(PACKAGES, SERVER, auth)).toEqual({ status: 'ok', findings: [LODASH] });
		expect(checks).toEqual(['Bearer old', 'Bearer new']);
		expect(tokens).toHaveLength(1);
		expect(store.entries.get(SERVER)?.access_token).toBe('new');
	});

	it('재발급한 토큰도 401이면 더 보내지 않고 login (T166)', async () => {
		check = () => new HttpResponse(null, { status: 401 });

		expect(await checkWithin(PACKAGES, SERVER, session().auth)).toEqual({ status: 'login' });
		expect(checks).toEqual(['Bearer old', 'Bearer new']);
	});

	it('401 뒤 재발급이 실패하면 skipped 또는 login', async () => {
		check = () => new HttpResponse(null, { status: 401 });
		token = () => new HttpResponse(null, { status: 503 });
		expect(await checkWithin(PACKAGES, SERVER, session().auth)).toEqual({ status: 'skipped' });
		token = () => HttpResponse.json({ error: 'invalid_grant' }, { status: 400 });
		expect(await checkWithin(PACKAGES, SERVER, session().auth)).toEqual({ status: 'login' });
	});

	it('예상하지 못한 예외도 skipped', async () => {
		const auth = { accessToken: () => Promise.reject(new Error('boom')), refresh: () => Promise.reject(new Error('boom')) };
		expect(await checkWithin(PACKAGES, SERVER, auth)).toEqual({ status: 'skipped' });
	});
});
