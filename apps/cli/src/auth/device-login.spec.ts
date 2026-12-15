import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { fakeJwt } from '../../test/memory-store';
import { fromTokenResponse } from './credentials';
import { deviceLogin, SLOW_DOWN_STEP_MS } from './device-login';

const SERVER = 'https://vulnwatch.example.test';
const DEVICE = {
	device_code: 'dc',
	user_code: 'BCDF-GHJK',
	verification_uri: `${SERVER}/device`,
	verification_uri_complete: `${SERVER}/device?user_code=BCDF-GHJK`,
	expires_in: 300,
	interval: 5,
};
const TOKENS = { access_token: fakeJwt({ email: 'dev@example.com' }), refresh_token: 'r', expires_in: 3600, token_type: 'Bearer' };

// 폴링 응답을 순서대로 낸다(마지막 값 유지). 문자열이면 그 오류 코드로 400
describe('deviceLogin (T90)', () => {
	let polls: (string | object)[] = [];
	let deviceResponse: () => Response = () => HttpResponse.json(DEVICE);
	const polled: URLSearchParams[] = [];
	const server = setupServer(
		http.post(`${SERVER}/oauth/device/code`, async ({ request }) => {
			expect(new URLSearchParams(await request.text()).get('client_id')).toBe('vulnwatch-cli');
			return deviceResponse();
		}),
		http.post(`${SERVER}/oauth/token`, async ({ request }) => {
			polled.push(new URLSearchParams(await request.text()));
			const next = polls.length > 1 ? polls.shift()! : polls[0]!;
			return typeof next === 'string' ? HttpResponse.json({ error: next, error_description: '...' }, { status: 400 }) : HttpResponse.json(next);
		}),
	);

	// sleep은 기다리지 않고 시계만 앞으로 돌린다
	function deps() {
		let clock = 0;
		const sleeps: number[] = [];
		const lines: string[] = [];
		return {
			sleeps,
			lines,
			value: {
				out: (line: string) => lines.push(line),
				sleep: (ms: number) => {
					sleeps.push(ms);
					clock += ms;
					return Promise.resolve();
				},
				now: () => clock,
			},
		};
	}

	beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
	beforeEach(() => {
		polled.length = 0;
		deviceResponse = () => HttpResponse.json(DEVICE);
	});
	afterAll(() => server.close());

	it('주소와 코드를 보여 주고, pending → slow_down(간격 +5초) → 성공', async () => {
		polls = ['authorization_pending', 'slow_down', 'authorization_pending', TOKENS];
		const { value, sleeps, lines } = deps();
		const result = await deviceLogin(SERVER, value);

		expect(lines).toEqual([`Open ${DEVICE.verification_uri_complete} in your browser, check that the code is BCDF-GHJK, and approve`]);
		expect(sleeps).toEqual([5000, 5000, 5000 + SLOW_DOWN_STEP_MS, 5000 + SLOW_DOWN_STEP_MS]);
		expect(result).toEqual({ ok: true, credentials: fromTokenResponse(TOKENS, 20_000 + 10_000) });
		expect(result.ok && result.credentials.email).toBe('dev@example.com');
		expect(Object.fromEntries(polled[0]!)).toEqual({ grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code: 'dc', client_id: 'vulnwatch-cli' });
	});

	it('access_denied·expired_token은 안내와 함께 실패', async () => {
		polls = ['access_denied'];
		expect(await deviceLogin(SERVER, deps().value)).toEqual({ ok: false, message: 'Login was denied in the browser' });
		polls = ['expired_token'];
		expect(await deviceLogin(SERVER, deps().value)).toEqual({ ok: false, message: 'The code expired. Run vulnwatch login again' });
	});

	it('기기 코드 수명이 지나도록 승인하지 않으면 만료로 실패', async () => {
		polls = ['authorization_pending'];
		deviceResponse = () => HttpResponse.json({ ...DEVICE, verification_uri_complete: undefined, expires_in: 12, interval: undefined });
		const { value, sleeps, lines } = deps();
		expect(await deviceLogin(SERVER, value)).toMatchObject({ ok: false, message: expect.stringContaining('expired') as string });
		expect(sleeps).toEqual([5000, 5000, 5000]);
		expect(lines[0]).toContain(`${SERVER}/device `);
	});

	it('시작 실패·모르는 오류·연결 실패·형식이 틀린 토큰은 실패', async () => {
		deviceResponse = () => HttpResponse.json({ error: 'invalid_client' }, { status: 401 });
		expect(await deviceLogin(SERVER, deps().value)).toEqual({ ok: false, message: 'Could not start login (invalid_client)' });
		deviceResponse = () => new HttpResponse('nope', { status: 500 });
		expect(await deviceLogin(SERVER, deps().value)).toEqual({ ok: false, message: 'Could not start login (http_500)' });
		deviceResponse = () => HttpResponse.json([1]);
		expect(await deviceLogin(SERVER, deps().value)).toMatchObject({ ok: false });
		deviceResponse = () => HttpResponse.error() as Response;
		expect(await deviceLogin(SERVER, deps().value)).toEqual({ ok: false, message: 'Could not start login (network_error)' });

		deviceResponse = () => HttpResponse.json(DEVICE);
		polls = ['invalid_grant'];
		expect(await deviceLogin(SERVER, deps().value)).toEqual({ ok: false, message: 'Login failed (invalid_grant)' });
		polls = [{ access_token: 'x' }];
		expect(await deviceLogin(SERVER, deps().value)).toEqual({ ok: false, message: 'Unexpected token response from the server' });
	});

	it('서버가 준 주소·코드의 제어 문자는 지운다', async () => {
		polls = ['access_denied'];
		deviceResponse = () => HttpResponse.json({ ...DEVICE, user_code: 'AB\nCD', verification_uri_complete: `${SERVER}/x\u001b[2J` });
		const { value, lines } = deps();
		await deviceLogin(SERVER, value);
		expect(lines[0]).toBe(`Open ${SERVER}/x[2J in your browser, check that the code is ABCD, and approve`);
	});
});

describe('fromTokenResponse', () => {
	it('형식이 틀리거나 이메일을 읽을 수 없으면', () => {
		expect(fromTokenResponse(null, 0)).toBeNull();
		expect(fromTokenResponse({ access_token: 'a', refresh_token: 'r', expires_in: '1' }, 0)).toBeNull();
		expect(fromTokenResponse({ access_token: 'not-a-jwt', refresh_token: 'r', expires_in: 1 }, 10)).toEqual({ access_token: 'not-a-jwt', refresh_token: 'r', expires_at: 1010, email: null });
		expect(fromTokenResponse({ access_token: 'a.%%%.c', refresh_token: 'r', expires_in: 1 }, 0)?.email).toBeNull();
		expect(fromTokenResponse({ access_token: fakeJwt({ email: 1 }), refresh_token: 'r', expires_in: 1 }, 0)?.email).toBeNull();
	});
});
