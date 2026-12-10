import { SessionService } from '@/modules/account/session.service';
import { configOf, MemorySessionStore, MemoryUsers } from '../../../test/fakes';
import { GoogleLoginService, LOGIN_STATE_TTL_SEC, STATE_COOKIE } from './google-login.service';
import type { GoogleOidc } from './ports/google-oidc';

const PROFILE = { sub: 'g-1', email: 'dev@example.com', name: 'Dev' };

function setup(publicUrl = 'http://localhost:3002') {
	const store = new MemorySessionStore();
	const users = new MemoryUsers();
	const oidc = {
		authorizationUrl: vi.fn(({ state, nonce, redirectUri }: { state: string; nonce: string; redirectUri: string }) => `https://google.test/auth?state=${state}&nonce=${nonce}&r=${redirectUri}`),
		exchange: vi.fn<GoogleOidc['exchange']>(() => Promise.resolve('ID')),
		verifyIdToken: vi.fn<GoogleOidc['verifyIdToken']>(() => Promise.resolve(PROFILE)),
	} satisfies GoogleOidc;
	const config = configOf({ VULNWATCH_PUBLIC_URL: publicUrl });
	const login = new GoogleLoginService(oidc, store, users, new SessionService(store, config), config);
	return { store, users, oidc, login };
}

const stateOf = (cookie: string) => /^vulnwatch_login_state=([^;]+)/.exec(cookie)![1]!;

describe('GoogleLoginService', () => {
	it('state·nonce를 만들어 Google로 보내고, state를 쿠키(경로 /auth/google, 10분)에 묶는다', async () => {
		const { login, store, oidc } = setup();
		const started = await login.start('/device?user_code=X');
		const state = stateOf(started.cookie);
		expect(started.cookie).toBe(`${STATE_COOKIE}=${state}; Path=/auth/google; Max-Age=${LOGIN_STATE_TTL_SEC}; HttpOnly; SameSite=Lax`);
		const saved = store.states.get(state)!;
		expect(saved.next).toBe('/device?user_code=X');
		expect(oidc.authorizationUrl).toHaveBeenCalledWith({ state, nonce: saved.nonce, redirectUri: 'http://localhost:3002/auth/google/callback' });
		expect(started.redirectUrl).toContain(`state=${state}`);
	});

	it('돌아갈 경로가 이 서버 화면이 아니면 기본 경로', async () => {
		const { login, store } = setup();
		for (const next of ['https://evil.example', 7, undefined]) {
			const state = stateOf((await login.start(next)).cookie);
			expect(store.states.get(state)!.next).toBe('/device');
		}
	});

	it('콜백이 맞으면 사용자를 upsert하고 세션 쿠키를 연 뒤 돌아갈 경로로 보낸다. https면 Secure (T72)', async () => {
		const { login, store, users, oidc } = setup('https://vulnwatch.example.invalid');
		const state = stateOf((await login.start('/oauth/authorize?client_id=x')).cookie);
		const nonce = store.states.get(state)!.nonce;
		const finished = await login.finish({ code: 'CODE', state }, `${STATE_COOKIE}=${state}`);

		expect(finished.result).toEqual({ kind: 'redirect', url: '/oauth/authorize?client_id=x' });
		expect(finished.cookies[0]).toBe(`${STATE_COOKIE}=; Path=/auth/google; Max-Age=0; HttpOnly; SameSite=Lax; Secure`);
		expect(finished.cookies[1]).toMatch(/^vulnwatch_session=sid-1; Path=\/; Max-Age=3600; HttpOnly; SameSite=Lax; Secure$/);
		expect(oidc.exchange).toHaveBeenCalledWith('CODE', 'https://vulnwatch.example.invalid/auth/google/callback');
		expect(oidc.verifyIdToken).toHaveBeenCalledWith('ID', nonce);
		expect(users.rows).toHaveLength(1);
		expect(store.sessions.get('sid-1')).toEqual({ user_id: 1, csrf: expect.any(String) as string });
		// state는 한 번만 쓴다
		expect((await login.finish({ code: 'CODE', state }, `${STATE_COOKIE}=${state}`)).result).toMatchObject({ kind: 'page', status: 400 });
	});

	it('state가 쿠키와 다르거나 없거나, 교환·검증이 실패하면 사용자도 세션도 만들지 않는다 (T71)', async () => {
		const { login, users, store, oidc } = setup();
		const fresh = async () => stateOf((await login.start(undefined)).cookie);

		const a = await fresh();
		expect((await login.finish({ code: 'C', state: a }, `${STATE_COOKIE}=different`)).result).toMatchObject({ status: 400 });
		expect((await login.finish({ code: 'C', state: a }, undefined)).result).toMatchObject({ status: 400 });
		expect((await login.finish({ state: a }, `${STATE_COOKIE}=${a}`)).result).toMatchObject({ status: 400 });
		expect((await login.finish({ code: 'C', state: 'unknown' }, `${STATE_COOKIE}=unknown`)).result).toMatchObject({ status: 400 });

		oidc.exchange.mockResolvedValueOnce(null);
		const b = await fresh();
		expect((await login.finish({ code: 'C', state: b }, `${STATE_COOKIE}=${b}`)).result).toMatchObject({ status: 400 });

		oidc.verifyIdToken.mockResolvedValueOnce(null);
		const c = await fresh();
		const failed = await login.finish({ code: 'C', state: c }, `${STATE_COOKIE}=${c}`);
		expect(failed.result).toMatchObject({ status: 400 });
		expect(failed.cookies).toHaveLength(1);

		expect(users.rows).toHaveLength(0);
		expect(store.sessions.size).toBe(0);
	});
});
