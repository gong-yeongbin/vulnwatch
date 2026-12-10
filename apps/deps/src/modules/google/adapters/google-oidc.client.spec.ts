import { Logger } from '@nestjs/common';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { configOf } from '../../../../test/fakes';
import { fakeGoogle, GOOGLE_CLIENT_ID } from '../../../../test/google';
import { GOOGLE_AUTH_URL, GOOGLE_TOKEN_URL, GoogleOidcClient } from './google-oidc.client';

const config = configOf({ GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET: 'secret' });

describe('GoogleOidcClient', () => {
	let google: Awaited<ReturnType<typeof fakeGoogle>>;
	const server = setupServer();

	beforeAll(async () => {
		google = await fakeGoogle();
		server.listen({ onUnhandledRequest: 'error' });
	});
	beforeEach(() => server.resetHandlers(...google.handlers));
	afterEach(() => vi.restoreAllMocks());
	afterAll(() => server.close());

	it('인가 주소에 client_id·redirect_uri·state·nonce·openid 범위를 싣는다', () => {
		const url = new URL(new GoogleOidcClient(config).authorizationUrl({ state: 'S', nonce: 'N', redirectUri: 'http://localhost:3002/auth/google/callback' }));
		expect(`${url.origin}${url.pathname}`).toBe(GOOGLE_AUTH_URL);
		expect(Object.fromEntries(url.searchParams)).toEqual({
			client_id: GOOGLE_CLIENT_ID,
			redirect_uri: 'http://localhost:3002/auth/google/callback',
			response_type: 'code',
			scope: 'openid email profile',
			state: 'S',
			nonce: 'N',
			prompt: 'select_account',
		});
	});

	it('코드를 client_secret과 함께 보내 ID 토큰을 받는다', async () => {
		let sent: URLSearchParams | undefined;
		server.use(
			http.post(GOOGLE_TOKEN_URL, async ({ request }) => {
				sent = new URLSearchParams(await request.text());
				return HttpResponse.json({ id_token: 'ID' });
			}),
		);
		expect(await new GoogleOidcClient(config).exchange('CODE', 'http://localhost:3002/auth/google/callback')).toBe('ID');
		expect(Object.fromEntries(sent!)).toEqual({ code: 'CODE', client_id: GOOGLE_CLIENT_ID, client_secret: 'secret', redirect_uri: 'http://localhost:3002/auth/google/callback', grant_type: 'authorization_code' });
	});

	it('토큰 교환이 실패하거나 id_token이 없으면 null', async () => {
		vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
		const client = new GoogleOidcClient(config);
		google.respondWith(null);
		expect(await client.exchange('CODE', 'r')).toBeNull();
		server.use(http.post(GOOGLE_TOKEN_URL, () => HttpResponse.json({ access_token: 'x' })));
		expect(await client.exchange('CODE', 'r')).toBeNull();
		server.use(http.post(GOOGLE_TOKEN_URL, () => HttpResponse.error()));
		expect(await client.exchange('CODE', 'r')).toBeNull();
	});

	it('유효한 ID 토큰이면 sub·email·name (iss 두 형식 모두)', async () => {
		const client = new GoogleOidcClient(config);
		expect(await client.verifyIdToken(await google.idToken({ nonce: 'N' }), 'N')).toEqual({ sub: 'google-sub-1', email: 'dev@example.com', name: 'Dev' });
		expect(await client.verifyIdToken(await google.idToken({ nonce: 'N', iss: 'accounts.google.com', name: undefined }), 'N')).toMatchObject({ name: null });
	});

	it('서명 불일치·iss·aud·exp·nonce가 틀리거나 이메일 미확인이면 null (T71)', async () => {
		const client = new GoogleOidcClient(config);
		const past = Math.floor(Date.now() / 1000) - 7200;
		const bad = [
			await google.idToken({ nonce: 'N' }, google.intruderKey),
			await google.idToken({ nonce: 'N', iss: 'https://evil.example' }),
			await google.idToken({ nonce: 'N', aud: 'other-client' }),
			await google.idToken({ nonce: 'N', iat: past, exp: past + 60 }),
			await google.idToken({ nonce: 'other' }),
			await google.idToken({}),
			await google.idToken({ nonce: 'N', email_verified: false }),
			await google.idToken({ nonce: 'N', email: undefined }),
			'not-a-jwt',
		];
		for (const token of bad) expect(await client.verifyIdToken(token, 'N')).toBeNull();
	});
});
