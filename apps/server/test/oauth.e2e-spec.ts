import { createHash, randomInt, randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import type { NestFastifyApplication } from '@nestjs/platform-fastify';
import { Test } from '@nestjs/testing';
import { decodeJwt, decodeProtectedHeader } from 'jose';
import { setupServer } from 'msw/node';
import request from 'supertest';
import { signIn } from './auth';
import { fakeGoogle } from './google';
import { AppModule } from '@/app.module';
import { configureApp, createFastifyAdapter } from '@/common/configure-app';
import { sha256Hex } from '@/common/crypto/token';
import { RATE_LIMITS } from '@/common/http/rate-limit.guard';
import { PrismaService } from '@/infra/prisma/prisma.service';
import { CLI_CLIENT_ID, GRANT_DEVICE_CODE } from '@/modules/oauth/ports/client.repository';
import { SigningKeyService } from '@/modules/oauth/signing-key.service';
import { TokenService } from '@/modules/oauth/token.service';

const BASE = 'http://localhost:3002';
const REDIRECT = 'http://localhost:7777/cb';
const VERIFIER = randomUUID() + randomUUID();
const CHALLENGE = createHash('sha256').update(VERIFIER).digest('base64url');
const METADATA = `Bearer resource_metadata="${BASE}/.well-known/oauth-protected-resource"`;

type Tokens = { access_token: string; refresh_token: string; expires_in: number; token_type: string };
const randomIp = () => `10.${randomInt(256)}.${randomInt(256)}.${randomInt(1, 255)}`;
const cookiesOf = (response: request.Response) => (response.headers['set-cookie'] as unknown as string[] | undefined) ?? [];
const csrfOf = (html: string) => /name="csrf" value="([^"]+)"/.exec(html)![1]!;
const bodyOf = (response: request.Response) => response.body as Record<string, unknown>;

// 실제 AppModule·vulnwatch database·Valkey로 OAuth 흐름 전체를 본다. Google은 msw가 흉내 낸다(test/google.ts)
describe('인증 (OAuth 2.1 + Google OIDC)', () => {
	let google: Awaited<ReturnType<typeof fakeGoogle>>;
	const server = setupServer();
	let app: NestFastifyApplication;
	let prisma: PrismaService;
	const sub = `e2e-${randomUUID()}`;
	const http = () => request(app.getHttpServer());

	// Google 로그인을 거쳐 세션 쿠키를 받는다
	async function googleLogin(next = '/device', claims: Record<string, unknown> = {}) {
		const start = await http().get(`/auth/google/login?next=${encodeURIComponent(next)}`);
		const location = new URL(start.headers.location as string);
		const state = location.searchParams.get('state')!;
		google.respondWith(await google.idToken({ sub, email: 'e2e@example.com', nonce: location.searchParams.get('nonce')!, ...claims }));
		const stateCookie = cookiesOf(start)[0]!.split(';')[0]!;
		const callback = await http().get(`/auth/google/callback?code=g-code&state=${state}`).set('cookie', stateCookie);
		const session = cookiesOf(callback).find((cookie) => cookie.startsWith('vulnwatch_session='));
		return { start, callback, session, cookie: session?.split(';')[0] ?? '' };
	}

	const register = (body: object, ip = randomIp()) => http().post('/oauth/register').set('x-forwarded-for', ip).send(body);
	const token = (form: Record<string, string>) => http().post('/oauth/token').type('form').send(form);
	const check = (accessToken: string) => http().post('/api/check').set('authorization', `Bearer ${accessToken}`).send({ packages: [] });

	beforeAll(async () => {
		google = await fakeGoogle();
		server.listen({ onUnhandledRequest: 'bypass' });
		server.use(...google.handlers);
		const moduleRef = await Test.createTestingModule({ imports: [AppModule] }).compile();
		app = moduleRef.createNestApplication<NestFastifyApplication>(createFastifyAdapter());
		configureApp(app);
		await app.init();
		await app.getHttpAdapter().getInstance().ready();
		await app.listen(0, '127.0.0.1');
		prisma = app.get(PrismaService);
	});

	afterAll(async () => {
		await prisma.users.deleteMany({ where: { OR: [{ google_sub: sub }, { google_sub: { startsWith: 'test:e2e-' } }] } });
		await prisma.oauth_clients.deleteMany({ where: { client_name: { startsWith: 'e2e' } } });
		await app.close();
		server.close();
	});

	it('인가 서버·보호 리소스 메타데이터 (T68)', async () => {
		const as = await http().get('/.well-known/oauth-authorization-server');
		expect(as.status).toBe(200);
		expect(as.body).toMatchObject({
			issuer: BASE,
			code_challenge_methods_supported: ['S256'],
			device_authorization_endpoint: `${BASE}/oauth/device/code`,
			token_endpoint: `${BASE}/oauth/token`,
			revocation_endpoint: `${BASE}/oauth/revoke`,
			jwks_uri: `${BASE}/.well-known/jwks.json`,
			registration_endpoint: `${BASE}/oauth/register`,
		});
		const pr = await http().get('/.well-known/oauth-protected-resource');
		const { access_token: accessToken } = await signIn(app, `e2e-${randomUUID()}@example.com`);
		expect(pr.body).toEqual({ resource: BASE, authorization_servers: [BASE], bearer_methods_supported: ['header'] });
		expect(decodeJwt(accessToken).aud).toBe(bodyOf(pr).resource);
	});

	it('JWKS는 ES256 공개 키만 (T66)', async () => {
		const keys = bodyOf(await http().get('/.well-known/jwks.json')).keys as Record<string, unknown>[];
		expect(keys.length).toBeGreaterThanOrEqual(1);
		for (const key of keys) {
			expect(key).toMatchObject({ kty: 'EC', crv: 'P-256', alg: 'ES256', kid: expect.any(String) as string });
			expect(key).not.toHaveProperty('d');
		}
	});

	it('DCR: https·localhost는 201, 그 밖은 400 invalid_redirect_uri (T69)', async () => {
		for (const uri of ['http://localhost:1234/cb', 'http://127.0.0.1/cb', 'https://example.com/cb']) {
			const response = await register({ redirect_uris: [uri], client_name: 'e2e client' });
			expect(response.status).toBe(201);
			expect(bodyOf(response).client_id).toEqual(expect.any(String));
		}
		for (const uri of ['http://example.com/cb', 'javascript:alert(1)']) {
			const response = await register({ redirect_uris: [uri], client_name: 'e2e client' });
			expect(response.status).toBe(400);
			expect(response.body).toEqual({ error: 'invalid_redirect_uri', error_description: expect.any(String) as string });
		}
	});

	it('DCR: 같은 IP로 제한+1번째 등록은 429 (T70)', async () => {
		const ip = randomIp();
		for (let i = 0; i < RATE_LIMITS.register.limit; i++) expect((await register({ redirect_uris: [REDIRECT], client_name: 'e2e limit' }, ip)).status).toBe(201);
		expect((await register({ redirect_uris: [REDIRECT], client_name: 'e2e limit' }, ip)).status).toBe(429);
		expect((await register({ redirect_uris: [REDIRECT], client_name: 'e2e limit' })).status).toBe(201);
	});

	it('Google 로그인 성공: 같은 계정 두 번이면 users 행 하나, 세션 쿠키는 호스트 전용·HttpOnly·SameSite (T72)', async () => {
		const first = await googleLogin('/device');
		expect(first.callback.status).toBe(302);
		expect(first.callback.headers.location).toBe('/device');
		expect(first.session).toMatch(/^vulnwatch_session=[A-Za-z0-9_-]{43}; Path=\/; Max-Age=3600; HttpOnly; SameSite=Lax$/);
		expect(first.session).not.toContain('Domain');
		// 로컬(http)이라 Secure가 없다. https 주소면 붙는다(google-login.service.spec)
		await googleLogin('/device');
		expect(await prisma.users.count({ where: { google_sub: sub } })).toBe(1);
	});

	it('Google 로그인 실패(nonce 다름): 사용자 행도 세션 쿠키도 없다 (T71)', async () => {
		const failedSub = `e2e-${randomUUID()}`;
		const failed = await googleLogin('/device', { sub: failedSub, nonce: 'other' });
		expect(failed.callback.status).toBe(400);
		expect(failed.session).toBeUndefined();
		expect(await prisma.users.count({ where: { google_sub: failedSub } })).toBe(0);
	});

	describe('인가 코드 + PKCE', () => {
		let clientId: string;
		let cookie: string;
		const authorizeUrl = (overrides: Record<string, string> = {}) =>
			`/oauth/authorize?${new URLSearchParams({ response_type: 'code', client_id: clientId, redirect_uri: REDIRECT, code_challenge: CHALLENGE, code_challenge_method: 'S256', state: 'xyz', ...overrides }).toString()}`;

		// 동의 화면에서 허용을 눌러 코드를 받는다
		async function authorize(): Promise<string> {
			const consent = await http().get(authorizeUrl()).set('cookie', cookie);
			expect(consent.status).toBe(200);
			const approved = await http()
				.post('/oauth/authorize')
				.set('cookie', cookie)
				.type('form')
				.send({ csrf: csrfOf(consent.text), client_id: clientId, redirect_uri: REDIRECT, code_challenge: CHALLENGE, state: 'xyz', decision: 'approve' });
			expect(approved.status).toBe(302);
			const location = new URL(approved.headers.location as string);
			expect(`${location.origin}${location.pathname}`).toBe(REDIRECT);
			expect(location.searchParams.get('state')).toBe('xyz');
			expect(location.searchParams.get('iss')).toBe(BASE);
			return location.searchParams.get('code')!;
		}
		const exchange = (code: string, overrides: Record<string, string> = {}) =>
			token({ grant_type: 'authorization_code', code, code_verifier: VERIFIER, client_id: clientId, redirect_uri: REDIRECT, ...overrides });

		beforeAll(async () => {
			clientId = bodyOf(await register({ redirect_uris: [REDIRECT], client_name: 'e2e mcp' })).client_id as string;
			cookie = (await googleLogin()).cookie;
		});

		it('로그인 전이면 Google 로그인으로 보내고, 동의 화면은 보안 헤더와 함께 나간다', async () => {
			const anonymous = await http().get(authorizeUrl());
			expect(anonymous.status).toBe(302);
			expect(anonymous.headers.location).toBe(`/auth/google/login?next=${encodeURIComponent(authorizeUrl())}`);

			const consent = await http().get(authorizeUrl()).set('cookie', cookie);
			expect(consent.headers['content-type']).toContain('text/html');
			expect(consent.headers['x-frame-options']).toBe('DENY');
			expect(consent.text).toContain('e2e mcp');
		});

		it('plain·challenge 없음은 invalid_request로 돌려보낸다 (T73)', async () => {
			for (const overrides of [{ code_challenge_method: 'plain' }, { code_challenge: '' }] as Record<string, string>[]) {
				const response = await http().get(authorizeUrl(overrides)).set('cookie', cookie);
				expect(response.status).toBe(302);
				expect(new URL(response.headers.location as string).searchParams.get('error')).toBe('invalid_request');
			}
		});

		it('redirect_uri가 등록값과 다르면 리다이렉트 없이 오류 화면 (T74)', async () => {
			for (const uri of [`${REDIRECT}/x`, `${REDIRECT}?x=1`, 'http://localhost:7777/c']) {
				const response = await http().get(authorizeUrl({ redirect_uri: uri })).set('cookie', cookie);
				expect(response.status).toBe(400);
				expect(response.headers.location).toBeUndefined();
			}
		});

		it('코드 교환: ES256·aud·1시간 토큰, 리프레시는 DB에 해시로 30일. 코드는 두 번 쓸 수 없다 (T77, T75, T65)', async () => {
			const code = await authorize();
			const response = await exchange(code);
			expect(response.status).toBe(200);
			expect(response.headers['cache-control']).toBe('no-store');
			const tokens = response.body as Tokens;
			expect(tokens).toMatchObject({ token_type: 'Bearer', expires_in: 3600 });
			expect(decodeProtectedHeader(tokens.access_token).alg).toBe('ES256');
			const claims = decodeJwt(tokens.access_token);
			expect(claims.aud).toBe(BASE);
			expect(claims.exp! - claims.iat!).toBe(3600);
			const row = await prisma.refresh_tokens.findUniqueOrThrow({ where: { token_hash: sha256Hex(tokens.refresh_token) } });
			expect(Math.round((row.expires_at.getTime() - row.created_at.getTime()) / 86_400_000)).toBe(30);

			const reused = await exchange(code);
			expect(reused.status).toBe(400);
			expect(bodyOf(reused).error).toBe('invalid_grant');
			expect((await check(tokens.access_token)).status).toBe(200);
		});

		it('틀린 verifier·다른 client_id·다른 redirect_uri는 invalid_grant (T76)', async () => {
			for (const overrides of [{ code_verifier: VERIFIER.replace(/.$/, 'x') }, { client_id: 'other' }, { redirect_uri: `${REDIRECT}2` }] as Record<string, string>[]) {
				const response = await exchange(await authorize(), overrides);
				expect(response.status).toBe(400);
				expect(bodyOf(response).error).toBe('invalid_grant');
			}
		});

		it('리프레시 교체, 재사용이면 계열 전체 폐기 (T78, T79)', async () => {
			const r1 = (await exchange(await authorize())).body as Tokens;
			const refresh = (refreshToken: string) => token({ grant_type: 'refresh_token', refresh_token: refreshToken, client_id: clientId });

			const r2 = (await refresh(r1.refresh_token)).body as Tokens;
			expect(r2.refresh_token).not.toBe(r1.refresh_token);
			expect((await prisma.refresh_tokens.findUniqueOrThrow({ where: { token_hash: sha256Hex(r1.refresh_token) } })).used_at).not.toBeNull();

			expect(bodyOf(await refresh(r1.refresh_token)).error).toBe('invalid_grant');
			expect(bodyOf(await refresh(r2.refresh_token)).error).toBe('invalid_grant');
			const family = (await prisma.refresh_tokens.findUniqueOrThrow({ where: { token_hash: sha256Hex(r1.refresh_token) } })).family_id;
			const rows = await prisma.refresh_tokens.findMany({ where: { family_id: family } });
			expect(rows).toHaveLength(2);
			expect(rows.every((row) => row.revoked_at !== null)).toBe(true);
			// 폐기된 계열의 액세스 토큰도 막힌다
			const blocked = await check(r2.access_token);
			expect(blocked.status).toBe(401);
			expect(blocked.headers['www-authenticate']).toBe(`${METADATA}, error="invalid_token"`);
		});
	});

	it('Device Flow: 승인 전 pending, 화면에서 승인하면 토큰 (T80, T82)', async () => {
		const started = await http().post('/oauth/device/code').set('user-agent', 'vulnwatch-e2e/1.0').set('x-forwarded-for', randomIp()).type('form').send({ client_id: CLI_CLIENT_ID });
		expect(started.status).toBe(200);
		const { device_code: deviceCode, user_code: userCode } = started.body as { device_code: string; user_code: string };
		expect(userCode).toMatch(/^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/);
		const poll = () => token({ grant_type: GRANT_DEVICE_CODE, device_code: deviceCode, client_id: CLI_CLIENT_ID });
		expect(bodyOf(await poll()).error).toBe('authorization_pending');

		const { cookie } = await googleLogin(`/device?user_code=${userCode}`);
		const entry = await http().get(`/device?user_code=${userCode}`).set('cookie', cookie);
		expect(entry.text).toContain(`value="${userCode}"`);
		const confirm = await http().post('/device').set('cookie', cookie).type('form').send({ csrf: csrfOf(entry.text), user_code: userCode });
		expect(confirm.status).toBe(200);
		expect(confirm.text).toContain('vulnwatch-e2e/1.0');
		const approved = await http()
			.post('/device/confirm')
			.set('cookie', cookie)
			.type('form')
			.send({ csrf: csrfOf(confirm.text), user_code: userCode.replace('-', ''), decision: 'approve' });
		expect(approved.status).toBe(200);

		// 폴링 간격(5초)을 지킨다
		await sleep(5_100);
		const issued = await poll();
		expect(issued.status).toBe(200);
		expect(decodeJwt((issued.body as Tokens).access_token).client_id).toBe(CLI_CLIENT_ID);
	}, 20_000);

	it('간격보다 빨리 폴링하면 slow_down (T81)', async () => {
		const started = await http().post('/oauth/device/code').set('x-forwarded-for', randomIp()).type('form').send({ client_id: CLI_CLIENT_ID });
		const poll = () => token({ grant_type: GRANT_DEVICE_CODE, device_code: bodyOf(started).device_code as string, client_id: CLI_CLIENT_ID });
		expect(bodyOf(await poll()).error).toBe('authorization_pending');
		expect(bodyOf(await poll()).error).toBe('slow_down');
	});

	it('폐기 후 리프레시는 invalid_grant, 액세스 토큰도 401 (T83)', async () => {
		const tokens = await signIn(app, `e2e-${randomUUID()}@example.com`);
		const revoked = await http().post('/oauth/revoke').type('form').send({ token: tokens.refresh_token });
		expect(revoked.status).toBe(200);
		expect(bodyOf(await token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: CLI_CLIENT_ID })).error).toBe('invalid_grant');
		expect((await check(tokens.access_token)).status).toBe(401);
		expect((await http().post('/oauth/revoke').type('form').send({ token: 'unknown' })).status).toBe(200);
	});

	it('만료·변조 토큰은 401 + error="invalid_token" (T85)', async () => {
		const expired = await signIn(app, `e2e-${randomUUID()}@example.com`, new Date(Date.now() - 2 * 60 * 60 * 1000));
		const response = await check(expired.access_token);
		expect(response.status).toBe(401);
		expect(response.headers['www-authenticate']).toBe(`${METADATA}, error="invalid_token"`);
		const fresh = await signIn(app, `e2e-${randomUUID()}@example.com`);
		expect((await check(`${fresh.access_token.slice(0, -2)}xx`)).status).toBe(401);
	});

	it('키 교체 후에도 이전 키로 서명한 토큰이 통과하고, 새 토큰은 새 kid. JWKS에 두 키 (T67)', async () => {
		const before = await signIn(app, `e2e-${randomUUID()}@example.com`);
		await app.get(SigningKeyService).rotate(new Date());
		const after = await app.get(TokenService).issue(before.user, CLI_CLIENT_ID, new Date());
		expect(decodeProtectedHeader(after.access_token).kid).not.toBe(decodeProtectedHeader(before.access_token).kid);
		expect((await check(before.access_token)).status).toBe(200);
		expect((await check(after.access_token)).status).toBe(200);
		const kids = (bodyOf(await http().get('/.well-known/jwks.json')).keys as { kid: string }[]).map((key) => key.kid);
		expect(kids).toEqual(expect.arrayContaining([decodeProtectedHeader(before.access_token).kid, decodeProtectedHeader(after.access_token).kid]));
	});
});
