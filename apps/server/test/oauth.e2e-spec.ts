import { randomInt, randomUUID } from 'node:crypto';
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
import { PrismaService } from '@/infra/prisma/prisma.service';
import { CLI_CLIENT_ID, GRANT_DEVICE_CODE } from '@/modules/oauth/ports/client.repository';
import { SigningKeyService } from '@/modules/oauth/signing-key.service';
import { REFRESH_TOKEN_TTL_MS, TokenService } from '@/modules/oauth/token.service';

const BASE = 'http://localhost:3002';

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
		await app.close();
		server.close();
	});

	it('인가 서버 메타데이터. 인가 코드·DCR·보호 리소스 메타데이터는 없다 (T68)', async () => {
		const as = await http().get('/.well-known/oauth-authorization-server');
		expect(as.status).toBe(200);
		expect(as.body).toMatchObject({
			issuer: BASE,
			device_authorization_endpoint: `${BASE}/oauth/device/code`,
			token_endpoint: `${BASE}/oauth/token`,
			revocation_endpoint: `${BASE}/oauth/revoke`,
			jwks_uri: `${BASE}/.well-known/jwks.json`,
			grant_types_supported: ['refresh_token', GRANT_DEVICE_CODE],
		});
		for (const name of ['authorization_endpoint', 'registration_endpoint', 'code_challenge_methods_supported']) expect(as.body).not.toHaveProperty(name);
		expect((await http().get('/.well-known/oauth-protected-resource')).status).toBe(404);
		expect((await http().post('/oauth/register').send({ redirect_uris: ['http://localhost:7777/cb'] })).status).toBe(404);
		expect((await http().get('/oauth/authorize?response_type=code&client_id=x')).status).toBe(404);
		const { access_token: accessToken } = await signIn(app, `e2e-${randomUUID()}@example.com`);
		expect(decodeJwt(accessToken).aud).toBe(BASE);
	});

	it('JWKS는 ES256 공개 키만 (T66)', async () => {
		const keys = bodyOf(await http().get('/.well-known/jwks.json')).keys as Record<string, unknown>[];
		expect(keys.length).toBeGreaterThanOrEqual(1);
		for (const key of keys) {
			expect(key).toMatchObject({ kty: 'EC', crv: 'P-256', alg: 'ES256', kid: expect.any(String) as string });
			expect(key).not.toHaveProperty('d');
		}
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

	it('Device Flow: 승인 전 pending, 화면에서 승인하면 토큰 (T80, T82)', async () => {
		const started = await http().post('/oauth/device/code').set('user-agent', 'vulnwatch-e2e/1.0').set('x-forwarded-for', randomIp()).type('form').send({ client_id: CLI_CLIENT_ID });
		expect(started.status).toBe(200);
		const { device_code: deviceCode, user_code: userCode } = started.body as { device_code: string; user_code: string };
		expect(userCode).toMatch(/^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/);
		const poll = () => token({ grant_type: GRANT_DEVICE_CODE, device_code: deviceCode, client_id: CLI_CLIENT_ID });
		expect(bodyOf(await poll()).error).toBe('authorization_pending');

		const { cookie } = await googleLogin(`/device?user_code=${userCode}`);
		// 링크로 오면 코드 입력 없이 바로 승인 화면
		const confirm = await http().get(`/device?user_code=${userCode}`).set('cookie', cookie);
		expect(confirm.status).toBe(200);
		expect(confirm.headers['content-security-policy']).toContain("form-action 'self'");
		expect(confirm.headers['x-frame-options']).toBe('DENY');
		expect(confirm.text).toContain('vulnwatch-e2e/1.0');
		expect(confirm.text).not.toContain(userCode);
		// 코드 입력 화면(링크 없이 온 경우)도 그대로 쓸 수 있다
		const entry = await http().get('/device').set('cookie', cookie);
		const typed = await http().post('/device').set('cookie', cookie).type('form').send({ csrf: csrfOf(entry.text), user_code: userCode });
		expect(typed.status).toBe(200);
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
		expect(issued.headers['cache-control']).toBe('no-store');
		const tokens = issued.body as Tokens;
		expect(tokens).toMatchObject({ token_type: 'Bearer', expires_in: 3600 });
		expect(decodeProtectedHeader(tokens.access_token).alg).toBe('ES256');
		const claims = decodeJwt(tokens.access_token);
		expect(claims).toMatchObject({ aud: BASE, client_id: CLI_CLIENT_ID });
		expect(claims.exp! - claims.iat!).toBe(3600);
		const row = await prisma.refresh_tokens.findUniqueOrThrow({ where: { token_hash: sha256Hex(tokens.refresh_token) } });
		expect(Math.round((row.expires_at.getTime() - row.created_at.getTime()) / 86_400_000)).toBe(30);
		expect((await check(tokens.access_token)).status).toBe(200);
	}, 20_000);

	it('리프레시 교체, 재사용이면 계열 전체 폐기 (T78, T79)', async () => {
		const r1 = await signIn(app, `e2e-${randomUUID()}@example.com`);
		const refresh = (refreshToken: string) => token({ grant_type: 'refresh_token', refresh_token: refreshToken, client_id: CLI_CLIENT_ID });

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
		expect(blocked.headers['www-authenticate']).toBe('Bearer error="invalid_token"');
	});

	it('리프레시 발급이 그 사용자의 만료 행을 DB에서 지운다. 만료 전 행과 다른 사용자의 행은 남는다 (T12)', async () => {
		const email = `e2e-${randomUUID()}@example.com`;
		const past = new Date(Date.now() - REFRESH_TOKEN_TTL_MS - 60_000);
		const f = await signIn(app, email);
		const e = await signIn(app, email, past);
		const g = await signIn(app, `e2e-${randomUUID()}@example.com`, past);
		const rowOf = (refreshToken: string) => prisma.refresh_tokens.findUnique({ where: { token_hash: sha256Hex(refreshToken) } });
		for (const issued of [e, f, g]) expect(await rowOf(issued.refresh_token)).not.toBeNull();

		const response = await token({ grant_type: 'refresh_token', refresh_token: f.refresh_token, client_id: CLI_CLIENT_ID });
		expect(response.status).toBe(200);
		expect((response.body as Tokens).refresh_token).toEqual(expect.any(String));
		expect(await rowOf(e.refresh_token)).toBeNull();
		expect((await rowOf(f.refresh_token))!.used_at).not.toBeNull();
		expect(await rowOf(g.refresh_token)).not.toBeNull();
	});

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
		expect(response.headers['www-authenticate']).toBe('Bearer error="invalid_token"');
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
