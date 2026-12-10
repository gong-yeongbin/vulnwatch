import { createHash } from 'node:crypto';
import { decodeJwt } from 'jose';
import { configOf, tokenServices } from '../../../test/fakes';
import { AUTH_CODE_TTL_SEC, type AuthorizeParams, AuthorizationService } from './authorization.service';
import { GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN } from './ports/client.repository';

const NOW = new Date('2026-12-10T00:00:00Z');
const VERIFIER = 'v'.repeat(64);
const CHALLENGE = createHash('sha256').update(VERIFIER).digest('base64url');
const REDIRECT = 'https://a.example/cb';
const invalidGrant = { response: { error: 'invalid_grant', error_description: '인가 코드가 유효하지 않습니다.' } };

async function setup() {
	const services = await tokenServices(NOW);
	await services.clients.create({ id: 'mcp', client_name: 'Claude', redirect_uris: [REDIRECT], grant_types: [GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN] });
	const authorization = new AuthorizationService(services.clients, services.grants, services.users, services.tokens, configOf());
	const params = (overrides: AuthorizeParams = {}): AuthorizeParams => ({
		response_type: 'code',
		client_id: 'mcp',
		redirect_uri: REDIRECT,
		code_challenge: CHALLENGE,
		code_challenge_method: 'S256',
		state: 'st',
		...overrides,
	});
	// 동의까지 마쳐 코드를 받는다
	const codeFor = async (overrides: AuthorizeParams = {}) => {
		const checked = await authorization.check(params(overrides));
		if (checked.kind !== 'ok') throw new Error(checked.kind);
		return new URL(await authorization.approve(checked.request, services.user.id)).searchParams.get('code')!;
	};
	return { ...services, authorization, params, codeFor };
}

const queryOf = (url: string) => Object.fromEntries(new URL(url).searchParams);

describe('AuthorizationService.check', () => {
	it('S256만 진행한다. plain·challenge 없음은 invalid_request로 돌려보낸다 (T73)', async () => {
		const { authorization, params } = await setup();
		expect((await authorization.check(params())).kind).toBe('ok');
		for (const overrides of [{ code_challenge_method: 'plain' }, { code_challenge: undefined }, { code_challenge_method: undefined }, { code_challenge: 'short' }]) {
			const checked = await authorization.check(params(overrides));
			expect(checked.kind).toBe('redirect');
			expect(queryOf((checked as { url: string }).url)).toMatchObject({ error: 'invalid_request', state: 'st', iss: 'http://localhost:3002' });
		}
	});

	it('redirect_uri가 등록값과 글자 그대로 같지 않으면 리다이렉트 없이 오류 화면 (T74)', async () => {
		const { authorization, params } = await setup();
		for (const uri of ['https://a.example/cb/x', 'https://a.example/cb?x=1', 'https://a.example/c', undefined]) {
			expect(await authorization.check(params({ redirect_uri: uri }))).toEqual({ kind: 'error_page', message: '등록한 redirect_uri와 다릅니다.' });
		}
	});

	it('모르는 클라이언트·인가 코드를 쓸 수 없는 클라이언트(CLI)는 오류 화면', async () => {
		const { authorization, params } = await setup();
		for (const clientId of ['nope', undefined, 'vulnwatch-cli']) {
			expect(await authorization.check(params({ client_id: clientId }))).toEqual({ kind: 'error_page', message: '등록되지 않은 클라이언트입니다.' });
		}
	});

	it('response_type이 code가 아니거나 resource가 다른 서버면 돌려보낸다', async () => {
		const { authorization, params } = await setup();
		const wrongType = await authorization.check(params({ response_type: 'token' }));
		expect(queryOf((wrongType as { url: string }).url).error).toBe('unsupported_response_type');
		const wrongResource = await authorization.check(params({ resource: 'https://evil.example', state: undefined }));
		expect(queryOf((wrongResource as { url: string }).url)).toEqual({ error: 'invalid_target', error_description: 'resource가 이 서버가 아닙니다.', iss: 'http://localhost:3002' });
		expect((await authorization.check(params({ resource: 'http://localhost:3002/mcp' }))).kind).toBe('ok');
	});

	it('거부하면 access_denied와 state를 돌려보낸다', async () => {
		const { authorization, params } = await setup();
		const checked = await authorization.check(params());
		if (checked.kind !== 'ok') throw new Error();
		expect(queryOf(authorization.deny(checked.request))).toMatchObject({ error: 'access_denied', state: 'st' });
	});
});

describe('AuthorizationService.exchange', () => {
	it('코드는 수명 1분으로 저장하고, 한 번 교환하면 다시 쓸 수 없다 (T75)', async () => {
		const { authorization, codeFor, grants, user } = await setup();
		const code = await codeFor();
		expect(grants.ttls.get(`code:${code}`)).toBe(AUTH_CODE_TTL_SEC);

		const tokens = await authorization.exchange({ code, code_verifier: VERIFIER, client_id: 'mcp', redirect_uri: REDIRECT }, NOW);
		expect(decodeJwt(tokens.access_token)).toMatchObject({ sub: String(user.id), client_id: 'mcp', aud: 'http://localhost:3002' });
		await expect(authorization.exchange({ code, code_verifier: VERIFIER, client_id: 'mcp', redirect_uri: REDIRECT }, NOW)).rejects.toMatchObject(invalidGrant);
	});

	it('만료된 코드는 invalid_grant (T75)', async () => {
		const { authorization, codeFor, grants } = await setup();
		const code = await codeFor();
		grants.expire();
		await expect(authorization.exchange({ code, code_verifier: VERIFIER, client_id: 'mcp', redirect_uri: REDIRECT }, NOW)).rejects.toMatchObject(invalidGrant);
	});

	it('틀린 verifier·다른 client_id·다른 redirect_uri는 invalid_grant이고, 실패해도 코드는 소모된다 (T76)', async () => {
		const { authorization, codeFor } = await setup();
		for (const wrong of [{ code_verifier: 'w'.repeat(64) }, { client_id: 'other' }, { redirect_uri: 'https://a.example/cb2' }]) {
			const code = await codeFor();
			const attempt = { code, code_verifier: VERIFIER, client_id: 'mcp', redirect_uri: REDIRECT, ...wrong };
			await expect(authorization.exchange(attempt, NOW)).rejects.toMatchObject(invalidGrant);
			await expect(authorization.exchange({ ...attempt, ...{ code_verifier: VERIFIER, client_id: 'mcp', redirect_uri: REDIRECT } }, NOW)).rejects.toMatchObject(invalidGrant);
		}
	});

	it('필드가 빠지면 invalid_request, 사용자가 없어졌으면 invalid_grant', async () => {
		const { authorization, codeFor, users } = await setup();
		await expect(authorization.exchange({ code: 'x' }, NOW)).rejects.toMatchObject({ response: { error: 'invalid_request' } });
		const code = await codeFor();
		users.rows.length = 0;
		await expect(authorization.exchange({ code, code_verifier: VERIFIER, client_id: 'mcp', redirect_uri: REDIRECT }, NOW)).rejects.toMatchObject(invalidGrant);
	});
});
