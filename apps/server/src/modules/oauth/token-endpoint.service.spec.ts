import { createHash } from 'node:crypto';
import { configOf, MemoryClients, tokenServices } from '../../../test/fakes';
import { AuthorizationService } from './authorization.service';
import { ClientRegistrationService } from './client-registration.service';
import { DeviceService } from './device.service';
import { CLI_CLIENT_ID, GRANT_DEVICE_CODE } from './ports/client.repository';
import { field, TokenEndpointService } from './token-endpoint.service';

const NOW = new Date('2026-12-10T00:00:00Z');
const errorOf = (run: () => Promise<unknown>) =>
	run()
		.then(() => 'ok')
		.catch((error: { response: { error: string } }) => error.response.error);

async function setup() {
	const services = await tokenServices(NOW);
	const registration = new ClientRegistrationService(services.clients);
	const authorization = new AuthorizationService(services.clients, services.grants, services.users, services.tokens, configOf());
	const devices = new DeviceService(services.clients, services.grants, services.users, services.tokens, configOf());
	const endpoint = new TokenEndpointService(registration, authorization, devices, services.tokens);
	return { ...services, registration, authorization, devices, endpoint };
}

describe('ClientRegistrationService (DCR)', () => {
	it('https·localhost redirect_uri는 등록하고 client_id를 준다 (T69)', async () => {
		const registration = new ClientRegistrationService(new MemoryClients());
		for (const uri of ['http://localhost:1234/cb', 'http://127.0.0.1/cb', 'https://example.com/cb']) {
			const registered = await registration.register({ redirect_uris: [uri], client_name: 'Claude Code', logo_uri: 'ignored' });
			expect(registered).toMatchObject({
				client_name: 'Claude Code',
				redirect_uris: [uri],
				grant_types: ['authorization_code', 'refresh_token'],
				response_types: ['code'],
				token_endpoint_auth_method: 'none',
				client_id_issued_at: Date.parse('2026-12-10T00:00:00Z') / 1000,
			});
			expect(registered.client_id).toMatch(/^[A-Za-z0-9_-]{22}$/);
		}
	});

	it('http 외부 주소·javascript: 등은 invalid_redirect_uri (T69)', async () => {
		const registration = new ClientRegistrationService(new MemoryClients());
		for (const redirectUris of [['http://example.com/cb'], ['javascript:alert(1)'], [], 'https://a.example/cb', [1], Array(11).fill('https://a.example/cb')]) {
			expect(await errorOf(() => registration.register({ redirect_uris: redirectUris }))).toBe('invalid_redirect_uri');
		}
	});

	it('device_code·비밀 클라이언트 방식은 받지 않는다', async () => {
		const registration = new ClientRegistrationService(new MemoryClients());
		const uris = ['https://a.example/cb'];
		expect(await errorOf(() => registration.register({ redirect_uris: uris, grant_types: [GRANT_DEVICE_CODE] }))).toBe('invalid_client_metadata');
		expect(await errorOf(() => registration.register({ redirect_uris: uris, grant_types: 'authorization_code' }))).toBe('invalid_client_metadata');
		expect(await errorOf(() => registration.register({ redirect_uris: uris, token_endpoint_auth_method: 'client_secret_basic' }))).toBe('invalid_client_metadata');
		expect(await errorOf(() => registration.register({ redirect_uris: uris, grant_types: ['authorization_code'], token_endpoint_auth_method: 'none' }))).toBe('ok');
	});

	it('이름이 없으면 기본 이름, 제어 문자는 빼고 100자로 자른다', async () => {
		const registration = new ClientRegistrationService(new MemoryClients());
		const uris = ['https://a.example/cb'];
		expect((await registration.register({ redirect_uris: uris })).client_name).toBe('MCP 클라이언트');
		expect((await registration.register({ redirect_uris: uris, client_name: '\n\u0000 ' })).client_name).toBe('MCP 클라이언트');
		expect((await registration.register({ redirect_uris: uris, client_name: 'a\nb\u007fc' })).client_name).toBe('abc');
		expect((await registration.register({ redirect_uris: uris, client_name: 'x'.repeat(150) })).client_name).toHaveLength(100);
	});
});

describe('TokenEndpointService', () => {
	it('grant_type별로 나눈다: 인가 코드, 리프레시, 기기 코드, 그 밖은 unsupported_grant_type', async () => {
		const { endpoint, registration, authorization, tokens, user, devices } = await setup();
		const { client_id: clientId } = await registration.register({ redirect_uris: ['https://a.example/cb'] });
		const verifier = 'v'.repeat(50);
		const checked = await authorization.check({
			response_type: 'code',
			client_id: clientId,
			redirect_uri: 'https://a.example/cb',
			code_challenge: createHash('sha256').update(verifier).digest('base64url'),
			code_challenge_method: 'S256',
		});
		if (checked.kind !== 'ok') throw new Error();
		const code = new URL(await authorization.approve(checked.request, user.id)).searchParams.get('code')!;
		const byCode = await endpoint.token({ grant_type: 'authorization_code', code, code_verifier: verifier, client_id: clientId, redirect_uri: 'https://a.example/cb' }, NOW);
		expect(byCode.token_type).toBe('Bearer');

		const issued = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		expect((await endpoint.token({ grant_type: 'refresh_token', refresh_token: issued.refresh_token, client_id: CLI_CLIENT_ID }, NOW)).token_type).toBe('Bearer');
		expect(await errorOf(() => endpoint.token({ grant_type: 'refresh_token', client_id: CLI_CLIENT_ID }, NOW))).toBe('invalid_request');

		const started = await devices.start(CLI_CLIENT_ID, { user_agent: '', ip: '' }, NOW);
		expect(await errorOf(() => endpoint.token({ grant_type: GRANT_DEVICE_CODE, device_code: started.device_code, client_id: CLI_CLIENT_ID }, NOW))).toBe('authorization_pending');

		expect(await errorOf(() => endpoint.token({ grant_type: 'password' }, NOW))).toBe('unsupported_grant_type');
		expect(await errorOf(() => endpoint.token({}, NOW))).toBe('unsupported_grant_type');
		expect(await errorOf(() => endpoint.token(null, NOW))).toBe('invalid_request');
	});

	it('같은 이름이 여러 번 오면(배열) invalid_request', () => {
		expect(field({ a: 'x' }, 'a')).toBe('x');
		expect(field({}, 'a')).toBeUndefined();
		expect(() => field({ a: ['x', 'y'] }, 'a')).toThrow('Http Exception');
		expect(() => field({ a: ['x', 'y'] }, 'a')).toThrow(expect.objectContaining({ response: { error: 'invalid_request', error_description: 'a는 문자열 하나여야 합니다.' } }) as Error);
	});

	it('DCR 본문이 객체가 아니면 invalid_client_metadata, 기기 코드·폐기', async () => {
		const { endpoint, tokens, user } = await setup();
		expect(await errorOf(() => endpoint.register([1]))).toBe('invalid_client_metadata');
		expect(await errorOf(() => endpoint.register('x'))).toBe('invalid_client_metadata');
		expect((await endpoint.register({ redirect_uris: ['https://a.example/cb'] })).client_id).toEqual(expect.any(String));

		expect((await endpoint.deviceCode({ client_id: CLI_CLIENT_ID }, { user_agent: 'ua', ip: '1.1.1.1' }, NOW)).interval).toBe(5);
		expect(await errorOf(() => endpoint.deviceCode('x', { user_agent: 'ua', ip: '1.1.1.1' }, NOW))).toBe('invalid_client');

		const issued = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		await endpoint.revoke({ token: issued.refresh_token }, NOW);
		expect(await errorOf(() => endpoint.token({ grant_type: 'refresh_token', refresh_token: issued.refresh_token, client_id: CLI_CLIENT_ID }, NOW))).toBe('invalid_grant');
		expect(await errorOf(() => endpoint.revoke({}, NOW))).toBe('invalid_request');
		expect(await errorOf(() => endpoint.revoke(undefined, NOW))).toBe('invalid_request');
	});
});
