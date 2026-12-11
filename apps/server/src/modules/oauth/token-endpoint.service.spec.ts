import { configOf, tokenServices } from '../../../test/fakes';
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
	const devices = new DeviceService(services.clients, services.grants, services.users, services.tokens, configOf());
	const endpoint = new TokenEndpointService(devices, services.tokens);
	return { ...services, devices, endpoint };
}

describe('TokenEndpointService', () => {
	it('grant_type별로 나눈다: 리프레시, 기기 코드, 그 밖(인가 코드 포함)은 unsupported_grant_type', async () => {
		const { endpoint, tokens, user, devices } = await setup();
		const issued = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		expect((await endpoint.token({ grant_type: 'refresh_token', refresh_token: issued.refresh_token, client_id: CLI_CLIENT_ID }, NOW)).token_type).toBe('Bearer');
		expect(await errorOf(() => endpoint.token({ grant_type: 'refresh_token', client_id: CLI_CLIENT_ID }, NOW))).toBe('invalid_request');

		const started = await devices.start(CLI_CLIENT_ID, { user_agent: '', ip: '' }, NOW);
		expect(await errorOf(() => endpoint.token({ grant_type: GRANT_DEVICE_CODE, device_code: started.device_code, client_id: CLI_CLIENT_ID }, NOW))).toBe('authorization_pending');

		expect(await errorOf(() => endpoint.token({ grant_type: 'password' }, NOW))).toBe('unsupported_grant_type');
		expect(await errorOf(() => endpoint.token({ grant_type: 'authorization_code', code: 'c' }, NOW))).toBe('unsupported_grant_type');
		expect(await errorOf(() => endpoint.token({}, NOW))).toBe('unsupported_grant_type');
		expect(await errorOf(() => endpoint.token(null, NOW))).toBe('invalid_request');
	});

	it('같은 이름이 여러 번 오면(배열) invalid_request', () => {
		expect(field({ a: 'x' }, 'a')).toBe('x');
		expect(field({}, 'a')).toBeUndefined();
		expect(() => field({ a: ['x', 'y'] }, 'a')).toThrow('Http Exception');
		expect(() => field({ a: ['x', 'y'] }, 'a')).toThrow(expect.objectContaining({ response: { error: 'invalid_request', error_description: 'a는 문자열 하나여야 합니다.' } }) as Error);
	});

	it('기기 코드·폐기', async () => {
		const { endpoint, tokens, user } = await setup();
		expect((await endpoint.deviceCode({ client_id: CLI_CLIENT_ID }, { user_agent: 'ua', ip: '1.1.1.1' }, NOW)).interval).toBe(5);
		expect(await errorOf(() => endpoint.deviceCode('x', { user_agent: 'ua', ip: '1.1.1.1' }, NOW))).toBe('invalid_client');

		const issued = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		await endpoint.revoke({ token: issued.refresh_token }, NOW);
		expect(await errorOf(() => endpoint.token({ grant_type: 'refresh_token', refresh_token: issued.refresh_token, client_id: CLI_CLIENT_ID }, NOW))).toBe('invalid_grant');
		expect(await errorOf(() => endpoint.revoke({}, NOW))).toBe('invalid_request');
		expect(await errorOf(() => endpoint.revoke(undefined, NOW))).toBe('invalid_request');
	});
});
