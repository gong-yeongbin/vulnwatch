import { decodeJwt } from 'jose';
import { configOf, tokenServices } from '../../../test/fakes';
import { DEVICE_CODE_TTL_SEC, DeviceService, POLL_INTERVAL_SEC, USER_CODE_MAX_FAILURES } from './device.service';
import { CLI_CLIENT_ID, GRANT_REFRESH_TOKEN } from './ports/client.repository';

const NOW = new Date('2026-12-10T00:00:00Z');
const at = (sec: number) => new Date(NOW.getTime() + sec * 1000);
const DEVICE = { user_agent: 'vulnwatch/0.0.1 node/24', ip: '10.0.0.1' };

async function setup() {
	const services = await tokenServices(NOW);
	const devices = new DeviceService(services.clients, services.grants, services.users, services.tokens, configOf());
	const started = await devices.start(CLI_CLIENT_ID, DEVICE, NOW);
	return { ...services, devices, started };
}

const errorOf = (promise: Promise<unknown>) => promise.then(() => 'ok').catch((error: { response: { error: string } }) => error.response.error);

describe('DeviceService', () => {
	it('기기 코드와 XXXX-XXXX 사용자 코드, 승인 주소, 수명 5분, 간격 5초를 낸다. 저장 키에 원문이 없다 (T82)', async () => {
		const { started, grants } = await setup();
		expect(started).toMatchObject({
			verification_uri: 'http://localhost:3002/device',
			verification_uri_complete: `http://localhost:3002/device?user_code=${started.user_code}`,
			expires_in: DEVICE_CODE_TTL_SEC,
			interval: POLL_INTERVAL_SEC,
		});
		expect(started.user_code).toMatch(/^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/);
		expect(started.device_code.length).toBeGreaterThanOrEqual(43);
		expect(grants.ttls.get(`device:${started.device_code}`)).toBe(DEVICE_CODE_TTL_SEC);
		expect(DEVICE_CODE_TTL_SEC).toBe(300);
		expect(grants.devices.get(started.device_code)).toMatchObject({ status: 'pending', user_agent: DEVICE.user_agent, ip: DEVICE.ip, created_at: NOW.toISOString() });
	});

	it('Device Flow를 쓸 수 없는 클라이언트는 invalid_client', async () => {
		const { devices, clients } = await setup();
		clients.rows.push({ id: 'refresh-only', client_name: 'x', grant_types: [GRANT_REFRESH_TOKEN], created_at: NOW });
		for (const clientId of ['refresh-only', 'nope', undefined]) await expect(errorOf(devices.start(clientId, DEVICE, NOW))).resolves.toBe('invalid_client');
	});

	it('승인 전 authorization_pending, 승인 뒤 토큰 (T80)', async () => {
		const { devices, started, user } = await setup();
		expect(await errorOf(devices.poll(started.device_code, CLI_CLIENT_ID, at(0)))).toBe('authorization_pending');
		expect(await devices.decide(started.user_code, user.id, true, 's')).toBe('decided');
		const tokens = await devices.poll(started.device_code, CLI_CLIENT_ID, at(5));
		expect(decodeJwt(tokens.access_token)).toMatchObject({ sub: String(user.id), client_id: CLI_CLIENT_ID });
		expect(tokens.refresh_token).toEqual(expect.any(String));
	});

	it('간격보다 빨리 오면 slow_down이고 간격이 5초씩 늘어난다 (T81)', async () => {
		const { devices, started } = await setup();
		expect(await errorOf(devices.poll(started.device_code, CLI_CLIENT_ID, at(0)))).toBe('authorization_pending');
		expect(await errorOf(devices.poll(started.device_code, CLI_CLIENT_ID, at(2)))).toBe('slow_down');
		// 이제 간격은 10초. 7초 뒤도 빠르다
		expect(await errorOf(devices.poll(started.device_code, CLI_CLIENT_ID, at(9)))).toBe('slow_down');
		expect(await errorOf(devices.poll(started.device_code, CLI_CLIENT_ID, at(24)))).toBe('authorization_pending');
	});

	it('거부 뒤 access_denied, 수명이 지나면 expired_token, 승인 후 같은 코드 재사용은 invalid_grant (T81)', async () => {
		const denied = await setup();
		await denied.devices.decide(denied.started.user_code, denied.user.id, false, 's');
		expect(await errorOf(denied.devices.poll(denied.started.device_code, CLI_CLIENT_ID, at(0)))).toBe('access_denied');

		const expired = await setup();
		expired.grants.expire();
		expect(await errorOf(expired.devices.poll(expired.started.device_code, CLI_CLIENT_ID, at(0)))).toBe('expired_token');

		const reused = await setup();
		await reused.devices.decide(reused.started.user_code, reused.user.id, true, 's');
		await reused.devices.poll(reused.started.device_code, CLI_CLIENT_ID, at(0));
		expect(await errorOf(reused.devices.poll(reused.started.device_code, CLI_CLIENT_ID, at(10)))).toBe('invalid_grant');
	});

	it('다른 클라이언트·필드 누락·사용자 없음', async () => {
		const { devices, started, users, user } = await setup();
		expect(await errorOf(devices.poll(started.device_code, 'other', at(0)))).toBe('invalid_grant');
		expect(await errorOf(devices.poll(undefined, CLI_CLIENT_ID, at(0)))).toBe('invalid_request');
		await devices.decide(started.user_code, user.id, true, 's');
		users.rows.length = 0;
		expect(await errorOf(devices.poll(started.device_code, CLI_CLIENT_ID, at(10)))).toBe('invalid_grant');
	});

	it('사용자 코드는 대소문자·하이픈 없이 입력해도 찾고, 이미 처리했거나 틀린 코드는 못 찾는다', async () => {
		const { devices, started, user } = await setup();
		const found = await devices.lookup(started.user_code.toLowerCase().replace('-', ''), 's');
		expect(found).toMatchObject({ status: 'found', user_code: started.user_code.replace('-', ''), grant: { user_agent: DEVICE.user_agent } });
		expect(await devices.lookup('BCDF-GHJK', 's')).toEqual({ status: 'not_found' });
		expect(await devices.lookup('not-a-code', 's')).toEqual({ status: 'not_found' });
		await devices.decide(started.user_code, user.id, true, 's');
		expect(await devices.lookup(started.user_code, 's2')).toEqual({ status: 'not_found' });
		expect(await devices.decide(started.user_code, user.id, true, 's3')).toBe('not_found');
		expect(await devices.decide('bad', user.id, true, 's3')).toBe('not_found');
	});

	it('틀린 코드를 5번 넣으면 막히고, 맞는 코드도 받지 않는다 (T82)', async () => {
		const { devices, started } = await setup();
		for (let i = 1; i < USER_CODE_MAX_FAILURES; i++) expect(await devices.lookup('BCDF-GHJK', 'user:1')).toEqual({ status: 'not_found' });
		expect(await devices.lookup('BCDF-GHJK', 'user:1')).toEqual({ status: 'locked' });
		expect(await devices.lookup(started.user_code, 'user:1')).toEqual({ status: 'locked' });
		// 다른 사용자는 따로 센다
		expect((await devices.lookup(started.user_code, 'user:2')).status).toBe('found');
	});

	it('승인 단계로 바로 보내도 같은 횟수를 센다. 5번 틀리면 맞는 코드로 승인해도 받지 않고 폴링은 계속 pending (T82)', async () => {
		const { devices, started, user } = await setup();
		for (let i = 1; i < USER_CODE_MAX_FAILURES; i++) expect(await devices.decide('BCDF-GHJK', user.id, true, 'user:1')).toBe('not_found');
		expect(await devices.decide('BCDF-GHJK', user.id, true, 'user:1')).toBe('locked');
		expect(await devices.decide(started.user_code, user.id, true, 'user:1')).toBe('locked');
		expect(await errorOf(devices.poll(started.device_code, CLI_CLIENT_ID, at(0)))).toBe('authorization_pending');
	});

	it('코드 입력에서 잠기면 승인도 막힌다 (T82)', async () => {
		const { devices, started, user } = await setup();
		for (let i = 0; i < USER_CODE_MAX_FAILURES; i++) await devices.lookup('BCDF-GHJK', 'user:1');
		expect(await devices.decide(started.user_code, user.id, true, 'user:1')).toBe('locked');
	});
});
