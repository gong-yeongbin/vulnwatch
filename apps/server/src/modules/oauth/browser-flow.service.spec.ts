import type { PageResult } from '@/common/http/html';
import type { HttpRequest } from '@/common/http/request';
import { SessionService } from '@/modules/account/session.service';
import { configOf, MemorySessionStore, tokenServices } from '../../../test/fakes';
import { BrowserFlowService } from './browser-flow.service';
import { DeviceService } from './device.service';
import { CLI_CLIENT_ID } from './ports/client.repository';

const NOW = new Date('2026-12-10T00:00:00Z');
const CSRF = 'csrf-token';

async function setup() {
	const services = await tokenServices(NOW);
	const store = new MemorySessionStore();
	const sessions = new SessionService(store, configOf());
	const devices = new DeviceService(services.clients, services.grants, services.users, services.tokens, configOf());
	const flow = new BrowserFlowService(sessions, devices, services.users);
	const sid = await store.create({ user_id: services.user.id, csrf: CSRF });
	const request = (url: string, signedIn = true): HttpRequest => ({ ip: '1.1.1.1', url, headers: signedIn ? { cookie: `vulnwatch_session=${sid}` } : {} });
	return { ...services, store, flow, devices, request };
}

const html = (result: PageResult) => (result.kind === 'page' ? result.html : '');

describe('BrowserFlowService: 기기 승인', () => {
	it('세션이 없으면 로그인으로. 링크(코드 포함)로 오면 바로 승인 화면(코드는 보이지 않음), 코드가 없으면 입력 화면, 틀리면 다시 입력', async () => {
		const { flow, request, devices } = await setup();
		expect((await flow.devicePage('BCDF-GHJK', request('/device?user_code=BCDF-GHJK', false))).kind).toBe('redirect');
		const started = await devices.start(CLI_CLIENT_ID, { user_agent: 'vulnwatch/0.0.1', ip: '10.9.8.7' }, NOW);
		const confirm = await flow.devicePage(started.user_code, request('/device'));
		expect(confirm).toMatchObject({ kind: 'page', status: 200 });
		expect(html(confirm)).toContain('Claude Code에서 직접 연 링크일 때만 승인하세요');
		expect(html(confirm)).toContain('name="decision" value="approve" class="primary"');
		expect(html(confirm)).not.toContain(started.user_code);
		expect(html(confirm)).not.toContain('<dt>코드</dt>');

		for (const code of [undefined, '']) expect(html(await flow.devicePage(code, request('/device')))).toContain('value=""');
		const wrong = await flow.devicePage('BCDF-GHJK', request('/device'));
		expect(wrong).toMatchObject({ status: 400 });
		expect(html(wrong)).toContain('코드가 맞지 않거나');
	});

	it('맞는 코드면 요청 기기 정보(User-Agent·IP·시각)를 보여 주고, 승인하면 토큰 폴링이 성공한다 (T82, T80)', async () => {
		const { flow, request, devices } = await setup();
		const started = await devices.start(CLI_CLIENT_ID, { user_agent: 'vulnwatch/0.0.1 <script>', ip: '10.9.8.7' }, NOW);
		const confirm = await flow.deviceLookup({ csrf: CSRF, user_code: started.user_code }, request('/device'));
		expect(confirm).toMatchObject({ kind: 'page', status: 200 });
		expect(html(confirm)).toContain('vulnwatch/0.0.1 &#60;script&#62;');
		expect(html(confirm)).toContain('10.9.8.7');
		expect(html(confirm)).toContain('2026-12-10 09:00:00 (UTC+9)');

		const approved = await flow.deviceConfirm({ csrf: CSRF, user_code: started.user_code, decision: 'approve' }, request('/device/confirm'));
		expect(approved).toMatchObject({ status: 200 });
		expect(html(approved)).toContain('<h1>✅ Connected</h1>');
		expect(html(approved)).toContain('Head back to Claude Code and pick up where you left off.');
		expect((await devices.poll(started.device_code, CLI_CLIENT_ID, NOW)).access_token).toEqual(expect.any(String));
		// 이미 처리한 코드는 다시 처리하지 않는다
		expect(await flow.deviceConfirm({ csrf: CSRF, user_code: started.user_code, decision: 'approve' }, request('/device/confirm'))).toMatchObject({ status: 400 });
	});

	it('거부하면 거부 화면', async () => {
		const { flow, request, devices } = await setup();
		const started = await devices.start(CLI_CLIENT_ID, { user_agent: '', ip: '1' }, NOW);
		const denied = await flow.deviceConfirm({ csrf: CSRF, user_code: started.user_code, decision: 'deny' }, request('/device/confirm'));
		expect(html(denied)).toContain('거부했습니다');
		expect(html(await flow.deviceLookup({ csrf: CSRF, user_code: started.user_code }, request('/device')))).toContain('코드가 맞지 않거나');
	});

	it('틀린 코드는 다시 입력받고, 5번 틀리면 429 (T82)', async () => {
		const { flow, request } = await setup();
		for (let i = 1; i < 5; i++) expect(await flow.deviceLookup({ csrf: CSRF, user_code: 'BCDF-GHJK' }, request('/device'))).toMatchObject({ status: 400 });
		expect(await flow.deviceLookup({ csrf: CSRF, user_code: 'BCDF-GHJK' }, request('/device'))).toMatchObject({ status: 429 });
	});

	it('승인으로 바로 보내 코드를 추측해도 같은 횟수로 막힌다. 잠긴 뒤에는 맞는 코드도 승인하지 않는다 (T82)', async () => {
		const { flow, request, devices } = await setup();
		const started = await devices.start(CLI_CLIENT_ID, { user_agent: '', ip: '1' }, NOW);
		const confirm = (userCode: string) => flow.deviceConfirm({ csrf: CSRF, user_code: userCode, decision: 'approve' }, request('/device/confirm'));
		for (let i = 1; i < 5; i++) expect(await confirm('BCDF-GHJK')).toMatchObject({ status: 400 });
		expect(await confirm('BCDF-GHJK')).toMatchObject({ status: 429 });
		expect(await confirm(started.user_code)).toMatchObject({ status: 429 });
		expect(await flow.deviceLookup({ csrf: CSRF, user_code: started.user_code }, request('/device'))).toMatchObject({ status: 429 });
		await expect(devices.poll(started.device_code, CLI_CLIENT_ID, NOW)).rejects.toMatchObject({ response: { error: 'authorization_pending' } });
	});

	it('세션 없음 401, CSRF 불일치 403', async () => {
		const { flow, request } = await setup();
		expect(await flow.deviceLookup({ csrf: CSRF, user_code: 'x' }, request('/', false))).toMatchObject({ status: 401 });
		expect(await flow.deviceLookup({ csrf: 'no', user_code: 'x' }, request('/'))).toMatchObject({ status: 403 });
		expect(await flow.deviceConfirm({ csrf: CSRF }, request('/', false))).toMatchObject({ status: 401 });
		expect(await flow.deviceConfirm({ csrf: 'no' }, request('/'))).toMatchObject({ status: 403 });
	});
});
