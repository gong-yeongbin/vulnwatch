import { createHash } from 'node:crypto';
import type { PageResult } from '@/common/http/html';
import type { HttpRequest } from '@/common/http/request';
import { SessionService } from '@/modules/account/session.service';
import { configOf, MemorySessionStore, tokenServices } from '../../../test/fakes';
import { AuthorizationService } from './authorization.service';
import { BrowserFlowService } from './browser-flow.service';
import { DeviceService } from './device.service';
import { CLI_CLIENT_ID, GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN } from './ports/client.repository';

const NOW = new Date('2026-12-10T00:00:00Z');
const VERIFIER = 'v'.repeat(64);
const CHALLENGE = createHash('sha256').update(VERIFIER).digest('base64url');
const REDIRECT = 'http://localhost:7777/cb';
const CSRF = 'csrf-token';

async function setup() {
	const services = await tokenServices(NOW);
	await services.clients.create({ id: 'mcp', client_name: '<Claude>', redirect_uris: [REDIRECT], grant_types: [GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN] });
	const store = new MemorySessionStore();
	const sessions = new SessionService(store, configOf());
	const authorization = new AuthorizationService(services.clients, services.grants, services.users, services.tokens, configOf());
	const devices = new DeviceService(services.clients, services.grants, services.users, services.tokens, configOf());
	const flow = new BrowserFlowService(sessions, authorization, devices, services.users);
	const sid = await store.create({ user_id: services.user.id, csrf: CSRF });
	const request = (url: string, signedIn = true): HttpRequest => ({ ip: '1.1.1.1', url, headers: signedIn ? { cookie: `vulnwatch_session=${sid}` } : {} });
	return { ...services, store, flow, devices, request };
}

const html = (result: PageResult) => (result.kind === 'page' ? result.html : '');
const authorizeQuery = { response_type: 'code', client_id: 'mcp', redirect_uri: REDIRECT, code_challenge: CHALLENGE, code_challenge_method: 'S256', state: 's1' };
const consentBody = { csrf: CSRF, client_id: 'mcp', redirect_uri: REDIRECT, code_challenge: CHALLENGE, state: 's1' };

describe('BrowserFlowService: authorize', () => {
	it('로그인 세션이 없으면 Google 로그인으로 보내고 돌아올 주소를 붙인다', async () => {
		const { flow, request } = await setup();
		const url = '/oauth/authorize?client_id=mcp&x=1';
		expect(await flow.authorizePage(authorizeQuery, request(url, false))).toEqual({ kind: 'redirect', url: `/auth/google/login?next=${encodeURIComponent(url)}` });
	});

	it('세션이 있으면 클라이언트 이름(이스케이프)과 돌아갈 호스트를 보여 주는 동의 화면', async () => {
		const { flow, request } = await setup();
		const result = await flow.authorizePage(authorizeQuery, request('/oauth/authorize'));
		expect(result).toMatchObject({ kind: 'page', status: 200 });
		expect(html(result)).toContain('&#60;Claude&#62;');
		expect(html(result)).toContain('localhost:7777');
		expect(html(result)).toContain('dev@example.com');
		expect(html(result)).toContain(`name="csrf" value="${CSRF}"`);
	});

	it('잘못된 클라이언트·redirect_uri는 오류 화면, 그 밖의 오류는 클라이언트로 돌려보낸다. 배열 값은 없는 것으로 본다', async () => {
		const { flow, request } = await setup();
		expect(await flow.authorizePage({ ...authorizeQuery, client_id: 'nope' }, request('/'))).toMatchObject({ kind: 'page', status: 400 });
		expect(await flow.authorizePage({ ...authorizeQuery, redirect_uri: ['a', 'b'] as unknown as string }, request('/'))).toMatchObject({ kind: 'page', status: 400 });
		const plain = await flow.authorizePage({ ...authorizeQuery, code_challenge_method: 'plain' }, request('/'));
		expect(plain.kind === 'redirect' && plain.url).toContain('error=invalid_request');
	});

	it('세션 사용자가 없어졌으면 다시 로그인시킨다', async () => {
		const { flow, request, users } = await setup();
		users.rows.length = 0;
		expect((await flow.authorizePage(authorizeQuery, request('/oauth/authorize'))).kind).toBe('redirect');
	});

	it('동의하면 코드를, 거부하면 access_denied를 redirect_uri로 보낸다', async () => {
		const { flow, request } = await setup();
		const approved = await flow.authorizeSubmit({ ...consentBody, decision: 'approve' }, request('/oauth/authorize'));
		const url = new URL(approved.kind === 'redirect' ? approved.url : '');
		expect(`${url.origin}${url.pathname}`).toBe(REDIRECT);
		expect(url.searchParams.get('code')).toEqual(expect.any(String));
		expect(url.searchParams.get('state')).toBe('s1');

		const denied = await flow.authorizeSubmit({ ...consentBody, decision: 'deny' }, request('/oauth/authorize'));
		expect(denied.kind === 'redirect' && denied.url).toContain('error=access_denied');
	});

	it('세션 없음은 401, CSRF 불일치는 403, 바뀐 값은 다시 검사한다', async () => {
		const { flow, request } = await setup();
		expect(await flow.authorizeSubmit({ ...consentBody, decision: 'approve' }, request('/', false))).toMatchObject({ status: 401 });
		expect(await flow.authorizeSubmit({ ...consentBody, csrf: 'wrong', decision: 'approve' }, request('/'))).toMatchObject({ status: 403 });
		expect(await flow.authorizeSubmit({ decision: 'approve' }, request('/'))).toMatchObject({ status: 403 });
		expect(await flow.authorizeSubmit({ ...consentBody, redirect_uri: 'http://localhost:7777/other' }, request('/'))).toMatchObject({ status: 400 });
		const badChallenge = await flow.authorizeSubmit({ ...consentBody, code_challenge: 'x' }, request('/'));
		expect(badChallenge.kind === 'redirect' && badChallenge.url).toContain('error=invalid_request');
		expect(await flow.authorizeSubmit('not an object', request('/'))).toMatchObject({ status: 403 });
	});
});

describe('BrowserFlowService: 기기 승인', () => {
	it('세션이 없으면 로그인으로, 있으면 코드 입력 화면(미리 채움)', async () => {
		const { flow, request } = await setup();
		expect((await flow.devicePage('BCDF-GHJK', request('/device?user_code=BCDF-GHJK', false))).kind).toBe('redirect');
		const page = await flow.devicePage('BCDF-GHJK', request('/device'));
		expect(html(page)).toContain('value="BCDF-GHJK"');
		expect(html(await flow.devicePage(undefined, request('/device')))).toContain('value=""');
	});

	it('맞는 코드면 요청 기기 정보(User-Agent·IP·시각)를 보여 주고, 승인하면 토큰 폴링이 성공한다 (T82, T80)', async () => {
		const { flow, request, devices } = await setup();
		const started = await devices.start(CLI_CLIENT_ID, { user_agent: 'vulnwatch/0.0.1 <script>', ip: '10.9.8.7' }, NOW);
		const confirm = await flow.deviceLookup({ csrf: CSRF, user_code: started.user_code }, request('/device'));
		expect(confirm).toMatchObject({ kind: 'page', status: 200 });
		expect(html(confirm)).toContain('vulnwatch/0.0.1 &#60;script&#62;');
		expect(html(confirm)).toContain('10.9.8.7');
		expect(html(confirm)).toContain(NOW.toISOString());

		expect(await flow.deviceConfirm({ csrf: CSRF, user_code: started.user_code, decision: 'approve' }, request('/device/confirm'))).toMatchObject({ status: 200 });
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
