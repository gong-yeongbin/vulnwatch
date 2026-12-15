import { clean } from '../cli/output';
import { type Credentials, fromTokenResponse } from './credentials';
import { CLIENT_ID, DEVICE_CODE_GRANT, oauthErrorOf, postForm } from './oauth';

// RFC 8628: slow_down이면 간격을 5초 늘린다
export const SLOW_DOWN_STEP_MS = 5000;
const DEFAULT_INTERVAL_SEC = 5;
// 서버가 expires_in을 주지 않을 때. 서버 기본값(5분)과 같다
const DEFAULT_EXPIRES_SEC = 300;

export type LoginDeps = { out: (line: string) => void; sleep: (ms: number) => Promise<void>; now: () => number };
export type LoginResult = { ok: true; credentials: Credentials } | { ok: false; message: string };

const fail = (message: string): LoginResult => ({ ok: false, message });

// 기기 코드를 받아 주소·코드를 보여 주고, 사용자가 브라우저에서 승인할 때까지 폴링한다
export async function deviceLogin(serverUrl: string, { out, sleep, now }: LoginDeps): Promise<LoginResult> {
	const started = await postForm(serverUrl, '/oauth/device/code', { client_id: CLIENT_ID });
	const { device_code: deviceCode, user_code: userCode, verification_uri: uri, verification_uri_complete: complete, interval, expires_in: expiresIn } = started.body;
	if (started.status !== 200 || typeof deviceCode !== 'string' || typeof userCode !== 'string' || typeof uri !== 'string') {
		return fail(`Could not start login (${oauthErrorOf(started)})`);
	}
	out(`Open ${clean(typeof complete === 'string' ? complete : uri)} in your browser, check that the code is ${clean(userCode)}, and approve`);

	let intervalMs = (typeof interval === 'number' ? interval : DEFAULT_INTERVAL_SEC) * 1000;
	const deadline = now() + (typeof expiresIn === 'number' ? expiresIn : DEFAULT_EXPIRES_SEC) * 1000;
	while (now() < deadline) {
		await sleep(intervalMs);
		const polled = await postForm(serverUrl, '/oauth/token', { grant_type: DEVICE_CODE_GRANT, device_code: deviceCode, client_id: CLIENT_ID });
		if (polled.status === 200) {
			const credentials = fromTokenResponse(polled.body, now());
			return credentials ? { ok: true, credentials } : fail('Unexpected token response from the server');
		}
		const error = oauthErrorOf(polled);
		if (error === 'authorization_pending') continue;
		if (error === 'slow_down') {
			intervalMs += SLOW_DOWN_STEP_MS;
			continue;
		}
		if (error === 'access_denied') return fail('Login was denied in the browser');
		if (error === 'expired_token') break;
		return fail(`Login failed (${error})`);
	}
	return fail('The code expired. Run vulnwatch login again');
}
