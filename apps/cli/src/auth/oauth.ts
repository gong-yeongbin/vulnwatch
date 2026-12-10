import { REQUEST_TIMEOUT_MS } from '../api/client';

// 서버 마이그레이션이 넣어 둔 CLI 클라이언트(device_code·refresh_token)
export const CLIENT_ID = 'vulnwatch-cli';
export const DEVICE_CODE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';

export type FormResponse = { status: number; body: Record<string, unknown> };

// OAuth 엔드포인트에 form으로 보낸다. 네트워크 오류·시간 초과는 status 0, error 'network_error'
export async function postForm(serverUrl: string, path: string, form: Record<string, string>, timeoutMs = REQUEST_TIMEOUT_MS): Promise<FormResponse> {
	try {
		const response = await fetch(`${serverUrl}${path}`, {
			method: 'POST',
			headers: { 'content-type': 'application/x-www-form-urlencoded' },
			body: new URLSearchParams(form),
			signal: AbortSignal.timeout(timeoutMs),
		});
		const body: unknown = await response.json().catch(() => ({}));
		return { status: response.status, body: typeof body === 'object' && body !== null && !Array.isArray(body) ? (body as Record<string, unknown>) : {} };
	} catch (error) {
		return { status: 0, body: { error: 'network_error', error_description: (error as Error).message } };
	}
}

// RFC 6749 오류 코드. 없으면 http_<상태>
export const oauthErrorOf = ({ status, body }: FormResponse): string => (typeof body.error === 'string' ? body.error : `http_${status}`);
