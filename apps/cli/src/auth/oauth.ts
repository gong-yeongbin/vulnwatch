import { REQUEST_TIMEOUT_MS } from '../api/client';

// 서버 마이그레이션이 넣어 둔 CLI 클라이언트(device_code·refresh_token)
export const CLIENT_ID = 'vulnwatch-cli';
export const DEVICE_CODE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';

export type FormResponse = { status: number; body: Record<string, unknown> };

const OS_NAMES: Partial<Record<NodeJS.Platform, string>> = { darwin: 'macOS', win32: 'Windows', linux: 'Linux' };
// 기기 승인 화면에 보일 기기 정보. OS·CPU·Node 버전만 담는다(호스트 이름·사용자 이름은 보내지 않는다)
export const userAgent = (platform: NodeJS.Platform, arch: string, node: string): string => `vulnwatch-cli (${OS_NAMES[platform] ?? platform} ${arch}; Node ${node})`;
const USER_AGENT = userAgent(process.platform, process.arch, process.versions.node);

// OAuth 엔드포인트에 form으로 보낸다. 네트워크 오류·시간 초과는 status 0, error 'network_error'
export async function postForm(serverUrl: string, path: string, form: Record<string, string>, timeoutMs = REQUEST_TIMEOUT_MS): Promise<FormResponse> {
	try {
		const response = await fetch(`${serverUrl}${path}`, {
			method: 'POST',
			headers: { 'content-type': 'application/x-www-form-urlencoded', 'user-agent': USER_AGENT },
			body: new URLSearchParams(form),
			signal: AbortSignal.timeout(timeoutMs),
		});
		const body: unknown = await response.json().catch(() => ({}));
		return { status: response.status, body: typeof body === 'object' && body !== null && !Array.isArray(body) ? (body as Record<string, unknown>) : {} };
	} catch (error) {
		return { status: 0, body: { error: 'network_error', error_description: (error as Error).message } };
	}
}

// deadline(epoch ms, 실제 시계)까지 남은 시간만 기다린다(요청 하나의 제한보다 길게는 아니다). 이미 지났으면 보내지 않고 시간 초과와 같은 결과.
// 훅은 제한 시간 안에 스스로 끝나야 해서 끝 시각을 넘긴다. 터미널 명령은 끝 시각이 없다
export async function postFormUntil(deadline: number, serverUrl: string, path: string, form: Record<string, string>): Promise<FormResponse> {
	const left = deadline - Date.now();
	if (left <= 0) return { status: 0, body: { error: 'network_error', error_description: 'out of time' } };
	return postForm(serverUrl, path, form, Math.min(REQUEST_TIMEOUT_MS, left));
}

// RFC 6749 오류 코드. 없으면 http_<상태>
export const oauthErrorOf = ({ status, body }: FormResponse): string => (typeof body.error === 'string' ? body.error : `http_${status}`);
