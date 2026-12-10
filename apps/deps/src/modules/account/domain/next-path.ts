// 로그인 뒤 돌아갈 경로. 이 서버의 동의·승인 화면만 허용한다(다른 사이트로 보내는 open redirect를 막는다)
export const DEFAULT_NEXT = '/device';

export function safeNextPath(value: string | undefined): string {
	if (!value || value.includes('\\')) return DEFAULT_NEXT;
	const allowed = value === '/device' || value.startsWith('/device?') || value.startsWith('/oauth/authorize?');
	return allowed ? value : DEFAULT_NEXT;
}
