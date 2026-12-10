// Cookie 헤더를 이름 → 값으로 푼다. 값은 우리가 만든 base64url 토큰뿐이라 디코딩하지 않는다
export function parseCookies(header: string | undefined): Record<string, string> {
	const cookies: Record<string, string> = {};
	for (const raw of (header ?? '').split(';')) {
		const part = raw.trim();
		const at = part.indexOf('=');
		if (at <= 0) continue;
		const name = part.slice(0, at);
		// 같은 이름이 여러 번 오면 첫 값만 쓴다(브라우저는 경로가 더 구체적인 쿠키를 먼저 보낸다)
		if (!(name in cookies)) cookies[name] = part.slice(at + 1).trim();
	}
	return cookies;
}

export type CookieOptions = { maxAgeSec: number; path: string; secure: boolean };

// 호스트 전용 쿠키(Domain 속성 없음, docs/tasks/deps-mvp-4.md 작업 41 결정). 스크립트에서 읽지 못하고 다른 사이트의 하위 요청에는 실리지 않는다
export function serializeCookie(name: string, value: string, { maxAgeSec, path, secure }: CookieOptions): string {
	const parts = [`${name}=${value}`, `Path=${path}`, `Max-Age=${maxAgeSec}`, 'HttpOnly', 'SameSite=Lax'];
	if (secure) parts.push('Secure');
	return parts.join('; ');
}
