// 로컬에 저장하는 토큰 묶음. expires_at은 액세스 토큰 만료 시각(epoch ms)
export type Credentials = { access_token: string; refresh_token: string; expires_at: number; email: string | null };

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

// 토큰 엔드포인트 응답을 저장 형태로 바꾼다. 형식이 틀리면 null
export function fromTokenResponse(body: unknown, now: number): Credentials | null {
	if (!isRecord(body) || typeof body.access_token !== 'string' || typeof body.refresh_token !== 'string' || typeof body.expires_in !== 'number') return null;
	return { access_token: body.access_token, refresh_token: body.refresh_token, expires_at: now + body.expires_in * 1000, email: emailOf(body.access_token) };
}

// 저장소에서 읽은 값이 Credentials 모양인지 본다
export function isCredentials(value: unknown): value is Credentials {
	return (
		isRecord(value) &&
		typeof value.access_token === 'string' &&
		typeof value.refresh_token === 'string' &&
		typeof value.expires_at === 'number' &&
		(value.email === null || typeof value.email === 'string')
	);
}

// 표시용 계정. 서명은 서버가 검증하므로 여기서는 payload의 email만 읽는다
function emailOf(jwt: string): string | null {
	try {
		const payload: unknown = JSON.parse(Buffer.from(jwt.split('.')[1] ?? '', 'base64url').toString('utf8'));
		return isRecord(payload) && typeof payload.email === 'string' ? payload.email : null;
	} catch {
		return null;
	}
}
