import { exportJWK, generateKeyPair, type JWTPayload, SignJWT } from 'jose';
import { http, HttpResponse } from 'msw';
import { GOOGLE_JWKS_URL, GOOGLE_TOKEN_URL } from '@/modules/google/adapters/google-oidc.client';

// 가짜 Google: 테스트용 RSA 키로 ID 토큰을 서명하고, msw로 JWKS·토큰 엔드포인트를 흉내 낸다(실제 Google을 부르지 않는다)
export const GOOGLE_CLIENT_ID = 'test-client.apps.googleusercontent.com';
const KID = 'test-google-key';

export async function fakeGoogle() {
	const google = await generateKeyPair('RS256', { extractable: true });
	const intruder = await generateKeyPair('RS256');
	const jwk = { ...(await exportJWK(google.publicKey)), kid: KID, alg: 'RS256', use: 'sig' };

	// 기본값은 유효한 토큰이다. overrides로 한 항목씩 틀리게 만든다
	const idToken = (claims: JWTPayload & { nonce?: string; email?: string; email_verified?: boolean; name?: string } = {}, signWith = google.privateKey) => {
		const now = Math.floor(Date.now() / 1000);
		return new SignJWT({ email: 'dev@example.com', email_verified: true, name: 'Dev', iss: 'https://accounts.google.com', aud: GOOGLE_CLIENT_ID, sub: 'google-sub-1', iat: now, exp: now + 3600, ...claims })
			.setProtectedHeader({ alg: 'RS256', kid: KID })
			.sign(signWith);
	};

	// 토큰 엔드포인트가 내줄 다음 ID 토큰
	let nextIdToken: string | null = null;
	const handlers = [
		http.get(GOOGLE_JWKS_URL, () => HttpResponse.json({ keys: [jwk] })),
		http.post(GOOGLE_TOKEN_URL, () => (nextIdToken ? HttpResponse.json({ id_token: nextIdToken, access_token: 'g' }) : HttpResponse.json({ error: 'invalid_grant' }, { status: 400 }))),
	];
	return {
		handlers,
		idToken,
		intruderKey: intruder.privateKey,
		respondWith: (token: string | null) => {
			nextIdToken = token;
		},
	};
}
