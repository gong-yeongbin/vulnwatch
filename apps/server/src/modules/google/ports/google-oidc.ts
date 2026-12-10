import type { GoogleProfile } from '@/modules/account/ports/user.repository';

export const GOOGLE_OIDC = Symbol('GOOGLE_OIDC');

// Google OpenID Connect(인가 코드 흐름). vulnwatch 전용 웹 클라이언트를 쓴다(작업 41 아래 결정)
export interface GoogleOidc {
	authorizationUrl(params: { state: string; nonce: string; redirectUri: string }): string;
	// 인가 코드를 ID 토큰으로 바꾼다. 실패하면 null
	exchange(code: string, redirectUri: string): Promise<string | null>;
	// 서명·iss·aud·exp·nonce를 검증한다. 하나라도 틀리면 null
	verifyIdToken(idToken: string, nonce: string): Promise<GoogleProfile | null>;
}
