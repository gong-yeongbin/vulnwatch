import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createRemoteJWKSet, type JWTPayload, jwtVerify } from 'jose';
import { safeEqual } from '@/common/crypto/token';
import type { GoogleProfile } from '@/modules/account/ports/user.repository';
import type { GoogleOidc } from '../ports/google-oidc';

export const GOOGLE_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
export const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
export const GOOGLE_JWKS_URL = 'https://www.googleapis.com/oauth2/v3/certs';
// Google ID 토큰의 iss는 둘 중 하나다
export const GOOGLE_ISSUERS = ['https://accounts.google.com', 'accounts.google.com'];
const TIMEOUT_MS = 5_000;

type IdClaims = JWTPayload & { nonce?: unknown; email?: unknown; email_verified?: unknown; name?: unknown };

@Injectable()
export class GoogleOidcClient implements GoogleOidc {
	private readonly logger = new Logger(GoogleOidcClient.name);
	private readonly clientId: string;
	private readonly clientSecret: string;
	// Google 공개 키. jose가 받아서 캐시하고, 모르는 kid가 오면 다시 받는다
	private readonly jwks = createRemoteJWKSet(new URL(GOOGLE_JWKS_URL), { timeoutDuration: TIMEOUT_MS });

	constructor(config: ConfigService) {
		this.clientId = config.getOrThrow<string>('GOOGLE_CLIENT_ID');
		this.clientSecret = config.getOrThrow<string>('GOOGLE_CLIENT_SECRET');
	}

	authorizationUrl({ state, nonce, redirectUri }: { state: string; nonce: string; redirectUri: string }): string {
		const url = new URL(GOOGLE_AUTH_URL);
		url.search = new URLSearchParams({
			client_id: this.clientId,
			redirect_uri: redirectUri,
			response_type: 'code',
			scope: 'openid email profile',
			state,
			nonce,
			prompt: 'select_account',
		}).toString();
		return url.toString();
	}

	async exchange(code: string, redirectUri: string): Promise<string | null> {
		try {
			const response = await fetch(GOOGLE_TOKEN_URL, {
				method: 'POST',
				headers: { 'content-type': 'application/x-www-form-urlencoded' },
				body: new URLSearchParams({ code, client_id: this.clientId, client_secret: this.clientSecret, redirect_uri: redirectUri, grant_type: 'authorization_code' }),
				signal: AbortSignal.timeout(TIMEOUT_MS),
			});
			if (!response.ok) {
				this.logger.warn(`Google 토큰 교환 실패: ${response.status}`);
				return null;
			}
			const body = (await response.json()) as { id_token?: unknown };
			return typeof body.id_token === 'string' ? body.id_token : null;
		} catch (error) {
			this.logger.warn(`Google 토큰 교환 실패: ${(error as Error).message}`);
			return null;
		}
	}

	async verifyIdToken(idToken: string, nonce: string): Promise<GoogleProfile | null> {
		let payload: IdClaims;
		try {
			// 서명(Google 공개 키, RS256)·iss·aud(이 클라이언트)·exp를 본다
			({ payload } = await jwtVerify<IdClaims>(idToken, this.jwks, { issuer: GOOGLE_ISSUERS, audience: this.clientId, algorithms: ['RS256'] }));
		} catch {
			return null;
		}
		// nonce는 로그인을 시작할 때 만든 값과 같아야 한다(다른 로그인의 ID 토큰을 재사용하지 못하게)
		if (typeof payload.nonce !== 'string' || !safeEqual(payload.nonce, nonce)) return null;
		if (typeof payload.sub !== 'string' || typeof payload.email !== 'string' || payload.email_verified !== true) return null;
		return { sub: payload.sub, email: payload.email, name: typeof payload.name === 'string' ? payload.name : null };
	}
}
