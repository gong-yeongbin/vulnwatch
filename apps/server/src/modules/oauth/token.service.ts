import { randomUUID } from 'node:crypto';
import { Inject, Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { errors, type JWTPayload, jwtVerify, SignJWT } from 'jose';
import { randomToken, sha256Hex } from '@/common/crypto/token';
import type { Actor } from '@/common/http/request';
import { publicUrlOf } from '@/common/public-url';
import { type User, USER_REPOSITORY, type UserRepository } from '@/modules/account/ports/user.repository';
import { oauthError } from './oauth-error';
import { GRANT_STORE, type GrantStore } from './ports/grant.store';
import { REFRESH_TOKEN_REPOSITORY, type RefreshTokenRepository } from './ports/refresh-token.repository';
import { SIGNING_ALG, SigningKeyService } from './signing-key.service';

export const ACCESS_TOKEN_TTL_SEC = 60 * 60;
export const REFRESH_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000;
// RFC 9068 액세스 토큰 typ
const ACCESS_TOKEN_TYP = 'at+jwt';

export type TokenResponse = { access_token: string; token_type: 'Bearer'; expires_in: number; refresh_token: string };
export type VerifyResult = { ok: true; actor: Actor } | { ok: false };

type AccessClaims = JWTPayload & { email?: unknown; client_id?: unknown; sid?: unknown };

// 액세스 토큰(ES256 JWT, 1시간, aud=vulnwatch 주소)과 리프레시 토큰(DB 해시, 30일, 매번 교체)을 내고 검증한다
@Injectable()
export class TokenService {
	private readonly logger = new Logger(TokenService.name);
	private readonly issuer: string;

	constructor(
		private readonly keys: SigningKeyService,
		@Inject(REFRESH_TOKEN_REPOSITORY) private readonly refreshTokens: RefreshTokenRepository,
		@Inject(GRANT_STORE) private readonly grants: GrantStore,
		@Inject(USER_REPOSITORY) private readonly users: UserRepository,
		config: ConfigService,
	) {
		this.issuer = publicUrlOf(config);
	}

	// familyId가 없으면 새 로그인이다(새 계열)
	async issue(user: User, clientId: string, now: Date, familyId: string = randomUUID()): Promise<TokenResponse> {
		const key = await this.keys.activeKey(now);
		const iat = Math.floor(now.getTime() / 1000);
		const accessToken = await new SignJWT({ email: user.email, client_id: clientId, sid: familyId })
			.setProtectedHeader({ alg: SIGNING_ALG, kid: key.kid, typ: ACCESS_TOKEN_TYP })
			.setIssuer(this.issuer)
			.setAudience(this.issuer)
			.setSubject(String(user.id))
			.setIssuedAt(iat)
			.setExpirationTime(iat + ACCESS_TOKEN_TTL_SEC)
			.setJti(randomUUID())
			.sign(key.privateKey);

		const refreshToken = randomToken();
		// 쌓이지 않게 발급할 때 그 사용자의 만료 행을 지운다(만료 전 행은 재사용 탐지에 쓰므로 남는다)
		await this.refreshTokens.deleteExpiredByUser(user.id, now);
		await this.refreshTokens.create({
			token_hash: sha256Hex(refreshToken),
			family_id: familyId,
			user_id: user.id,
			client_id: clientId,
			expires_at: new Date(now.getTime() + REFRESH_TOKEN_TTL_MS),
		});
		return { access_token: accessToken, token_type: 'Bearer', expires_in: ACCESS_TOKEN_TTL_SEC, refresh_token: refreshToken };
	}

	// 리프레시 토큰을 교체한다. 이미 쓴 토큰이 다시 오면 탈취로 보고 그 계열 전체를 폐기한다(계획서 6-1)
	async refresh(token: string, clientId: string, now: Date): Promise<TokenResponse> {
		const row = await this.refreshTokens.findByHash(sha256Hex(token));
		if (!row || row.client_id !== clientId || row.revoked_at !== null || row.expires_at <= now) {
			throw oauthError('invalid_grant', '리프레시 토큰이 유효하지 않습니다.');
		}
		if (row.used_at !== null || !(await this.refreshTokens.markUsed(row.id, now))) {
			await this.revokeFamily(row.family_id, now);
			this.logger.warn(`이미 쓴 리프레시 토큰이 다시 와서 계열을 폐기했습니다(user ${row.user_id}).`);
			throw oauthError('invalid_grant', '리프레시 토큰이 유효하지 않습니다.');
		}
		const user = await this.users.findById(row.user_id);
		if (!user) throw oauthError('invalid_grant', '리프레시 토큰이 유효하지 않습니다.');
		return this.issue(user, clientId, now, row.family_id);
	}

	// RFC 7009. 리프레시 토큰이든 액세스 토큰이든 그 로그인 계열 전체를 끊는다. 모르는 토큰이어도 성공으로 답한다
	async revoke(token: string, now: Date): Promise<void> {
		const row = await this.refreshTokens.findByHash(sha256Hex(token));
		if (row) return this.revokeFamily(row.family_id, now);
		const verified = await this.verify(token, now);
		if (verified.ok) await this.revokeFamily(verified.actor.family_id, now);
	}

	// 서명(ES256, 알려진 kid)·만료·iss·aud·typ를 본다. 폐기된 계열이면 거부한다
	async verify(token: string, now: Date): Promise<VerifyResult> {
		let payload: AccessClaims;
		try {
			({ payload } = await jwtVerify<AccessClaims>(
				token,
				async (header) => {
					const key = await this.keys.verificationKey(header.kid, now);
					if (!key) throw new errors.JWKSNoMatchingKey();
					return key;
				},
				{ issuer: this.issuer, audience: this.issuer, algorithms: [SIGNING_ALG], typ: ACCESS_TOKEN_TYP, currentDate: now },
			));
		} catch {
			return { ok: false };
		}
		const { sub, email, client_id: clientId, sid } = payload;
		const userId = Number(sub);
		if (!Number.isSafeInteger(userId) || typeof email !== 'string' || typeof clientId !== 'string' || typeof sid !== 'string') return { ok: false };
		if (await this.isRevoked(sid)) return { ok: false };
		return { ok: true, actor: { user_id: userId, email, client_id: clientId, family_id: sid } };
	}

	private async revokeFamily(familyId: string, now: Date): Promise<void> {
		await this.refreshTokens.revokeFamily(familyId, now);
		// 이미 나간 액세스 토큰(최대 1시간)도 막는다
		await this.grants.markFamilyRevoked(familyId, ACCESS_TOKEN_TTL_SEC);
	}

	// Valkey가 응답하지 않으면 폐기 확인만 건너뛴다(서명·만료 검증은 이미 통과했다)
	private async isRevoked(familyId: string): Promise<boolean> {
		try {
			return await this.grants.isFamilyRevoked(familyId);
		} catch (error) {
			this.logger.warn(`폐기 확인 실패: ${(error as Error).message}`);
			return false;
		}
	}
}
