export const REFRESH_TOKEN_REPOSITORY = Symbol('REFRESH_TOKEN_REPOSITORY');

export type RefreshTokenRow = {
	id: bigint;
	family_id: string;
	user_id: number;
	client_id: string;
	expires_at: Date;
	used_at: Date | null;
	revoked_at: Date | null;
};

export interface RefreshTokenRepository {
	create(row: { token_hash: string; family_id: string; user_id: number; client_id: string; expires_at: Date }): Promise<void>;
	findByHash(tokenHash: string): Promise<RefreshTokenRow | null>;
	// 아직 쓰지 않은 토큰일 때만 사용 처리하고 true. 동시에 두 요청이 와도 한쪽만 true다
	markUsed(id: bigint, now: Date): Promise<boolean>;
	// 계열의 아직 폐기하지 않은 행 모두에 revoked_at을 찍는다
	revokeFamily(familyId: string, now: Date): Promise<void>;
	// 그 사용자의 만료 행(expires_at <= now)을 지운다. 만료 전 행은 used·revoked여도 재사용 탐지에 쓰므로 남긴다
	deleteExpiredByUser(userId: number, now: Date): Promise<void>;
}
