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
}
