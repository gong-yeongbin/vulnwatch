export const SIGNING_KEY_REPOSITORY = Symbol('SIGNING_KEY_REPOSITORY');
export const KEY_ROTATION_LOCK = Symbol('KEY_ROTATION_LOCK');

export type StoredSigningKey = {
	kid: string;
	public_jwk: Record<string, unknown>;
	// 개인 JWK. 저장소(adapter)가 VULNWATCH_KEY_ENCRYPTION_KEY로 암호화해 두고 꺼낼 때 푼다
	private_jwk: Record<string, unknown>;
	created_at: Date;
	retired_at: Date | null;
};

export interface SigningKeyRepository {
	// 서명 중이거나 retiredAfter 뒤에 교체된 키, 최신순
	listUsable(retiredAfter: Date): Promise<StoredSigningKey[]>;
	// 한 트랜잭션에서: 서명 중인 키를 교체 처리하고, 새 키를 넣고, retiredBefore 전에 교체된 키를 지운다
	rotate(next: Omit<StoredSigningKey, 'retired_at'>, now: Date, retiredBefore: Date): Promise<void>;
}

// 서버가 여러 대여도 새 키는 한 곳에서만 만든다
export interface KeyRotationLock {
	// 락을 잡으면 task를 실행하고 true, 다른 곳이 잡고 있으면 false
	runExclusive(task: () => Promise<void>): Promise<boolean>;
}
