// 서명 키 교체 주기와, 교체된 키를 JWKS에 남겨 두는 시간(액세스 토큰 수명 1시간 + 여유). 작업 41 아래 결정
export const KEY_ROTATION_MS = 30 * 24 * 60 * 60 * 1000;
export const RETIRED_KEY_GRACE_MS = 2 * 60 * 60 * 1000;

export type KeyTimes = { created_at: Date; retired_at: Date | null };

// 서명 중인 키가 없거나 교체 주기가 지났으면 새 키를 만든다
export const needsRotation = (active: KeyTimes | undefined, now: Date): boolean =>
	!active || now.getTime() - active.created_at.getTime() >= KEY_ROTATION_MS;

// JWKS에 내고 검증에 쓰는 키: 서명 중인 키와, 교체된 지 유예 시간이 안 지난 키
export const isPublished = (key: KeyTimes, now: Date): boolean =>
	key.retired_at === null || now.getTime() - key.retired_at.getTime() < RETIRED_KEY_GRACE_MS;
