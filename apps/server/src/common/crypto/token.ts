import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

// 추측할 수 없는 무작위 문자열(base64url). 기본 32바이트 = 256비트
export const randomToken = (bytes = 32): string => randomBytes(bytes).toString('base64url');

// 토큰·코드를 저장할 때 원문 대신 쓰는 값. Valkey 키와 DB 컬럼에 원문이 남지 않게 한다
export const sha256Hex = (value: string): string => createHash('sha256').update(value).digest('hex');

// 길이가 달라도 던지지 않는 상수 시간 비교(CSRF 토큰·state 비교용)
export function safeEqual(a: string, b: string): boolean {
	const left = Buffer.from(a);
	const right = Buffer.from(b);
	return left.length === right.length && timingSafeEqual(left, right);
}
