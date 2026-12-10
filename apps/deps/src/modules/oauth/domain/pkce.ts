import { createHash } from 'node:crypto';

// RFC 7636. verifier는 43~128자의 unreserved 문자
const VERIFIER = /^[A-Za-z0-9\-._~]{43,128}$/;
// S256 challenge는 SHA-256(32바이트)의 base64url(패딩 없음) 43자
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/;

export const isValidChallenge = (challenge: string): boolean => CHALLENGE.test(challenge);

// S256만 받는다(plain은 거부, 계획서 6-1)
export function verifyPkce(verifier: string, challenge: string): boolean {
	if (!VERIFIER.test(verifier)) return false;
	return createHash('sha256').update(verifier).digest('base64url') === challenge;
}
