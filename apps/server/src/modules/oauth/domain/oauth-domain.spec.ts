import { createHash } from 'node:crypto';
import { isValidChallenge, verifyPkce } from './pkce';
import { isAllowedRedirectUri, matchesRegistered } from './redirect-uri';
import { acceptsResource } from './resource';
import { isPublished, KEY_ROTATION_MS, needsRotation, RETIRED_KEY_GRACE_MS } from './signing-key-policy';
import { generateUserCode, normalizeUserCode, USER_CODE_ALPHABET } from './user-code';

const VERIFIER = 'a'.repeat(43);
const challengeOf = (verifier: string) => createHash('sha256').update(verifier).digest('base64url');

describe('PKCE', () => {
	it('S256: SHA-256(verifier)의 base64url이 challenge와 같아야 한다', () => {
		expect(verifyPkce(VERIFIER, challengeOf(VERIFIER))).toBe(true);
		expect(verifyPkce(`${VERIFIER}b`, challengeOf(VERIFIER))).toBe(false);
	});

	it('plain 방식(challenge = verifier)은 통하지 않는다', () => {
		expect(verifyPkce(VERIFIER, VERIFIER)).toBe(false);
	});

	it('verifier는 43~128자의 unreserved 문자만', () => {
		for (const bad of ['a'.repeat(42), 'a'.repeat(129), `${'a'.repeat(42)}!`]) expect(verifyPkce(bad, challengeOf(bad))).toBe(false);
		expect(verifyPkce('A-._~'.repeat(20), challengeOf('A-._~'.repeat(20)))).toBe(true);
	});

	it('challenge 형식은 base64url 43자', () => {
		expect(isValidChallenge(challengeOf(VERIFIER))).toBe(true);
		expect(isValidChallenge('short')).toBe(false);
		expect(isValidChallenge(`${challengeOf(VERIFIER)}=`)).toBe(false);
	});
});

describe('redirect_uri', () => {
	it('DCR은 https와 localhost http만 받는다 (T69)', () => {
		for (const ok of ['http://localhost:1234/cb', 'http://127.0.0.1/cb', 'http://[::1]:5/cb', 'https://example.com/cb', 'https://example.com/cb?x=1']) {
			expect(isAllowedRedirectUri(ok)).toBe(true);
		}
		for (const bad of ['http://example.com/cb', 'javascript:alert(1)', 'data:text/html,x', 'not a url', 'https://example.com/cb#frag', 'https://user:pw@example.com/cb', `https://example.com/${'a'.repeat(2000)}`]) {
			expect(isAllowedRedirectUri(bad)).toBe(false);
		}
	});

	it('authorize의 redirect_uri는 등록한 값과 글자 그대로 같아야 한다 (T74)', () => {
		const registered = ['https://a.example/cb'];
		expect(matchesRegistered('https://a.example/cb', registered)).toBe(true);
		for (const other of ['https://a.example/cb/x', 'https://a.example/cb?x=1', 'https://a.example/c', 'https://A.example/cb']) {
			expect(matchesRegistered(other, registered)).toBe(false);
		}
	});
});

describe('사용자 코드', () => {
	it('모음 없는 자음 20자로 8자리를 만들고 XXXX-XXXX로 낸다', () => {
		expect(USER_CODE_ALPHABET).toBe('BCDFGHJKLMNPQRSTVWXZ');
		let next = 0;
		expect(generateUserCode(() => next++ % 20)).toBe('BCDF-GHJK');
		const code = generateUserCode((max) => Math.floor(Math.random() * max));
		expect(code).toMatch(/^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/);
	});

	it('입력은 대소문자·하이픈·공백을 무시하고, 알파벳 밖 문자나 길이가 다르면 null', () => {
		expect(normalizeUserCode('bcdf-ghjk')).toBe('BCDFGHJK');
		expect(normalizeUserCode(' BCDF GHJK ')).toBe('BCDFGHJK');
		for (const bad of ['BCDF-GHJ', 'BCDF-GHJKL', 'ABCD-EFGH', '0000-0000']) expect(normalizeUserCode(bad)).toBeNull();
	});
});

describe('서명 키 교체 규칙', () => {
	const now = new Date('2026-12-10T00:00:00Z');
	const ago = (ms: number) => new Date(now.getTime() - ms);

	it('키가 없거나 30일이 지났으면 교체한다', () => {
		expect(needsRotation(undefined, now)).toBe(true);
		expect(needsRotation({ created_at: ago(KEY_ROTATION_MS - 1), retired_at: null }, now)).toBe(false);
		expect(needsRotation({ created_at: ago(KEY_ROTATION_MS), retired_at: null }, now)).toBe(true);
	});

	it('교체된 키는 2시간 동안만 공개한다', () => {
		expect(isPublished({ created_at: ago(0), retired_at: null }, now)).toBe(true);
		expect(isPublished({ created_at: ago(0), retired_at: ago(RETIRED_KEY_GRACE_MS - 1) }, now)).toBe(true);
		expect(isPublished({ created_at: ago(0), retired_at: ago(RETIRED_KEY_GRACE_MS) }, now)).toBe(false);
	});
});

describe('resource', () => {
	it('없거나 vulnwatch 주소, <vulnwatch>/mcp만 받는다', () => {
		const base = 'https://vulnwatch.example.invalid';
		for (const ok of [undefined, '', base, `${base}/`, `${base}/mcp`]) expect(acceptsResource(ok, base)).toBe(true);
		for (const bad of ['https://evil.example', `${base}/other`, 'https://vulnwatch.example.invalid.evil.example']) expect(acceptsResource(bad, base)).toBe(false);
	});
});
