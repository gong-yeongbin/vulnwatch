import { isPublished, KEY_ROTATION_MS, needsRotation, RETIRED_KEY_GRACE_MS } from './signing-key-policy';
import { generateUserCode, normalizeUserCode, USER_CODE_ALPHABET } from './user-code';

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
