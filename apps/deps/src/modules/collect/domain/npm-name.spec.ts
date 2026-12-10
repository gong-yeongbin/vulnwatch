import { isValidNpmName } from './npm-name';

describe('isValidNpmName', () => {
	it('소문자 이름과 scope 이름은 받는다', () => {
		expect(isValidNpmName('lodash')).toBe(true);
		expect(isValidNpmName('lodash.pick')).toBe(true);
		expect(isValidNpmName('@hyperion-util/cookies')).toBe(true);
		expect(isValidNpmName('a'.repeat(214))).toBe(true);
	});

	it('대문자, 공백, 214자 초과, .·_로 시작, 빈 이름은 거부한다', () => {
		expect(isValidNpmName('Lodash')).toBe(false);
		expect(isValidNpmName('bad name')).toBe(false);
		expect(isValidNpmName('a'.repeat(215))).toBe(false);
		expect(isValidNpmName('.hidden')).toBe(false);
		expect(isValidNpmName('_under')).toBe(false);
		expect(isValidNpmName('')).toBe(false);
		expect(isValidNpmName('@scope/')).toBe(false);
	});
});
