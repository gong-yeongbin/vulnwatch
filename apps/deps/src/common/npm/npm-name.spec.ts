import { isValidNpmName } from './npm-name';

describe('isValidNpmName', () => {
	it('소문자 이름과 scope 이름은 받는다', () => {
		expect(isValidNpmName('lodash')).toBe(true);
		expect(isValidNpmName('@scope/pkg')).toBe(true);
		expect(isValidNpmName('lodash.pick')).toBe(true);
		expect(isValidNpmName('@hyperion-util/cookies')).toBe(true);
		expect(isValidNpmName('a'.repeat(214))).toBe(true);
	});

	it('대문자, 경로, 공백, 214자 초과, .·_로 시작, 예약 이름, 빈 이름은 거부한다 (T33)', () => {
		expect(isValidNpmName('Lodash')).toBe(false);
		expect(isValidNpmName('../x')).toBe(false);
		expect(isValidNpmName(' a')).toBe(false);
		expect(isValidNpmName('bad name')).toBe(false);
		expect(isValidNpmName('a'.repeat(215))).toBe(false);
		expect(isValidNpmName('.hidden')).toBe(false);
		expect(isValidNpmName('_under')).toBe(false);
		expect(isValidNpmName('node_modules')).toBe(false);
		expect(isValidNpmName('favicon.ico')).toBe(false);
		expect(isValidNpmName('')).toBe(false);
		expect(isValidNpmName('@scope/')).toBe(false);
	});
});
