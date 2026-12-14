import { isValidNpmName } from './npm-name';

describe('isValidNpmName', () => {
	it('소문자 이름과 scope 이름은 받는다', () => {
		expect(isValidNpmName('lodash')).toBe(true);
		expect(isValidNpmName('@scope/pkg')).toBe(true);
		expect(isValidNpmName('lodash.pick')).toBe(true);
		expect(isValidNpmName('@hyperion-util/cookies')).toBe(true);
		expect(isValidNpmName('a'.repeat(214))).toBe(true);
	});

	it('규칙이 바뀌기 전에 올라간 대문자 이름도 받는다(지금도 설치되고 OSV에 신고가 있다)', () => {
		expect(isValidNpmName('Haraka')).toBe(true);
		expect(isValidNpmName('JSONStream')).toBe(true);
		expect(isValidNpmName('Lodash')).toBe(true);
	});

	it('경로, 공백, 214자 초과, .·_로 시작, 예약 이름, 빈 이름, @ 없는 scope는 거부한다 (T33)', () => {
		expect(isValidNpmName('novu/api')).toBe(false);
		expect(isValidNpmName('@_wnpm/wnpm-cli')).toBe(false);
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
