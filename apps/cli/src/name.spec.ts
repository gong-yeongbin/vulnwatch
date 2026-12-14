import { isValidNpmName } from './name';

describe('isValidNpmName (CLI)', () => {
	it('서버(T33)와 같은 판정: 앞 넷만 통과(예전 패키지의 대문자 이름 포함) (T51)', () => {
		const inputs = ['lodash', '@scope/pkg', 'Lodash', 'Haraka', '../x', ' a', 'a'.repeat(215), 'node_modules', '', 'novu/api', '@_wnpm/wnpm-cli'];
		expect(inputs.map(isValidNpmName)).toEqual([true, true, true, true, false, false, false, false, false, false, false]);
	});

	it('214자, favicon.ico, .·_로 시작', () => {
		expect(isValidNpmName('a'.repeat(214))).toBe(true);
		expect(isValidNpmName('favicon.ico')).toBe(false);
		expect(isValidNpmName('.x')).toBe(false);
		expect(isValidNpmName('_x')).toBe(false);
	});
});
