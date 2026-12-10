import { isValidNpmName } from './name';

describe('isValidNpmName (CLI)', () => {
	it('서버(T33)와 같은 판정: 앞 둘만 통과 (T51)', () => {
		const inputs = ['lodash', '@scope/pkg', 'Lodash', '../x', ' a', 'a'.repeat(215), 'node_modules', ''];
		expect(inputs.map(isValidNpmName)).toEqual([true, true, false, false, false, false, false, false]);
	});

	it('214자, favicon.ico, .·_로 시작', () => {
		expect(isValidNpmName('a'.repeat(214))).toBe(true);
		expect(isValidNpmName('favicon.ico')).toBe(false);
		expect(isValidNpmName('.x')).toBe(false);
		expect(isValidNpmName('_x')).toBe(false);
	});
});
