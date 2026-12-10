import { isAcceptableCount } from './shrink-guard';

describe('isAcceptableCount', () => {
	it('새 개수가 0이면 거부한다', () => {
		expect(isAcceptableCount(100, 0)).toBe(false);
		expect(isAcceptableCount(0, 0)).toBe(false);
	});

	it('기존의 90% 바로 아래는 거부, 90%와 같거나 그 이상은 허용', () => {
		expect(isAcceptableCount(100, 89)).toBe(false);
		expect(isAcceptableCount(100, 90)).toBe(true);
		expect(isAcceptableCount(100, 100)).toBe(true);
		expect(isAcceptableCount(100, 150)).toBe(true);
	});

	it('첫 적재(기존 0)는 비어 있지만 않으면 허용', () => {
		expect(isAcceptableCount(0, 1)).toBe(true);
	});
});
