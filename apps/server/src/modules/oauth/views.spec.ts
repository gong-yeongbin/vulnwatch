import { formatSeoulTime } from './views';

describe('formatSeoulTime', () => {
	it('ISO(UTC) 시각을 한국 시간으로, 읽지 못하는 값은 그대로', () => {
		expect(formatSeoulTime('2026-12-11T07:52:10.123Z')).toBe('2026-12-11 16:52:10 (UTC+9)');
		expect(formatSeoulTime('2026-12-31T15:00:00Z')).toBe('2027-01-01 00:00:00 (UTC+9)');
		expect(formatSeoulTime('nope')).toBe('nope');
	});
});
