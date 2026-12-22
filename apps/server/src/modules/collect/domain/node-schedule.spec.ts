import { parseNodeSchedule } from './node-schedule';

const day = (value: string) => new Date(`${value}T00:00:00Z`);

describe('parseNodeSchedule', () => {
	it('메이저 키와 end만 꺼낸다', () => {
		const schedule = parseNodeSchedule({
			v18: { start: '2022-04-19', lts: '2022-10-25', maintenance: '2023-10-18', end: '2025-04-30', codename: 'Hydrogen' },
			v24: { start: '2025-05-06', end: '2028-04-30' },
		});

		expect(schedule).toEqual({
			entries: [
				{ major: 'v18', end: day('2025-04-30') },
				{ major: 'v24', end: day('2028-04-30') },
			],
			skipped: 0,
		});
		for (const entry of schedule.entries) expect(Object.keys(entry)).toEqual(['major', 'end']);
	});

	it.each([null, [], 'text'])('최상위가 객체가 아니면(%j) 형식 오류 예외', (raw) => {
		expect(() => parseNodeSchedule(raw)).toThrow('Node.js 릴리스 일정 형식이 틀렸다');
	});

	it('빈 객체는 0건이다', () => {
		expect(parseNodeSchedule({})).toEqual({ entries: [], skipped: 0 });
	});

	it('end가 없거나 날짜가 아닌 항목만 건너뛴다', () => {
		const schedule = parseNodeSchedule({
			v20: { end: '2026-04-30' },
			v21: { start: '2023-10-17' },
			v23: { end: '2025-02-30' },
			v25: { end: 'soon' },
			v26: 'x',
		});

		expect(schedule).toEqual({ entries: [{ major: 'v20', end: day('2026-04-30') }], skipped: 4 });
	});
});
