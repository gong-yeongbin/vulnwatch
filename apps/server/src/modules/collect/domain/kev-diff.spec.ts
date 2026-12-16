import { diffKev } from './kev-diff';

const entry = (cve: string, date: string) => ({ cve, dateAdded: new Date(`${date}T00:00:00Z`) });

describe('diffKev', () => {
	it('새로 생긴 CVE는 추가, 빠진 CVE는 삭제. dateAdded만 다른 CVE는 그대로 둔다', () => {
		const diff = diffKev(['CVE-2021-0001', 'CVE-2021-0002', 'CVE-2021-0003'], [entry('CVE-2021-0002', '2021-01-02'), entry('CVE-2021-0003', '2025-05-05'), entry('CVE-2022-0004', '2022-03-04')]);

		expect(diff).toEqual({ added: [entry('CVE-2022-0004', '2022-03-04')], removed: ['CVE-2021-0001'] });
	});

	it('같은 목록이면 바꿀 것이 없다', () => {
		expect(diffKev(['CVE-2021-0001'], [entry('CVE-2021-0001', '2021-01-01')])).toEqual({ added: [], removed: [] });
	});

	it('현재가 비어 있으면 새 목록 전부를 추가한다', () => {
		const next = [entry('CVE-2021-0001', '2021-01-01'), entry('CVE-2021-0002', '2021-01-02')];

		expect(diffKev([], next)).toEqual({ added: next, removed: [] });
	});
});
