import { parseModifiedLine } from './modified-list';

describe('parseModifiedLine', () => {
	it('실제 형식(나노초 시각, id)을 읽는다', () => {
		expect(parseModifiedLine('2026-12-10T00:45:06.608055124Z,MAL-2026-20948')).toEqual({ modified: new Date('2026-12-10T00:45:06.608Z'), id: 'MAL-2026-20948' });
	});

	it('열 개수·시각·id가 틀리면 예외', () => {
		expect(() => parseModifiedLine('garbage')).toThrow('OSV 수정 목록 형식이 틀렸다');
		expect(() => parseModifiedLine('not-a-date,GHSA-1')).toThrow('OSV 수정 목록 형식이 틀렸다');
		expect(() => parseModifiedLine('2026-12-10T00:00:00Z,npm/GHSA-1')).toThrow('OSV 수정 목록 형식이 틀렸다');
		expect(() => parseModifiedLine('2026-12-10T00:00:00Z,a,b')).toThrow('OSV 수정 목록 형식이 틀렸다');
	});
});
