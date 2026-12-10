import { parseEpssCsv } from './epss-csv';

const HEAD = '#model_version:v2026.06.15,score_date:2026-12-09T12:00:20Z\ncve,epss,percentile\n';

describe('parseEpssCsv', () => {
	it('실제 형식(주석 줄, 헤더, 행)을 읽는다. 끝 빈 줄·CRLF도 받는다', () => {
		expect(parseEpssCsv(`${HEAD}CVE-1999-0001,0.04753,0.92205\r\nCVE-2020-8203,1,0\n`)).toEqual({
			scoreDate: new Date('2026-12-09T12:00:20Z'),
			rows: [
				{ cve: 'CVE-1999-0001', score: 0.04753, percentile: 0.92205 },
				{ cve: 'CVE-2020-8203', score: 1, percentile: 0 },
			],
		});
	});

	it('첫 줄이나 헤더가 틀리면 예외', () => {
		expect(() => parseEpssCsv('cve,epss,percentile\nCVE-1999-0001,0.1,0.2')).toThrow('EPSS 첫 줄');
		expect(() => parseEpssCsv('#model_version:v1,score_date:2026-12-09T12:00:20Z\ncve,score,percentile\n')).toThrow('EPSS 헤더');
		expect(() => parseEpssCsv('')).toThrow('EPSS 첫 줄');
	});

	it('점수가 0~1 밖이거나 비었거나, CVE 형식·열 개수가 틀린 행이 하나라도 있으면 예외', () => {
		expect(() => parseEpssCsv(`${HEAD}CVE-1999-0001,1.5,0.2`)).toThrow('EPSS 3번째 줄');
		expect(() => parseEpssCsv(`${HEAD}CVE-1999-0001,0.1,-0.1`)).toThrow('EPSS 3번째 줄');
		expect(() => parseEpssCsv(`${HEAD}CVE-1999-0001,,0.2`)).toThrow('EPSS 3번째 줄');
		expect(() => parseEpssCsv(`${HEAD}CVE-1999-0001,0.1,0.2\nGHSA-1,0.1,0.2`)).toThrow('EPSS 4번째 줄');
		expect(() => parseEpssCsv(`${HEAD}CVE-1999-0001,0.1,0.2,9`)).toThrow('EPSS 3번째 줄');
	});
});
