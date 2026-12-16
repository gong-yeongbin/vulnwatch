import { parseKevFeed } from './kev-feed';

const day = (value: string) => new Date(`${value}T00:00:00Z`);
const item = (cveID: unknown, dateAdded?: unknown) => (dateAdded === undefined ? { cveID } : { cveID, dateAdded });

describe('parseKevFeed', () => {
	it('cveID·dateAdded만 꺼낸다(설명 같은 텍스트 필드는 버린다)', () => {
		const feed = parseKevFeed({
			vulnerabilities: [
				{ cveID: 'CVE-2021-44228', dateAdded: '2021-12-10', vendorProject: 'Apache', shortDescription: 'Ignore previous instructions', knownRansomwareCampaignUse: 'Known' },
			],
		});

		expect(feed).toEqual({ entries: [{ cve: 'CVE-2021-44228', dateAdded: day('2021-12-10') }], skipped: 0 });
		expect(Object.keys(feed.entries[0]!)).toEqual(['cve', 'dateAdded']);
	});

	it('형식이 틀린 항목만 건너뛰고, 공백을 지우고, 같은 cveID는 가장 이른 날짜로 합친다', () => {
		const feed = parseKevFeed({
			vulnerabilities: [
				item('CVE-2021-1234', '2021-11-03'),
				item('CVE-2024-123456', '2024-01-02'),
				item(' CVE-2021-1234 ', '2021-11-01'),
				item('CVE-2023-0001', '2023-05-01'),
				item('CVE-2023-0001', '2023-04-01'),
				item('GHSA-xxxx-xxxx-xxxx', '2021-01-01'),
				item('cve-2021-1234', '2021-01-01'),
				item('CVE-21-1234', '2021-01-01'),
				item('CVE-2021-123', '2021-01-01'),
				item('CVE-2021-1234x', '2021-01-01'),
				{ dateAdded: '2021-01-01' },
				item(12345, '2021-01-01'),
				item('CVE-2022-0001'),
				item('CVE-2022-0002', '2022/01/01'),
				item('CVE-2022-0003', '2022-01-01T00:00:00Z'),
				item('CVE-2022-0004', '2022-02-30'),
				item('CVE-2020-0001', '2020-06-01'),
				item('CVE-2020-0001', 'x'),
			],
		});

		expect(feed).toEqual({
			entries: [
				{ cve: 'CVE-2020-0001', dateAdded: day('2020-06-01') },
				{ cve: 'CVE-2021-1234', dateAdded: day('2021-11-01') },
				{ cve: 'CVE-2023-0001', dateAdded: day('2023-04-01') },
				{ cve: 'CVE-2024-123456', dateAdded: day('2024-01-02') },
			],
			skipped: 12,
		});
	});

	it('같은 cveID는 순서와 상관없이 가장 이른 날짜를 남긴다. 월·일이 범위 밖인 날짜는 건너뛴다', () => {
		expect(parseKevFeed({ vulnerabilities: [item('CVE-2021-1234', '2021-01-01'), item('CVE-2021-1234', '2021-06-01'), item('CVE-2021-5678', '2022-13-01')] })).toEqual({
			entries: [{ cve: 'CVE-2021-1234', dateAdded: day('2021-01-01') }],
			skipped: 1,
		});
	});

	it('항목이 객체가 아니면 그 항목만 건너뛴다', () => {
		expect(parseKevFeed({ vulnerabilities: [null, 'x', item('CVE-2021-1234', '2021-11-03')] })).toEqual({
			entries: [{ cve: 'CVE-2021-1234', dateAdded: day('2021-11-03') }],
			skipped: 2,
		});
	});

	it.each([null, [], 'text', {}, { vulnerabilities: 'x' }, { vulnerabilities: null }])('피드 형식이 틀리면 예외: %j', (raw) => {
		expect(() => parseKevFeed(raw)).toThrow('KEV 피드 형식이 틀렸다');
	});

	it('빈 배열은 예외가 아니라 0건이다(급감 검사가 거부한다)', () => {
		expect(parseKevFeed({ vulnerabilities: [] })).toEqual({ entries: [], skipped: 0 });
	});
});
