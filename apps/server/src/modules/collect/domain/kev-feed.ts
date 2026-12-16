// CISA KEV 피드(known_exploited_vulnerabilities.json)에서 cveID·dateAdded만 꺼낸다. 설명 같은 텍스트 필드는 읽지 않는다.
// 형식은 { vulnerabilities: [{ cveID: 'CVE-2021-44228', dateAdded: '2021-12-10', … }] }
export type KnownExploited = { cve: string; dateAdded: Date };

export type KevFeed = { entries: KnownExploited[]; skipped: number };

const CVE = /^CVE-\d{4}-\d{4,}$/;
const DATE = /^(\d{4})-(\d{2})-(\d{2})$/;

// YYYY-MM-DD. 달력에 없는 날짜(2022-02-30)는 날짜가 아니다
function parseDate(value: unknown): Date | null {
	if (typeof value !== 'string') return null;
	const match = DATE.exec(value);
	if (!match) return null;
	const date = new Date(`${value}T00:00:00Z`);
	if (Number.isNaN(date.getTime()) || date.toISOString().slice(0, 10) !== value) return null;
	return date;
}

// 피드 전체 형식이 틀리면 예외. 항목은 cveID(앞뒤 공백 제거 후 정확히 CVE 형식)·dateAdded 중 하나라도 틀리면 그 항목만 건너뛴다.
// 같은 cveID는 가장 이른 dateAdded 하나로 합친다(합친 것은 건너뜀에 세지 않는다). 결과는 cve 순
export function parseKevFeed(raw: unknown): KevFeed {
	const vulnerabilities = typeof raw === 'object' && raw !== null && !Array.isArray(raw) ? (raw as { vulnerabilities?: unknown }).vulnerabilities : undefined;
	if (!Array.isArray(vulnerabilities)) throw new Error('KEV 피드 형식이 틀렸다: vulnerabilities 배열이 없다');

	const byCve = new Map<string, Date>();
	let skipped = 0;
	for (const item of vulnerabilities as unknown[]) {
		const { cveID, dateAdded } = typeof item === 'object' && item !== null ? (item as { cveID?: unknown; dateAdded?: unknown }) : {};
		const cve = typeof cveID === 'string' ? cveID.trim() : '';
		const date = parseDate(dateAdded);
		if (!CVE.test(cve) || !date) {
			skipped++;
			continue;
		}
		const earlier = byCve.get(cve);
		if (!earlier || date < earlier) byCve.set(cve, date);
	}

	const entries = [...byCve].map(([cve, dateAdded]) => ({ cve, dateAdded })).sort((a, b) => a.cve.localeCompare(b.cve));
	return { entries, skipped };
}
