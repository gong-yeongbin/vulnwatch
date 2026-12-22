import { validRange } from 'semver';

// nodejs/security-wg vuln/core/index.json에서 판정에 쓰는 다섯 필드만 꺼낸다. description·overview 같은 텍스트는 읽지 않는다.
// 형식은 { "1": { cve: ['CVE-…'], vulnerable: '22.x || 24.x', patched: '^22.23.4 || ^24.22.1', severity: 'high', … }, … }
export type NodeCoreVulnerability = { id: string; cves: string[]; vulnerable: string; patched: string | null; severity: string };

export type NodeCoreFeed = { entries: NodeCoreVulnerability[]; skipped: number };

const ID = /^[1-9]\d*$/;

const isRange = (value: unknown): value is string => typeof value === 'string' && value.trim() !== '' && validRange(value) !== null;

// 최상위가 객체가 아니면 예외. 항목은 키(번호)·cve(문자열 배열)·vulnerable(semver 범위)·severity(문자열) 중 하나라도 틀리거나
// patched가 있는데 semver 범위가 아니면 그 항목만 건너뛴다. patched가 없으면 null. severity는 소문자로. 결과는 번호 순
export function parseNodeCoreFeed(raw: unknown): NodeCoreFeed {
	if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) throw new Error('Node.js 취약점 목록 형식이 틀렸다: 객체가 아니다');

	const entries: NodeCoreVulnerability[] = [];
	let skipped = 0;
	for (const [id, item] of Object.entries(raw)) {
		const { cve, vulnerable, patched, severity } = typeof item === 'object' && item !== null ? (item as Record<string, unknown>) : {};
		const cves = Array.isArray(cve) && cve.every((c) => typeof c === 'string') ? (cve) : null;
		const patchedOk = patched === undefined || patched === null || isRange(patched);
		if (!ID.test(id) || !cves || !isRange(vulnerable) || !patchedOk || typeof severity !== 'string') {
			skipped++;
			continue;
		}
		entries.push({ id, cves, vulnerable, patched: typeof patched === 'string' ? patched : null, severity: severity.toLowerCase() });
	}

	entries.sort((a, b) => Number(a.id) - Number(b.id));
	return { entries, skipped };
}
