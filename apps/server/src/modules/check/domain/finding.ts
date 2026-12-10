// 검사 결과 한 건. 훅·MCP로 나가므로 정해진 필드만 둔다(설명 문장 같은 외부 텍스트는 넣지 않는다)
export type Verdict = 'malicious' | 'not_found' | 'suspicious' | 'vulnerable';

export type Finding = {
	verdict: Verdict;
	package: string;
	version: string | null;
	id: string | null;
	severity: string | null;
	fixed: string | null;
	epss: number | null;
};

// 악성(설치 차단) → 이름 신호(존재하지 않음·의심) → 취약 순서. 취약끼리는 EPSS 높은 순, EPSS가 없으면 GHSA 심각도 순,
// 둘 다 없으면 마지막
const VERDICT_RANK: Record<Verdict, number> = { malicious: 0, not_found: 1, suspicious: 2, vulnerable: 3 };
const SEVERITY_RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MODERATE: 2, LOW: 3 };
const NO_SEVERITY = Object.keys(SEVERITY_RANK).length;

function compareFindings(a: Finding, b: Finding): number {
	const byVerdict = VERDICT_RANK[a.verdict] - VERDICT_RANK[b.verdict];
	if (byVerdict !== 0) return byVerdict;
	if (a.epss !== null || b.epss !== null) {
		if (a.epss === null) return 1;
		if (b.epss === null) return -1;
		if (a.epss !== b.epss) return b.epss - a.epss;
	}
	const bySeverity = (SEVERITY_RANK[a.severity ?? ''] ?? NO_SEVERITY) - (SEVERITY_RANK[b.severity ?? ''] ?? NO_SEVERITY);
	if (bySeverity !== 0) return bySeverity;
	return `${a.package}\0${a.id ?? ''}`.localeCompare(`${b.package}\0${b.id ?? ''}`);
}

export function sortFindings(findings: Finding[]): Finding[] {
	return [...findings].sort(compareFindings);
}
