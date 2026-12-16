// 검사 결과 한 건. 훅으로 나가므로 정해진 필드만 둔다(설명 문장 같은 외부 텍스트는 넣지 않는다)
export type Verdict = 'malicious' | 'vulnerable';

export type Finding = {
	verdict: Verdict;
	package: string;
	version: string | null;
	id: string | null;
	severity: string | null;
	fixed: string | null;
	// 실제 공격이 확인된 취약점(CISA KEV). 악성은 항상 false
	known_exploited: boolean;
};

// 악성 → 공격이 확인된(KEV) 취약 → 나머지 취약 순서. 각 묶음 안은 GHSA 심각도 순, 없으면 마지막
const groupRank = (f: Finding): number => (f.verdict === 'malicious' ? 0 : f.known_exploited ? 1 : 2);
const SEVERITY_RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MODERATE: 2, LOW: 3 };
const NO_SEVERITY = Object.keys(SEVERITY_RANK).length;

function compareFindings(a: Finding, b: Finding): number {
	const byGroup = groupRank(a) - groupRank(b);
	if (byGroup !== 0) return byGroup;
	const bySeverity = (SEVERITY_RANK[a.severity ?? ''] ?? NO_SEVERITY) - (SEVERITY_RANK[b.severity ?? ''] ?? NO_SEVERITY);
	if (bySeverity !== 0) return bySeverity;
	return `${a.package}\0${a.id ?? ''}`.localeCompare(`${b.package}\0${b.id ?? ''}`);
}

export function sortFindings(findings: Finding[]): Finding[] {
	return [...findings].sort(compareFindings);
}
