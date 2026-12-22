// 검사 결과 한 건. 훅으로 나가므로 정해진 필드만 둔다(설명 문장 같은 외부 텍스트는 넣지 않는다).
// runtime-vulnerable·runtime-eol은 Node.js 런타임 결과(package는 'node')다. npm의 node 패키지와 verdict로 구분한다
export type Verdict = 'malicious' | 'vulnerable' | 'runtime-vulnerable' | 'runtime-eol';

// 런타임 결과가 어느 버전에서 나왔는가: runtime(훅을 실행하는 Node.js) 또는 프로젝트 지정 파일
export type RuntimeSource = 'runtime' | '.nvmrc' | '.node-version' | 'volta' | 'engines';

export type Finding = {
	verdict: Verdict;
	package: string;
	version: string | null;
	id: string | null;
	severity: string | null;
	fixed: string | null;
	// 실제 공격이 확인된 취약점(CISA KEV). 악성·EOL은 항상 false
	known_exploited: boolean;
	// 런타임 결과에만 있다(npm 결과에는 키가 없다)
	source?: RuntimeSource;
};

// 악성 → 공격이 확인된(KEV) 취약(npm·런타임) → 나머지 취약(npm·런타임) → 런타임 지원 종료(EOL) 순서. 각 묶음 안은 심각도 순, 없으면 마지막
const groupRank = (f: Finding): number => {
	if (f.verdict === 'malicious') return 0;
	if (f.verdict === 'runtime-eol') return 3;
	return f.known_exploited ? 1 : 2;
};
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
