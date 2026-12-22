import type { Finding } from '../api/client';

// 정해진 필드만 한 줄로. 서버가 준 값의 제어 문자(줄바꿈 등)는 지워 출력 형식을 깨지 못하게 한다
// C0·DEL·C1 제어 문자와, 화면에 보이는 순서를 바꾸는 방향 제어 문자(U+202A~202E, U+2066~2069)
const isControl = (char: string) => {
	const code = char.charCodeAt(0);
	return code < 0x20 || (code >= 0x7f && code <= 0x9f) || (code >= 0x202a && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069);
};
export const clean = (value: string) => [...value].filter((char) => !isControl(char)).join('');

// 경유하는 직접 의존 이름. 둘까지 보이고 나머지는 개수로
export const viaText = (via: string[]): string => `${via.slice(0, 2).join(', ')}${via.length > 2 ? ` +${via.length - 2}` : ''}`;

// 공격이 확인된(KEV) 취약(npm 패키지·Node.js 런타임). 악성의 known_exploited는 보지 않는다(해야 할 일이 패키지 삭제로 같다), 지원 종료(EOL)도 아니다
export const isKnownExploited = (finding: Finding): boolean => (finding.verdict === 'vulnerable' || finding.verdict === 'runtime-vulnerable') && finding.known_exploited;

export const SEVERITY_RANK = new Map([
	['CRITICAL', 0],
	['HIGH', 1],
	['MODERATE', 2],
	['LOW', 3],
]);
export const severityRank = (severity: string | null): number => SEVERITY_RANK.get(severity?.toUpperCase() ?? '') ?? SEVERITY_RANK.size;
// 악성 → 공격이 확인된(KEV) 취약 → 나머지 취약 → Node.js 지원 종료(EOL). 런타임 취약은 npm 취약과 같은 묶음에 섞인다
export const groupRank = (finding: Finding): number => (finding.verdict === 'malicious' ? 0 : finding.verdict === 'runtime-eol' ? 3 : isKnownExploited(finding) ? 1 : 2);

// 결과 순서(서버와 같은 규칙): 악성 → KEV 취약 → 나머지 취약 → 지원 종료, 각 묶음 안은 심각도 → 패키지·id. 나눠 받은 결과·캐시 순서와 상관없이 같게 낸다
export function sortFindings(findings: Finding[]): Finding[] {
	return [...findings].sort(
		(a, b) => groupRank(a) - groupRank(b) || severityRank(a.severity) - severityRank(b.severity) || `${a.package}\0${a.id ?? ''}`.localeCompare(`${b.package}\0${b.id ?? ''}`),
	);
}

export function formatFinding(finding: Finding): string {
	const parts = [finding.verdict, `${finding.package}@${finding.version ?? '?'}`];
	if (finding.id) parts.push(finding.id);
	if (finding.severity) parts.push(finding.severity);
	if (isKnownExploited(finding)) parts.push('known_exploited');
	if (finding.fixed) parts.push(`fixed=${finding.fixed}`);
	if (finding.via?.length) parts.push(`via=${viaText(finding.via)}`);
	// 런타임 결과는 어느 Node.js 버전에서 나왔는지(runtime·.nvmrc 등)
	if (finding.source) parts.push(`source=${finding.source}`);
	return clean(parts.join(' '));
}
