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

export function formatFinding(finding: Finding): string {
	const parts = [finding.verdict, `${finding.package}@${finding.version ?? '?'}`];
	if (finding.id) parts.push(finding.id);
	if (finding.severity) parts.push(finding.severity);
	if (finding.fixed) parts.push(`fixed=${finding.fixed}`);
	if (finding.via?.length) parts.push(`via=${viaText(finding.via)}`);
	return clean(parts.join(' '));
}
