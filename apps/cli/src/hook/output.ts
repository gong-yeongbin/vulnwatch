import type { Finding } from '../api/client';
import { clean, formatFinding } from '../cli/output';
import { SKIPPED_MESSAGE } from '../cli/scan';
import { isValidNpmName } from '../name';
import type { HookEvent } from './hook';

const EVENT_NAMES: Record<HookEvent, string> = { 'session-start': 'SessionStart', 'pre-tool-use': 'PreToolUse', 'post-tool-use': 'PostToolUse' };

// 캐시 (b)에 넣는 결과 키: [판정, 패키지, 버전, ID]의 JSON(버전 범위에 |가 들어갈 수 있어 구분 문자를 쓰지 않는다)
export const findingKey = (finding: Finding): string => JSON.stringify([finding.verdict, finding.package, finding.version ?? '', finding.id ?? '']);

// 이름 규칙에 어긋난 항목은 버리고(서버 응답을 믿지 않는다), 이미 알린 키와 같은 결과 중복도 뺀다
export function unreported(findings: Finding[], reported: ReadonlySet<string>): Finding[] {
	const seen = new Set(reported);
	return findings.filter((finding) => {
		const key = findingKey(finding);
		if (!isValidNpmName(finding.package) || seen.has(key)) return false;
		seen.add(key);
		return true;
	});
}

// 결과 줄은 formatFinding(판정·패키지@버전·ID·심각도·fixed=)만. Claude에는 additionalContext, 사용자에게는 systemMessage
export function findingsOutput(event: HookEvent, findings: Finding[]): string {
	const text = findings.map(formatFinding).join('\n');
	return JSON.stringify({ systemMessage: text, hookSpecificOutput: { hookEventName: EVENT_NAMES[event], additionalContext: text } });
}

// PreToolUse 차단. 이유도 정해진 필드의 줄뿐이다
export function denyOutput(findings: Finding[]): string {
	return JSON.stringify({
		hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: findings.map(formatFinding).join('\n') },
	});
}

// 건너뜀·로그인 안내는 사용자에게만
export const messageOutput = (message: string): string => JSON.stringify({ systemMessage: message });
export const skippedOutput = (): string => messageOutput(SKIPPED_MESSAGE);

// 플러그인에 동봉한 CLI는 PATH에 없으므로 실행 경로 전체를 넣는다
export const loginOutput = (cliPath: string): string => messageOutput(`로그인이 필요해 검사를 건너뛰었습니다. node "${clean(cliPath)}" login으로 로그인하세요`);
