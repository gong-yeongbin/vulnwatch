import type { Finding } from '../api/client';
import type { Started } from '../auth/link';
import { clean, formatFinding } from '../cli/output';
import { SKIPPED_MESSAGE } from '../cli/scan';
import { isValidNpmName } from '../name';
import type { HookEvent } from './hook';

const EVENT_NAMES: Record<HookEvent, string> = {
	'session-start': 'SessionStart',
	'user-prompt-submit': 'UserPromptSubmit',
	'pre-tool-use': 'PreToolUse',
	'post-tool-use': 'PostToolUse',
};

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

// 로그인 링크 안내. 링크에 코드가 들어 있고, 사용자는 화면의 코드가 같은지 확인한 뒤 승인한다. 요청을 못 만들었으면(서버 장애) 명령을 안내한다
export const loginLinkLine = (started: Started): string => `브라우저에서 ${clean(started.url)} 를 열고 코드 ${clean(started.user_code)} 가 맞는지 확인한 뒤 승인하세요`;
const loginHint = (started: Started | null): string => (started ? loginLinkLine(started) : '/vulnwatch:login으로 로그인하세요');
// 검사를 로그인 때문에 건너뛰었을 때
export const loginOutput = (started: Started | null): string => messageOutput(`vulnwatch 로그인이 필요해 검사를 건너뛰었습니다. ${loginHint(started)}`);
// 프롬프트 때 로그인 링크를 새로 만들었을 때
export const connectOutput = (started: Started | null): string => messageOutput(`vulnwatch에 연결하려면 ${loginHint(started)}`);
export const linkedOutput = (): string => messageOutput('vulnwatch에 연결했습니다');
export const unreachableOutput = (serverUrl: string): string =>
	messageOutput(`vulnwatch 서버(${clean(serverUrl)})에 연결하지 못해 로그인을 시작하지 못했습니다. 네트워크와 VULNWATCH_URL을 확인하세요`);
// 플러그인 명령(/vulnwatch:login 등)을 훅이 처리했을 때. 프롬프트를 막아 모델 차례 없이 이유(안내)만 사용자에게 보인다
export const commandOutput = (lines: string[]): string => JSON.stringify({ decision: 'block', reason: lines.join('\n') });
