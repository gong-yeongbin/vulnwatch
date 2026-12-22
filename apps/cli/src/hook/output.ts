import type { Finding } from '../api/client';
import type { Started } from '../auth/link';
import { clean, formatFinding, isKnownExploited, severityRank, viaText } from '../cli/output';
import { SKIPPED_MESSAGE } from '../cli/scan';
import { isValidNpmName } from '../name';
import type { HookEvent } from './hook';

const EVENT_NAMES: Record<HookEvent, string> = {
	'session-start': 'SessionStart',
	'user-prompt-submit': 'UserPromptSubmit',
	'file-changed': 'FileChanged',
};

// 결과 키: [판정, 패키지, 버전, ID]의 JSON(버전 범위에 |가 들어갈 수 있어 구분 문자를 쓰지 않는다).
// 런타임 결과는 source를 더한다(실행 중인 Node.js와 .nvmrc가 같은 버전이어도 따로 본다). source가 없는 결과는 이전 형식 그대로
export const findingKey = (finding: Finding): string =>
	JSON.stringify([finding.verdict, finding.package, finding.version ?? '', finding.id ?? '', ...(finding.source ? [finding.source] : [])]);

// 이름 규칙에 어긋난 항목은 버리고(서버 응답·캐시 파일을 믿지 않는다), 같은 결과 중복도 뺀다
export function validFindings(findings: Finding[]): Finding[] {
	const seen = new Set<string>();
	return findings.filter((finding) => {
		const key = findingKey(finding);
		if (!isValidNpmName(finding.package) || seen.has(key)) return false;
		seen.add(key);
		return true;
	});
}

// Claude(additionalContext)에는 formatFinding 줄(판정·패키지@버전·ID·심각도·known_exploited·fixed=·via=·source=)만,
// 사용자(systemMessage)에는 같은 필드로 만든 읽기 쉬운 경고(색은 ANSI SGR. 평소 흐리게 보여 눈에 띄게 한다)
export function findingsOutput(event: HookEvent, findings: Finding[]): string {
	const context = findings.map(formatFinding).join('\n');
	return JSON.stringify({ systemMessage: findingsMessage(findings), hookSpecificOutput: { hookEventName: EVENT_NAMES[event], additionalContext: context } });
}

const RED = '\u001b[1;31m';
const YELLOW = '\u001b[1;33m';
const RESET = '\u001b[0m';

const nameOf = (f: Finding): string => `${clean(f.package)}@${f.version === null ? 'all versions' : clean(f.version)}`;
const viaOfFinding = (f: Finding): string => (f.via?.length ? ` · via ${clean(viaText(f.via))}` : '');

const isEol = (f: Finding): boolean => f.verdict === 'runtime-eol';
// 묶음 안 순서: 공격이 확인된(KEV) 취약 먼저, 그다음 심각도, 지원 종료(EOL) 줄은 끝
const lineOrder = (a: Finding, b: Finding): number =>
	Number(isKnownExploited(b)) - Number(isKnownExploited(a)) || Number(isEol(a)) - Number(isEol(b)) || severityRank(a.severity) - severityRank(b.severity);
// 묶음 순서: KEV 취약이 있는 묶음 먼저, EOL만 있는 묶음은 끝, 그 밖은 묶음 전체에서 가장 심각한 결과 순
const groupOrder = (a: Finding[], b: Finding[]): number =>
	Number(b.some(isKnownExploited)) - Number(a.some(isKnownExploited)) ||
	Number(a.every(isEol)) - Number(b.every(isEol)) ||
	Math.min(...a.map((f) => severityRank(f.severity))) - Math.min(...b.map((f) => severityRank(f.severity)));

// 패키지@버전(런타임 결과는 버전·source)마다 머리줄(경유하는 직접 의존, 런타임은 출처)과 그 아래 결과 한 줄씩으로 묶는다.
// 머리줄은 이모지와 판정 이름. KEV 취약이 있는 묶음은 이모지 대신 ❗, KEV 결과 줄만 빨강이다
function groupedLines(findings: Finding[], color: string, emoji: string, label: string, detail: (f: Finding) => string): string[] {
	const groups = new Map<string, Finding[]>();
	for (const f of findings) {
		const key = `${f.package}@${f.version ?? ''}\0${f.source ?? ''}`;
		const group = groups.get(key);
		if (group) group.push(f);
		else groups.set(key, [f]);
	}
	const sorted = [...groups.values()].map((group) => group.sort(lineOrder)).sort(groupOrder);
	return sorted.flatMap((group) => [
		`  ${color}${group.some(isKnownExploited) ? '❗' : emoji} ${label} ${nameOf(group[0]!)}${viaOfFinding(group[0]!)}${group[0]!.source ? ` (${group[0]!.source})` : ''}${RESET}`,
		...group.map((f) => `      ${isKnownExploited(f) ? RED : color}${detail(f)}${RESET}`),
	]);
}

const vulnerableDetail = (f: Finding): string =>
	`${[f.id ?? 'unknown id', f.severity].filter(Boolean).map((v) => clean(v!)).join(', ')} — ${f.fixed ? `fixed in ${clean(f.fixed)}` : 'no fix available'}`;
const maliciousDetail = (f: Finding): string => `${clean(f.id ?? 'unknown id')} — remove this package`;
const runtimeDetail = (f: Finding): string => (isEol(f) ? `${nameOf(f)} — end-of-life, upgrade to a supported major` : vulnerableDetail(f));

// 사용자에게 보이는 경고. 서버가 준 값만 clean을 거친다(줄 전체에 걸면 색 코드의 ESC까지 지워진다). 악성이 먼저.
// 묶음 머리줄은 [Malicious]·[Vulnerable]·[Node.js](node@버전 (출처), 취약 줄과 지원 종료 줄).
// 공격이 확인된(KEV) 취약은 개수를 첫 줄 괄호에 따로 센다(악성의 known_exploited는 보지 않는다)
export function findingsMessage(findings: Finding[]): string {
	const runtime = (f: Finding) => f.verdict === 'runtime-vulnerable' || isEol(f);
	const lines = [
		...groupedLines(findings.filter((f) => f.verdict === 'malicious'), RED, '🚨', '[Malicious]', maliciousDetail),
		...groupedLines(findings.filter((f) => f.verdict === 'vulnerable'), YELLOW, '🔸', '[Vulnerable]', vulnerableDetail),
		...groupedLines(findings.filter(runtime), YELLOW, '🔸', '[Node.js]', runtimeDetail),
	];
	// 머리줄은 판정별 개수(0건은 뺀다). 런타임 취약은 vulnerable에 세고 지원 종료는 세지 않는다. KEV 취약이 있으면 뒤에 괄호로
	const malicious = findings.filter((f) => f.verdict === 'malicious').length;
	const vulnerable = findings.filter((f) => f.verdict === 'vulnerable' || f.verdict === 'runtime-vulnerable').length;
	const exploited = findings.filter(isKnownExploited).length;
	const counts = [malicious && `${malicious} malicious`, vulnerable && `${vulnerable} vulnerable`].filter(Boolean).join(', ') + (exploited ? ` (❗ ${exploited} known exploited)` : '');
	// 맨 앞 줄바꿈: Claude Code가 앞에 붙이는 "UserPromptSubmit says:" 다음 줄에서 경고가 시작되게
	return ['', `${RED}⚠️  vulnwatch: ${counts}${RESET}`, ...lines].join('\n');
}

// 건너뜀·로그인 안내는 사용자에게만
// 맨 앞 줄바꿈: 경고(findingsMessage)처럼 Claude Code가 앞에 붙이는 훅 이름 다음 줄에서 시작하게
export const messageOutput = (message: string): string => JSON.stringify({ systemMessage: `\n${message}` });
export const skippedOutput = (): string => messageOutput(SKIPPED_MESSAGE);

// 로그인 링크 안내. 코드는 링크에 들어 있어 따로 보이지 않는다
// (남이 보낸 링크를 승인하는 피싱은 서버 승인 화면이 "직접 실행한 것이 맞을 때만 승인"으로 막는다).
// 훅 안내와 플러그인 명령 모두 같은 한 줄이고 주소 대신 글자에 링크를 건다(터미널 하이퍼링크 OSC 8).
// 지원하지 않는 터미널은 /vulnwatch:login(브라우저를 연다)이나 터미널의 `vulnwatch login`을 쓴다
export const hyperlink = (text: string, url: string): string => `\u001b]8;;${clean(url)}\u001b\\${text}\u001b]8;;\u001b\\`;
// 링크 글자는 굵게·밑줄·하늘색으로 보인다(ANSI SGR. 링크만으로는 터미널에서 잘 보이지 않는다)
const emphasize = (text: string): string => `\u001b[1;4;36m${text}\u001b[0m`;
export const authLink = (started: Started): string => `🔐 ${hyperlink(emphasize('vulnwatch needs authentication...'), started.url)}`;
// 검사를 로그인 때문에 건너뛰었을 때. 요청을 못 만들었으면(서버 장애) 명령을 안내한다
export const loginOutput = (started: Started | null): string =>
	messageOutput(started ? authLink(started) : 'vulnwatch login required; scan skipped. Run /vulnwatch:login to log in');
// 프롬프트 때 로그인 링크를 새로 만들었을 때(이 세션에서 이미 프롬프트를 막고 안내했으면)
export const connectOutput = (started: Started): string => messageOutput(authLink(started));
export const linkedOutput = (): string => messageOutput('Connected to vulnwatch');
// 일반 프롬프트를 막는 안내. 막으면 Claude Code가 프롬프트를 입력창에 남겨 두어 그대로 다시 보낼 수 있다
const blockOutput = (lines: string[]): string => JSON.stringify({ decision: 'block', reason: lines.join('\n') });
// 아래 둘은 세션마다 처음 한 번 프롬프트를 막고 보인다. systemMessage는 평소 화면에 잘 보이지 않아서다(Ctrl+O 기록 화면)
// 브라우저는 열지 않는다(링크를 클릭하거나 /vulnwatch:login을 입력하면 열린다)
export const connectBlockOutput = (started: Started): string => blockOutput([authLink(started)]);
export const unreachableOutput = (serverUrl: string): string =>
	blockOutput([
		`Could not reach the vulnwatch server (${clean(serverUrl)}) to start login. Check your network and VULNWATCH_URL.`,
		'Send the prompt again to continue without vulnwatch (it will not block again in this session).',
	]);
// 플러그인 명령(/vulnwatch:login 등)을 훅이 처리했을 때. 모델 차례 없이 멈추고 stopReason(안내)을 사용자에게 보인다.
// 막지(decision: block) 않는 것은 막으면 명령이 입력창에 남아 엔터마다 다시 실행되기 때문이다. stopReason은 대화에 남는다.
// 맨 앞 줄바꿈: Claude Code가 앞에 붙이는 "Operation stopped by hook:" 다음 줄에서 내용이 시작해야 잘 보인다
export const commandOutput = (lines: string[]): string => JSON.stringify({ continue: false, stopReason: `\n${lines.join('\n')}` });
