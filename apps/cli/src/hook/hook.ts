import { basename, dirname, isAbsolute } from 'node:path';
import { isLockCommand, parseInstallCommand } from '../command/install';
import { safeJsonParse } from '../io/safe-read';
import type { PackageRef } from '../name';
import type { HookContext } from './check';
import { postInstall, postPackageJson } from './post-tool-use';
import { preToolUse } from './pre-tool-use';
import { sessionStart, userPromptSubmit } from './session-start';

export const HOOK_EVENTS = ['session-start', 'user-prompt-submit', 'pre-tool-use', 'post-tool-use'] as const;
export type HookEvent = (typeof HOOK_EVENTS)[number];
export const isHookEvent = (value: string | undefined): value is HookEvent => HOOK_EVENTS.includes(value as HookEvent);

// 훅 입력(stdin JSON)에서 쓰는 필드만
export type HookInput = { cwd: string; tool_name: string | null; tool_input: Record<string, unknown>; prompt: string; session_id: string };

// 검사할 대상. null이면 대상이 아니다(서버 호출 없이 출력 없음)
export type HookTarget =
	| { kind: 'session-start'; dir: string }
	| { kind: 'prompt'; dir: string; prompt: string; sessionId: string }
	| { kind: 'pre-install'; dir: string; packages: PackageRef[] }
	| { kind: 'package-json'; dir: string; file: string }
	| { kind: 'post-install'; dir: string };

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

// 깨졌거나 cwd(절대 경로)가 없으면 null
export function parseHookInput(text: string): HookInput | null {
	const input = safeJsonParse(text);
	if (!isObject(input) || typeof input.cwd !== 'string' || !isAbsolute(input.cwd)) return null;
	return {
		cwd: input.cwd,
		tool_name: typeof input.tool_name === 'string' ? input.tool_name : null,
		tool_input: isObject(input.tool_input) ? input.tool_input : {},
		prompt: typeof input.prompt === 'string' ? input.prompt : '',
		session_id: typeof input.session_id === 'string' ? input.session_id : '',
	};
}

export type HookIo = { stdin: () => Promise<string>; err: (line: string) => void };

// vulnwatch hook <이벤트>. 종료 코드는 언제나 0이다(PreToolUse에서 2는 차단이므로 오류여도 0, fail-open).
// 깨진 입력·대상 아님이면 서버 호출 없이 출력 없음. handle은 대상이 있을 때만 부른다
export async function runHook(event: string | undefined, io: HookIo, handle: (event: HookEvent, target: HookTarget) => Promise<void>): Promise<number> {
	if (!isHookEvent(event)) {
		io.err(`알 수 없는 훅 이벤트: ${event ?? '(없음)'}. ${HOOK_EVENTS.join(', ')} 중 하나`);
		return 0;
	}
	const input = parseHookInput(await io.stdin().catch(() => ''));
	const target = input && targetOf(event, input);
	if (target) await handle(event, target);
	return 0;
}

// 이벤트별로 검사할 대상을 고른다. 아무것도 실행하지 않는다(문자열만 본다)
export function targetOf(event: HookEvent, input: HookInput): HookTarget | null {
	if (event === 'session-start') return { kind: 'session-start', dir: input.cwd };
	if (event === 'user-prompt-submit') return { kind: 'prompt', dir: input.cwd, prompt: input.prompt, sessionId: input.session_id };
	const command = typeof input.tool_input.command === 'string' ? input.tool_input.command : null;
	if (event === 'pre-tool-use') {
		if (input.tool_name !== 'Bash' || command === null) return null;
		const packages = parseInstallCommand(command);
		return packages.length > 0 ? { kind: 'pre-install', dir: input.cwd, packages } : null;
	}
	const file = typeof input.tool_input.file_path === 'string' ? input.tool_input.file_path : null;
	if ((input.tool_name === 'Edit' || input.tool_name === 'Write') && file !== null && isAbsolute(file) && basename(file) === 'package.json') {
		return { kind: 'package-json', dir: dirname(file), file };
	}
	if (input.tool_name === 'Bash' && command !== null && isLockCommand(command)) return { kind: 'post-install', dir: input.cwd };
	return null;
}

// 대상별 처리
export async function handleTarget(target: HookTarget, ctx: HookContext): Promise<void> {
	if (target.kind === 'session-start') await sessionStart(target.dir, ctx);
	else if (target.kind === 'prompt') await userPromptSubmit(target.dir, target.prompt, target.sessionId, ctx);
	else if (target.kind === 'pre-install') await preToolUse(target.dir, target.packages, ctx);
	else if (target.kind === 'package-json') await postPackageJson(target.dir, target.file, ctx);
	else await postInstall(target.dir, ctx);
}
