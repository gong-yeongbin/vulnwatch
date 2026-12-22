import { basename, dirname, isAbsolute } from 'node:path';
import { safeJsonParse } from '../io/safe-read';
import type { HookContext } from './check';
import { lockChanged, packageJsonChanged, runtimeFileChanged } from './file-changed';
import { sessionStart, userPromptSubmit } from './session-start';

export const HOOK_EVENTS = ['session-start', 'user-prompt-submit', 'file-changed'] as const;
export type HookEvent = (typeof HOOK_EVENTS)[number];
export const isHookEvent = (value: string | undefined): value is HookEvent => HOOK_EVENTS.includes(value as HookEvent);

// 훅 입력(stdin JSON)에서 쓰는 필드만
// file_path·event는 FileChanged(바뀐 파일의 절대 경로, change·add·unlink)
export type HookInput = { cwd: string; prompt: string; session_id: string; file_path: string | null; event: string | null };

// 검사할 대상. null이면 대상이 아니다(서버 호출 없이 출력 없음)
export type HookTarget =
	| { kind: 'session-start'; dir: string }
	| { kind: 'prompt'; dir: string; prompt: string; sessionId: string }
	| { kind: 'package-json'; dir: string; file: string }
	| { kind: 'lock'; dir: string }
	| { kind: 'runtime-file'; dir: string };

// FileChanged가 감시하는 lock과 Node.js 버전 파일(hooks.json matcher와 같게 유지)
const LOCK_NAMES = new Set(['package-lock.json', 'pnpm-lock.yaml']);
const RUNTIME_FILES = new Set(['.nvmrc', '.node-version']);

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

// 깨졌거나 cwd(절대 경로)가 없으면 null
export function parseHookInput(text: string): HookInput | null {
	const input = safeJsonParse(text);
	if (!isObject(input) || typeof input.cwd !== 'string' || !isAbsolute(input.cwd)) return null;
	return {
		cwd: input.cwd,
		prompt: typeof input.prompt === 'string' ? input.prompt : '',
		session_id: typeof input.session_id === 'string' ? input.session_id : '',
		file_path: typeof input.file_path === 'string' ? input.file_path : null,
		event: typeof input.event === 'string' ? input.event : null,
	};
}

export type HookIo = { stdin: () => Promise<string>; err: (line: string) => void };

// vulnwatch hook <이벤트>. 종료 코드는 언제나 0이다(2는 훅에 따라 차단이므로 오류여도 0, fail-open).
// 깨진 입력·대상 아님이면 서버 호출 없이 출력 없음. handle은 대상이 있을 때만 부른다
export async function runHook(event: string | undefined, io: HookIo, handle: (event: HookEvent, target: HookTarget) => Promise<void>): Promise<number> {
	if (!isHookEvent(event)) {
		io.err(`Unknown hook event: ${event ?? '(none)'}. Expected one of ${HOOK_EVENTS.join(', ')}`);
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
	// file-changed: 지운 파일은 대상이 아니다(다음 SessionStart가 lock 전체를 다시 본다)
	const file = input.file_path;
	if (file === null || !isAbsolute(file) || (input.event !== 'change' && input.event !== 'add')) return null;
	if (basename(file) === 'package.json') return { kind: 'package-json', dir: dirname(file), file };
	if (RUNTIME_FILES.has(basename(file))) return { kind: 'runtime-file', dir: dirname(file) };
	return LOCK_NAMES.has(basename(file)) ? { kind: 'lock', dir: dirname(file) } : null;
}

// 대상별 처리
export async function handleTarget(target: HookTarget, ctx: HookContext): Promise<void> {
	if (target.kind === 'session-start') await sessionStart(target.dir, ctx);
	else if (target.kind === 'prompt') await userPromptSubmit(target.dir, target.prompt, target.sessionId, ctx);
	else if (target.kind === 'package-json') await packageJsonChanged(target.dir, target.file, ctx);
	else if (target.kind === 'runtime-file') await runtimeFileChanged(target.dir, ctx);
	else await lockChanged(target.dir, ctx);
}
