import { parseArgs } from 'node:util';
import { resolveServerUrl } from '../api/client';
import { Link } from '../auth/link';
import { LOCK_WAIT_MS, lockDir } from '../auth/refresh-lock';
import { Session } from '../auth/session';
import type { TokenStore } from '../auth/token-store';
import { HOOK_BUDGET_MS, type HookContext } from '../hook/check';
import { handleTarget, HOOK_EVENTS, runHook } from '../hook/hook';
import { login } from './login';
import { scan, SKIPPED_MESSAGE } from './scan';
import { status } from './status';

export const HELP = `Usage: vulnwatch <command>

Commands:
  login          Log in through the browser (Device Flow). Tokens go to the macOS Keychain, or ~/.config/vulnwatch/credentials.json (mode 600)
  scan [dir]     Scan packages in the lock file (npm, pnpm) (default: current folder)
  status         Show login state, account and token expiry
  hook <event>   Called by Claude Code hooks (${HOOK_EVENTS.join('|')}). Reads the hook input JSON from stdin

Environment:
  VULNWATCH_URL   Scan server URL (default https://vulnwatch.gong-yeongbin.com)`;

// store·sleep·now는 테스트가 바꿔 끼운다(main.ts가 실제 값을 넣는다)
export type Io = {
	out: (line: string) => void;
	err: (line: string) => void;
	env: Record<string, string | undefined>;
	cwd: string;
	store: TokenStore;
	sleep: (ms: number) => Promise<void>;
	now: () => number;
	// hook: 훅 입력(stdin), 캐시·로그인 요청 기본 위치(홈 폴더)
	stdin: () => Promise<string>;
	home: string;
	// hook: 로그인 링크를 기본 브라우저로 연다. 열 수 없는 주소·환경이면 false(main.ts가 io/browser로 연결한다)
	openUrl: (url: string, serverUrl: string) => boolean;
	// hook·scan: 이 CLI를 실행하는 Node.js 버전(process.versions.node). 서버에 함께 검사를 맡긴다
	nodeVersion: string;
};

// 종료 코드를 돌려준다. scan은 검사 결과·장애·잘못된 서버 주소·로그인 필요와 상관없이 0이고(훅에서 0이 아니면 차단이 된다),
// login·status는 실패·미로그인이면 1, 명령·옵션을 잘못 쓰면 2다
export async function run(argv: string[], io: Io): Promise<number> {
	let parsed: ReturnType<typeof parse>;
	try {
		parsed = parse(argv);
	} catch (error) {
		io.err((error as Error).message);
		io.err(HELP);
		return 2;
	}
	const [command, ...rest] = parsed.positionals;

	if (parsed.values.help || command === undefined || command === 'help') {
		io.out(HELP);
		return 0;
	}
	if (command === 'hook') {
		// 8초는 훅 시작부터 센다(토큰 재발급 잠금 대기도 이 안에서)
		const deadline = Date.now() + HOOK_BUDGET_MS;
		return runHook(rest[0], io, (_event, target) => handleTarget(target, hookContext(io, deadline)));
	}
	if (command !== 'login' && command !== 'status' && command !== 'scan') {
		io.err(`Unknown command: ${command}`);
		io.err(HELP);
		return 2;
	}

	let serverUrl: string;
	try {
		serverUrl = resolveServerUrl(io.env);
	} catch (error) {
		io.err((error as Error).message);
		if (command !== 'scan') return 1;
		// 서버 주소가 잘못돼도 검사만 건너뛴다(fail-open)
		io.out(SKIPPED_MESSAGE);
		return 0;
	}
	if (command === 'login') return login(serverUrl, io.store, io, new Link(serverUrl, io.home, io.now));
	if (command === 'status') return status(serverUrl, io.store, io);
	return scan(rest[0] ?? io.cwd, serverUrl, io, new Session(serverUrl, io.store, io.now, { dir: lockDir(io.home), waitUntil: () => Date.now() + LOCK_WAIT_MS }));
}

// 대상이 있을 때만 만든다. 서버 주소가 잘못되면 이유를 stderr에 내고 server null(건너뜀 한 줄, fail-open)
function hookContext(io: Io, deadline: number): HookContext {
	let server: HookContext['server'] = null;
	try {
		const url = resolveServerUrl(io.env);
		const link = new Link(url, io.home, io.now, deadline);
		server = { url, auth: new Session(url, io.store, io.now, { dir: lockDir(io.home), waitUntil: () => deadline }, link, deadline), link, store: io.store };
	} catch (error) {
		io.err((error as Error).message);
	}
	return { server, deadline, env: io.env, home: io.home, nodeVersion: io.nodeVersion, now: io.now, out: io.out, openUrl: io.openUrl };
}

function parse(argv: string[]) {
	return parseArgs({ args: argv, allowPositionals: true, options: { help: { type: 'boolean', short: 'h' } } });
}
