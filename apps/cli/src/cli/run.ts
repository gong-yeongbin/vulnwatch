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

export const HELP = `사용법: vulnwatch <명령>

명령:
  login          브라우저로 로그인한다(Device Flow). 토큰은 macOS 키체인, 없으면 ~/.config/vulnwatch/credentials.json(권한 600)
  scan [폴더]    lock 파일(npm·pnpm·yarn·bun)의 패키지를 검사한다(기본: 현재 폴더)
  status         로그인 여부·계정·토큰 만료 시각을 본다
  hook <이벤트>  Claude Code 훅이 부른다(${HOOK_EVENTS.join('|')}). 훅 입력 JSON을 stdin으로 받는다

환경 변수:
  VULNWATCH_URL   검사 서버 주소(기본 https://vulnwatch.example.invalid)`;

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
		io.err(`알 수 없는 명령: ${command}`);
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
		const link = new Link(url, io.home, io.now);
		server = { url, auth: new Session(url, io.store, io.now, { dir: lockDir(io.home), waitUntil: () => deadline }, link), link, store: io.store };
	} catch (error) {
		io.err((error as Error).message);
	}
	return { server, deadline, env: io.env, home: io.home, now: io.now, out: io.out, openUrl: io.openUrl };
}

function parse(argv: string[]) {
	return parseArgs({ args: argv, allowPositionals: true, options: { help: { type: 'boolean', short: 'h' } } });
}
