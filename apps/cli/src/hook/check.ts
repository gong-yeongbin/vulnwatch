import { checkPackages, type Finding, REQUEST_TIMEOUT_MS, type RuntimeRequest } from '../api/client';
import type { Auth } from '../cli/scan';
import type { PackageRef } from '../name';
import type { Link } from '../auth/link';
import type { Session } from '../auth/session';
import type { TokenStore } from '../auth/token-store';
import { loginOutput, skippedOutput } from './output';

// 훅 한 번 전체 시간. hooks.json timeout(10초)보다 짧게 두어 CLI가 먼저 끝낸다
export const HOOK_BUDGET_MS = 8000;

// ok: 서버가 정상 응답했다(이때만 캐시를 고친다), skipped: 서버 장애·시간 초과(fail-open), login: 다시 로그인해야 한다
export type HookCheck = { status: 'ok'; findings: Finding[] } | { status: 'skipped' } | { status: 'login' };

const SKIPPED: HookCheck = { status: 'skipped' };

// 이름·버전과 runtime(Node.js 버전)만 서버로 보낸다. 패키지가 0개면 runtime이 있을 때만 묻는다. 토큰은 Session(만료 임박이면 미리 재발급, 401이면 재발급 후 한 번만 다시 보냄).
// 전체가 budgetMs를 넘으면 기다리지 않고 skipped. 요청마다 남은 시간만큼만 기다리게 해 늦은 요청도 곧 끊긴다
export async function checkWithin(packages: PackageRef[], serverUrl: string, auth: Auth, budgetMs = HOOK_BUDGET_MS, runtime?: RuntimeRequest): Promise<HookCheck> {
	if (packages.length === 0 && !runtime) return { status: 'ok', findings: [] };
	const deadline = Date.now() + budgetMs;
	const remaining = () => Math.max(1, Math.min(REQUEST_TIMEOUT_MS, deadline - Date.now()));

	const work = async (): Promise<HookCheck> => {
		const token = await auth.accessToken();
		if (token.kind !== 'ok') return token.kind === 'login' ? { status: 'login' } : SKIPPED;
		let result = await checkPackages(packages, serverUrl, token.token, remaining(), runtime);
		if (result.status === 'unauthorized') {
			const renewed = await auth.refresh();
			if (renewed.kind !== 'ok') return renewed.kind === 'login' ? { status: 'login' } : SKIPPED;
			result = await checkPackages(packages, serverUrl, renewed.token, remaining(), runtime);
		}
		if (result.status === 'unauthorized') return { status: 'login' };
		return result.status === 'ok' ? { status: 'ok', findings: result.findings } : SKIPPED;
	};

	let timer: NodeJS.Timeout | undefined;
	const timeout = new Promise<HookCheck>((resolve) => {
		timer = setTimeout(() => resolve(SKIPPED), budgetMs);
	});
	try {
		return await Promise.race([work().catch(() => SKIPPED), timeout]);
	} finally {
		clearTimeout(timer);
	}
}

// 훅 처리기가 쓰는 맥락. server가 null이면 서버 주소가 잘못됐다(건너뜀). deadline은 훅 시작 + 8초.
// link는 훅 로그인 요청(토큰이 없을 때 만들어 링크를 안내한다), store는 /vulnwatch:status가 읽는다
export type HookContext = {
	server: { url: string; auth: Session; link: Link; store: TokenStore } | null;
	deadline: number;
	env: Record<string, string | undefined>;
	home: string;
	// 훅을 실행하는 Node.js 버전(process.versions.node)
	nodeVersion: string;
	now: () => number;
	out: (line: string) => void;
	openUrl: (url: string, serverUrl: string) => boolean;
};

// 검사하고, 결과가 없으면(건너뜀·로그인 필요) 그 안내 한 줄을 내고 null. 정상 응답이면 결과를 돌려준다(캐시는 호출한 쪽이 고친다)
export async function checkOrNotify(packages: PackageRef[], ctx: HookContext, runtime?: RuntimeRequest): Promise<Finding[] | null> {
	if (packages.length === 0 && !runtime) return [];
	if (ctx.server === null) {
		ctx.out(skippedOutput());
		return null;
	}
	const result = await checkWithin(packages, ctx.server.url, ctx.server.auth, Math.max(0, ctx.deadline - Date.now()), runtime);
	if (result.status === 'ok') return result.findings;
	// 로그인 전이면 로그인 요청을 만들어(이미 있으면 그대로) 링크를 안내한다
	if (result.status === 'login') ctx.out(loginOutput(await ctx.server.link.start().catch(() => null)));
	else ctx.out(skippedOutput());
	return null;
}
