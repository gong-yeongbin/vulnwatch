import { isValidNpmName, type PackageRef } from '../name';
import type { ProjectNode } from '../project-node';

export const DEFAULT_SERVER_URL = 'https://vulnwatch.gong-yeongbin.com';
// 요청 하나를 기다리는 시간. 넘으면 검사를 건너뛴다(fail-open)
export const REQUEST_TIMEOUT_MS = 5000;
// 서버의 요청당 패키지 수 상한(apps/server check.dto.ts MAX_PACKAGES)
export const CHUNK_SIZE = 200;

// 런타임 결과가 어느 Node.js 버전에서 나왔는가: runtime(훅을 실행하는 Node.js) 또는 프로젝트 지정 파일
export const RUNTIME_SOURCES = ['runtime', '.nvmrc', '.node-version', 'volta', 'engines'] as const;
export type RuntimeSource = (typeof RUNTIME_SOURCES)[number];

// 서버 검사 결과 한 건. 서버가 정한 필드만 받는다. runtime-vulnerable·runtime-eol은 Node.js 런타임 결과(package는 node)다
export type Finding = {
	verdict: 'malicious' | 'vulnerable' | 'runtime-vulnerable' | 'runtime-eol';
	package: string;
	version: string | null;
	id: string | null;
	severity: string | null;
	fixed: string | null;
	// 실제 공격이 확인된 취약점(CISA KEV). true일 때만 true로 읽는다(옛 서버·이전 형식 캐시는 false). 악성에서는 쓰지 않는다
	known_exploited: boolean;
	// 런타임 결과에만 있다(npm 결과에는 키가 없다)
	source?: RuntimeSource;
	// 이 패키지를 끌고 오는 직접 의존 이름. 서버 응답에는 없고 클라이언트가 lock에서 계산해 로컬 캐시·화면에만 쓴다
	via?: string[];
};

// 함께 검사할 Node.js: node는 훅·CLI를 실행하는 Node.js 버전, project는 프로젝트가 지정한 버전(없으면 키를 두지 않는다)
export type RuntimeRequest = { node: string; project?: ProjectNode };

// unauthorized: 401(토큰 만료·폐기). 호출한 쪽이 재발급 뒤 한 번 다시 시도한다
export type CheckResult = { status: 'ok'; findings: Finding[] } | { status: 'skipped'; reason: string } | { status: 'unauthorized' };

// VULNWATCH_URL로 서버 주소를 바꾼다. https만, http는 로컬 개발 서버(localhost)만 받는다
export function resolveServerUrl(env: Record<string, string | undefined>): string {
	const raw = env.VULNWATCH_URL || DEFAULT_SERVER_URL;
	const url = new URL(raw);
	const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
	if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) throw new Error('VULNWATCH_URL must be an https URL (http is allowed only for localhost)');
	return url.origin;
}

// 이름·버전과, runtime이 있으면 Node.js 버전(실행 중인 버전·프로젝트 지정 버전과 출처)만 보낸다. runtime은 첫 요청에만 넣는다.
// 200개씩 나눠 차례로 보내고, 하나라도 실패하면 전체를 건너뛴다(일부만 검사한 결과를 내지 않는다).
// 패키지가 0개면 runtime이 있을 때만 { packages: [], runtime } 요청 한 번
export async function checkPackages(packages: PackageRef[], serverUrl: string, accessToken: string, timeoutMs = REQUEST_TIMEOUT_MS, runtime?: RuntimeRequest): Promise<CheckResult> {
	const findings: Finding[] = [];
	const requests = packages.length === 0 && runtime ? 1 : Math.ceil(packages.length / CHUNK_SIZE);
	for (let n = 0; n < requests; n++) {
		const chunk = packages.slice(n * CHUNK_SIZE, (n + 1) * CHUNK_SIZE).map(({ name, version }) => (version === undefined ? { name } : { name, version }));
		const body = n === 0 && runtime ? { packages: chunk, runtime: toRuntimeBody(runtime) } : { packages: chunk };
		try {
			const response = await fetch(`${serverUrl}/api/check`, {
				method: 'POST',
				headers: { 'content-type': 'application/json', authorization: `Bearer ${accessToken}` },
				body: JSON.stringify(body),
				signal: AbortSignal.timeout(timeoutMs),
			});
			if (response.status === 401) return { status: 'unauthorized' };
			if (!response.ok) return { status: 'skipped', reason: `server responded ${response.status}` };
			const results = toFindings(await response.json());
			if (!results) return { status: 'skipped', reason: 'unexpected response from the server' };
			findings.push(...results);
		} catch (error) {
			return { status: 'skipped', reason: (error as Error).message };
		}
	}
	return { status: 'ok', findings };
}

// 정해진 키만 보낸다
const toRuntimeBody = ({ node, project }: RuntimeRequest) => (project ? { node, project: { version: project.version, source: project.source } } : { node });

const VERDICTS = new Set(['malicious', 'vulnerable', 'runtime-vulnerable', 'runtime-eol']);
const RUNTIME_VERDICTS = new Set(['runtime-vulnerable', 'runtime-eol']);
const SOURCES = new Set<string>(RUNTIME_SOURCES);
// Node.js 런타임 결과인가(npm 패키지 결과가 아니다). lock·via와 상관없다
export const isRuntimeFinding = (finding: Pick<Finding, 'verdict'>): boolean => RUNTIME_VERDICTS.has(finding.verdict);
const stringOrNull = (value: unknown): string | null => (typeof value === 'string' ? value : null);

// 서버 응답 { results: [...] }(캐시 findings도 같은 형식으로 읽는다. via는 캐시에만 있다). 하나라도 형식이 틀리면 null.
// 런타임 결과는 source가 정해진 값일 때만 받는다. npm 결과의 source는 버린다
export function toFindings(body: unknown): Finding[] | null {
	const results = (body as { results?: unknown } | null)?.results;
	if (!Array.isArray(results)) return null;
	const findings: Finding[] = [];
	for (const item of results as Record<string, unknown>[]) {
		if (typeof item !== 'object' || item === null || !VERDICTS.has(item.verdict as string) || typeof item.package !== 'string') return null;
		const runtime = RUNTIME_VERDICTS.has(item.verdict as string);
		if (runtime && !SOURCES.has(item.source as string)) return null;
		const via = Array.isArray(item.via) ? item.via.filter((name): name is string => typeof name === 'string' && isValidNpmName(name)) : [];
		findings.push({
			verdict: item.verdict as Finding['verdict'],
			package: item.package,
			version: stringOrNull(item.version),
			id: stringOrNull(item.id),
			severity: stringOrNull(item.severity),
			fixed: stringOrNull(item.fixed),
			known_exploited: item.known_exploited === true,
			...(runtime && { source: item.source as RuntimeSource }),
			...(via.length > 0 && { via }),
		});
	}
	return findings;
}
