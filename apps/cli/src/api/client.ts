import { isValidNpmName, type PackageRef } from '../name';

export const DEFAULT_SERVER_URL = 'https://vulnwatch.gong-yeongbin.com';
// 요청 하나를 기다리는 시간. 넘으면 검사를 건너뛴다(fail-open)
export const REQUEST_TIMEOUT_MS = 5000;
// 서버의 요청당 패키지 수 상한(apps/server check.dto.ts MAX_PACKAGES)
export const CHUNK_SIZE = 200;

// 서버 검사 결과 한 건. 서버가 정한 필드만 받는다
export type Finding = {
	verdict: 'malicious' | 'vulnerable';
	package: string;
	version: string | null;
	id: string | null;
	severity: string | null;
	fixed: string | null;
	// 실제 공격이 확인된 취약점(CISA KEV). true일 때만 true로 읽는다(옛 서버·이전 형식 캐시는 false). 악성에서는 쓰지 않는다
	known_exploited: boolean;
	// 이 패키지를 끌고 오는 직접 의존 이름. 서버 응답에는 없고 클라이언트가 lock에서 계산해 로컬 캐시·화면에만 쓴다
	via?: string[];
};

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

// 이름·버전만 보낸다. 200개씩 나눠 차례로 보내고, 하나라도 실패하면 전체를 건너뛴다(일부만 검사한 결과를 내지 않는다)
export async function checkPackages(packages: PackageRef[], serverUrl: string, accessToken: string, timeoutMs = REQUEST_TIMEOUT_MS): Promise<CheckResult> {
	const findings: Finding[] = [];
	for (let i = 0; i < packages.length; i += CHUNK_SIZE) {
		const chunk = packages.slice(i, i + CHUNK_SIZE).map(({ name, version }) => (version === undefined ? { name } : { name, version }));
		try {
			const response = await fetch(`${serverUrl}/api/check`, {
				method: 'POST',
				headers: { 'content-type': 'application/json', authorization: `Bearer ${accessToken}` },
				body: JSON.stringify({ packages: chunk }),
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

const VERDICTS = new Set(['malicious', 'vulnerable']);
const stringOrNull = (value: unknown): string | null => (typeof value === 'string' ? value : null);

// 서버 응답 { results: [...] }(캐시 findings도 같은 형식으로 읽는다. via는 캐시에만 있다). 하나라도 형식이 틀리면 null
export function toFindings(body: unknown): Finding[] | null {
	const results = (body as { results?: unknown } | null)?.results;
	if (!Array.isArray(results)) return null;
	const findings: Finding[] = [];
	for (const item of results as Record<string, unknown>[]) {
		if (typeof item !== 'object' || item === null || !VERDICTS.has(item.verdict as string) || typeof item.package !== 'string') return null;
		const via = Array.isArray(item.via) ? item.via.filter((name): name is string => typeof name === 'string' && isValidNpmName(name)) : [];
		findings.push({
			verdict: item.verdict as Finding['verdict'],
			package: item.package,
			version: stringOrNull(item.version),
			id: stringOrNull(item.id),
			severity: stringOrNull(item.severity),
			fixed: stringOrNull(item.fixed),
			known_exploited: item.known_exploited === true,
			...(via.length > 0 && { via }),
		});
	}
	return findings;
}
