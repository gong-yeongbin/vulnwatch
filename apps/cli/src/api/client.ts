import type { PackageRef } from '../name';

export const DEFAULT_SERVER_URL = 'https://vulnwatch.example.invalid';
// 요청 하나를 기다리는 시간. 넘으면 검사를 건너뛴다(fail-open)
export const REQUEST_TIMEOUT_MS = 5000;
// 서버의 요청당 패키지 수 상한(apps/server check.dto.ts MAX_PACKAGES)
export const CHUNK_SIZE = 200;

// 서버 검사 결과 한 건. 서버가 정한 필드만 받는다
export type Finding = {
	verdict: 'malicious' | 'not_found' | 'suspicious' | 'vulnerable';
	package: string;
	version: string | null;
	id: string | null;
	severity: string | null;
	fixed: string | null;
	epss: number | null;
};

// unauthorized: 401(토큰 만료·폐기). 호출한 쪽이 재발급 뒤 한 번 다시 시도한다
export type CheckResult = { status: 'ok'; findings: Finding[] } | { status: 'skipped'; reason: string } | { status: 'unauthorized' };

// VULNWATCH_URL로 서버 주소를 바꾼다. https만, http는 로컬 개발 서버(localhost)만 받는다
export function resolveServerUrl(env: Record<string, string | undefined>): string {
	const raw = env.VULNWATCH_URL || DEFAULT_SERVER_URL;
	const url = new URL(raw);
	const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
	if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) throw new Error('VULNWATCH_URL은 https 주소여야 한다(http는 localhost만)');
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
			if (!response.ok) return { status: 'skipped', reason: `서버 응답 ${response.status}` };
			const results = toFindings(await response.json());
			if (!results) return { status: 'skipped', reason: '서버 응답 형식이 틀렸다' };
			findings.push(...results);
		} catch (error) {
			return { status: 'skipped', reason: (error as Error).message };
		}
	}
	return { status: 'ok', findings };
}

const VERDICTS = new Set(['malicious', 'not_found', 'suspicious', 'vulnerable']);
const stringOrNull = (value: unknown): string | null => (typeof value === 'string' ? value : null);

function toFindings(body: unknown): Finding[] | null {
	const results = (body as { results?: unknown } | null)?.results;
	if (!Array.isArray(results)) return null;
	const findings: Finding[] = [];
	for (const item of results as Record<string, unknown>[]) {
		if (typeof item !== 'object' || item === null || !VERDICTS.has(item.verdict as string) || typeof item.package !== 'string') return null;
		findings.push({
			verdict: item.verdict as Finding['verdict'],
			package: item.package,
			version: stringOrNull(item.version),
			id: stringOrNull(item.id),
			severity: stringOrNull(item.severity),
			fixed: stringOrNull(item.fixed),
			epss: typeof item.epss === 'number' ? item.epss : null,
		});
	}
	return findings;
}
