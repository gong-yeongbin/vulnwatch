import { valid } from 'semver';
import type { Finding } from './finding';
import { type AffectedRange, coversAllVersions, isAffected } from './version-match';

// 패키지 이름으로 찾은 취약점의 영향 범위 한 행. known_exploited는 id·별칭 중 하나라도 CISA KEV에 있는지다
export type Advisory = { id: string; package: string; malicious: boolean; known_exploited: boolean; severity: string | null; range: AffectedRange };

export type PackageRequest = { name: string; version?: string };

const finding = (verdict: Finding['verdict'], name: string, version: string | null, advisory: Advisory): Finding => ({
	verdict,
	package: name,
	version,
	id: advisory.id,
	severity: advisory.severity,
	fixed: verdict === 'vulnerable' ? advisory.range.fixed : null,
	// 악성은 KEV를 보지 않는다(해야 할 일이 패키지 삭제로 같다)
	known_exploited: verdict === 'vulnerable' && advisory.known_exploited,
});

// 패키지 하나를 판정한다. 영향 범위에 드는 악성 신고가 있으면 악성만 내고, 아니면 영향 범위에 드는 취약점을 낸다.
// 버전이 없거나 범위(^4.17.0)면 어느 버전이 설치될지 모르니 모든 버전을 덮는 악성 신고만 본다
// (특정 버전만 감염된 신고와 취약점은 설치 뒤 lock 검사가 정확한 버전으로 본다)
export function checkPackage(request: PackageRequest, advisories: Advisory[]): Finding[] {
	const version = request.version ? valid(request.version) : null;
	const affects = (a: Advisory) => (version === null ? coversAllVersions(a.range) : isAffected(version, a.range));
	const seen = new Set<string>();
	const once = (advisory: Advisory) => !seen.has(advisory.id) && seen.add(advisory.id);

	const malicious = advisories.filter((a) => a.malicious && affects(a)).filter(once);
	if (malicious.length > 0) return malicious.map((a) => finding('malicious', request.name, version, a));
	if (version === null) return [];
	return advisories
		.filter((a) => !a.malicious && isAffected(version, a.range))
		.filter(once)
		.map((a) => finding('vulnerable', request.name, version, a));
}
