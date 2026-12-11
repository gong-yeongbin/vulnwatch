import { valid } from 'semver';
import type { Finding } from './finding';
import { type AffectedRange, isAffected } from './version-match';

// 패키지 이름으로 찾은 취약점의 영향 범위 한 행
export type Advisory = { id: string; package: string; malicious: boolean; severity: string | null; range: AffectedRange };

export type PackageRequest = { name: string; version?: string };

const finding = (verdict: Finding['verdict'], name: string, version: string | null, advisory: Advisory): Finding => ({
	verdict,
	package: name,
	version,
	id: advisory.id,
	severity: advisory.severity,
	fixed: verdict === 'vulnerable' ? advisory.range.fixed : null,
});

// 패키지 하나를 판정한다. 악성이면 버전과 상관없이 악성만 낸다(npm에서 지워진 악성 패키지도 이름으로 잡는다).
// 아니면 정확한 버전일 때만 영향 범위에 드는 취약점을 낸다. 버전이 없거나 범위(^4.17.0)면 취약점은 보지 않는다(설치 뒤 lock 검사가 본다)
export function checkPackage(request: PackageRequest, advisories: Advisory[]): Finding[] {
	const version = request.version ? valid(request.version) : null;
	const seen = new Set<string>();
	const once = (advisory: Advisory) => !seen.has(advisory.id) && seen.add(advisory.id);

	const malicious = advisories.filter((a) => a.malicious).filter(once);
	if (malicious.length > 0) return malicious.map((a) => finding('malicious', request.name, version, a));
	if (version === null) return [];
	return advisories
		.filter((a) => isAffected(version, a.range))
		.filter(once)
		.map((a) => finding('vulnerable', request.name, version, a));
}
