import type { RegistryInfo } from '@/modules/registry/domain/registry-info';
import type { Finding } from './finding';
import { registrySignal } from './registry-signal';
import { type AffectedRange, isAffected, resolveVersion } from './version-match';

// 패키지 이름으로 찾은 취약점의 영향 범위 한 행. epss는 CVE 별칭의 EPSS 점수(여럿이면 가장 높은 것)
export type Advisory = { id: string; package: string; malicious: boolean; severity: string | null; epss: number | null; range: AffectedRange };

export type PackageRequest = { name: string; version?: string };

const finding = (verdict: Finding['verdict'], name: string, version: string | null, advisory?: Advisory): Finding => ({
	verdict,
	package: name,
	version,
	id: advisory?.id ?? null,
	severity: advisory?.severity ?? null,
	fixed: verdict === 'vulnerable' ? (advisory?.range.fixed ?? null) : null,
	epss: advisory?.epss ?? null,
});

// 패키지 하나를 판정한다. 악성이면 버전과 상관없이 악성만 낸다(registry에서 지워진 악성 패키지도 있어서 registry보다 먼저 본다).
// 아니면 registry 신호(존재하지 않음·의심)와, 버전을 정할 수 있으면 영향 범위에 드는 취약점을 낸다
export function checkPackage(request: PackageRequest, registry: RegistryInfo, advisories: Advisory[], now: Date): Finding[] {
	const version = resolveVersion(request.version, registry.status === 'found' ? registry : null);
	const seen = new Set<string>();
	const once = (advisory: Advisory) => !seen.has(advisory.id) && seen.add(advisory.id);

	const malicious = advisories.filter((a) => a.malicious).filter(once);
	if (malicious.length > 0) return malicious.map((a) => finding('malicious', request.name, version, a));

	const signal = registrySignal(registry, now);
	const findings = signal ? [finding(signal, request.name, version)] : [];
	if (version === null) return findings;
	const affected = advisories.filter((a) => isAffected(version, a.range)).filter(once);
	return [...findings, ...affected.map((a) => finding('vulnerable', request.name, version, a))];
}
