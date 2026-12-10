import { compare, maxSatisfying, valid, validRange } from 'semver';

// affected_ranges 한 행. 버전 목록이 있으면 목록만 보고, 없으면 introduced 이상 fixed 미만(또는 last_affected 이하)
export type AffectedRange = { introduced: string | null; fixed: string | null; last_affected: string | null; versions: string[] };

// version이 range에 드는지. semver가 아닌 버전이나 범위 값은 예외 없이 "들지 않음"이다
export function isAffected(version: string, range: AffectedRange): boolean {
	if (range.versions.length > 0) return range.versions.includes(version);
	if (!valid(version) || range.introduced === null) return false;
	// OSV는 "처음부터"를 '0'으로 쓴다
	if (range.introduced !== '0' && !(valid(range.introduced) && compare(version, range.introduced) >= 0)) return false;
	if (range.fixed !== null) return valid(range.fixed) !== null && compare(version, range.fixed) < 0;
	if (range.last_affected !== null) return valid(range.last_affected) !== null && compare(version, range.last_affected) <= 0;
	return true;
}

// 검사할 버전. 정확한 버전은 그대로, 버전이 없으면 registry의 latest, 범위(^4.17.0 등)면 registry 버전 중 맞는 최신.
// 정할 수 없으면 null(취약점 매칭을 하지 않는다)
export function resolveVersion(requested: string | undefined, registry: { versions: string[]; latest: string | null } | null): string | null {
	if (requested === undefined || requested === '') return registry?.latest ?? null;
	const exact = valid(requested);
	if (exact) return exact;
	if (registry && validRange(requested)) return maxSatisfying(registry.versions, requested);
	return null;
}
