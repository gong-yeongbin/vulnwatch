import { compare, valid } from 'semver';

// affected_ranges 한 행. 버전 목록이 있으면 목록만 보고, 없으면 introduced 이상 fixed 미만(또는 last_affected 이하)
export type AffectedRange = { introduced: string | null; fixed: string | null; last_affected: string | null; versions: string[] };

// range가 모든 버전을 덮는지(introduced '0'이고 끝이 없다). 버전을 모르는 요청에서 악성으로 볼 수 있는 경우다
export function coversAllVersions(range: AffectedRange): boolean {
	return range.versions.length === 0 && range.introduced === '0' && range.fixed === null && range.last_affected === null;
}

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
