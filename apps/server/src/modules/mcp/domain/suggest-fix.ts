import { compare, major, minor, prerelease, valid } from 'semver';
import type { Advisory } from '@/modules/check/domain/check-package';
import { isAffected } from '@/modules/check/domain/version-match';

export type SuggestFixStatus = 'upgrade' | 'already_safe' | 'no_safe_version' | 'remove';
export type SuggestFix = {
	status: SuggestFixStatus;
	package: string;
	current: string;
	suggested: string | null;
	major_change: boolean;
	vulnerabilities: string[];
	message: string;
};

export const REMOVE_MESSAGE = '제거 권장';
export const ALREADY_SAFE_MESSAGE = '이미 안전함';
export const NO_SAFE_VERSION_MESSAGE = '안전한 버전 없음';

// 메이저 비교 단위. 0.x는 0.minor를 메이저로 본다(0.3.x → 0.4.x는 메이저 변경)
const majorOf = (version: string) => (major(version) === 0 ? `0.${minor(version)}` : `${major(version)}`);
const unique = (ids: string[]) => [...new Set(ids)];

// 악성이면 버전과 상관없이 제거(registry 결과가 필요 없다, Q23).
// 아니면 현재 버전에 걸린 취약점이 없을 때 already_safe, 있으면 registry 버전 중 정식·현재보다 높음·어떤 범위에도 안 걸림을 만족하는
// 같은 메이저의 가장 낮은 버전, 없으면 전체에서 가장 낮은 버전. 그것도 없으면 no_safe_version. 현재 버전이 목록에 없어도 계산한다
export function suggestFix(name: string, current: string, versions: string[], advisories: Advisory[]): SuggestFix {
	const result = (status: SuggestFixStatus, vulnerabilities: string[], message: string, suggested: string | null = null, majorChange = false): SuggestFix => ({
		status,
		package: name,
		current,
		suggested,
		major_change: majorChange,
		vulnerabilities,
		message,
	});

	const malicious = advisories.filter((a) => a.malicious);
	if (malicious.length > 0) return result('remove', unique(malicious.map((a) => a.id)), REMOVE_MESSAGE);

	const hits = unique(advisories.filter((a) => isAffected(current, a.range)).map((a) => a.id));
	if (hits.length === 0) return result('already_safe', [], ALREADY_SAFE_MESSAGE);

	const safe = versions
		.filter((v) => valid(v) && prerelease(v) === null && compare(v, current) > 0)
		.filter((v) => !advisories.some((a) => isAffected(v, a.range)))
		.sort(compare);
	const suggested = safe.find((v) => majorOf(v) === majorOf(current)) ?? safe[0];
	if (suggested === undefined) return result('no_safe_version', hits, NO_SAFE_VERSION_MESSAGE);
	const majorChange = majorOf(suggested) !== majorOf(current);
	return result('upgrade', hits, `${suggested}로 올리세요${majorChange ? ' (메이저 변경)' : ''}`, suggested, majorChange);
}
