import type { Advisory } from '../domain/check-package';

export const ADVISORY_READER = Symbol('ADVISORY_READER');

export interface AdvisoryReader {
	// 이 이름들의 영향 범위 행 전부(철회된 취약점은 뺀다). known_exploited는 취약점 id·별칭 중 하나라도 known_exploited_cves에 있으면 true
	findByPackages(names: string[]): Promise<Advisory[]>;
}
