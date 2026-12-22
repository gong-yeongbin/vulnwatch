import type { RuntimeAdvisory } from '../domain/check-runtime';

export const RUNTIME_ADVISORY_READER = Symbol('RUNTIME_ADVISORY_READER');

export interface RuntimeAdvisoryReader {
	// Node.js 코어 취약점 전부. known_exploited는 cves 중 하나라도 known_exploited_cves에 있으면 true
	findAll(): Promise<RuntimeAdvisory[]>;
	// 메이저 키(v22)의 지원 종료일. 일정에 없으면 null
	findReleaseEnd(major: string): Promise<Date | null>;
}
