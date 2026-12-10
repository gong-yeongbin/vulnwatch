import type { RegistryInfo } from '@/modules/registry/domain/registry-info';

// 의심 패키지 기준(작업 23에서 정함). 생성 30일 이내이면서 주간 다운로드 1,000회 미만이면 "의심"
export const SUSPICIOUS_MAX_AGE_DAYS = 30;
export const SUSPICIOUS_MAX_WEEKLY_DOWNLOADS = 1000;
const DAY_MS = 24 * 60 * 60 * 1000;

// registry 404면 "존재하지 않음", 기준 안이면 "의심". 장애이거나 값을 모르면 판정하지 않는다(fail-open)
export function registrySignal(info: RegistryInfo, now: Date): 'not_found' | 'suspicious' | null {
	if (info.status === 'missing') return 'not_found';
	if (info.status !== 'found' || info.createdAt === null || info.weeklyDownloads === null) return null;
	const recent = now.getTime() - info.createdAt.getTime() <= SUSPICIOUS_MAX_AGE_DAYS * DAY_MS;
	return recent && info.weeklyDownloads < SUSPICIOUS_MAX_WEEKLY_DOWNLOADS ? 'suspicious' : null;
}
