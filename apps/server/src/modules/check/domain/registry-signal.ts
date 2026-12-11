import { isRecent, type RegistryInfo } from '@/modules/registry/domain/registry-info';

// 의심 패키지 기준(작업 23에서 정함). 생성 30일(SUSPICIOUS_MAX_AGE_DAYS) 이내이면서 주간 다운로드 1,000회 미만이면 "의심"
export { SUSPICIOUS_MAX_AGE_DAYS } from '@/modules/registry/domain/registry-info';
export const SUSPICIOUS_MAX_WEEKLY_DOWNLOADS = 1000;

// registry 404면 "존재하지 않음", 기준 안이면 "의심". 장애이거나 값을 모르면 판정하지 않는다(fail-open)
export function registrySignal(info: RegistryInfo, now: Date): 'not_found' | 'suspicious' | null {
	if (info.status === 'missing') return 'not_found';
	if (info.status !== 'found' || info.weeklyDownloads === null) return null;
	return isRecent(info.createdAt, now) && info.weeklyDownloads < SUSPICIOUS_MAX_WEEKLY_DOWNLOADS ? 'suspicious' : null;
}
