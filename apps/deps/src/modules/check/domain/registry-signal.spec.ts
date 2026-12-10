import type { RegistryInfo } from '@/modules/registry/domain/registry-info';
import { SUSPICIOUS_MAX_AGE_DAYS, SUSPICIOUS_MAX_WEEKLY_DOWNLOADS, registrySignal } from './registry-signal';

const NOW = new Date('2026-12-10T00:00:00Z');
const daysAgo = (days: number) => new Date(NOW.getTime() - days * 24 * 60 * 60 * 1000);
const found = (createdAt: Date | null, weeklyDownloads: number | null): RegistryInfo => ({ status: 'found', versions: ['1.0.0'], latest: '1.0.0', createdAt, weeklyDownloads });

describe('registrySignal', () => {
	it('기준값은 생성 30일 이내, 주간 다운로드 1,000회 미만 (T32)', () => {
		expect(SUSPICIOUS_MAX_AGE_DAYS).toBe(30);
		expect(SUSPICIOUS_MAX_WEEKLY_DOWNLOADS).toBe(1000);
	});

	it('registry 404면 존재하지 않음 (T39)', () => {
		expect(registrySignal({ status: 'missing' }, NOW)).toBe('not_found');
	});

	it('생성일·다운로드가 둘 다 기준 안쪽일 때만 의심. 경계값(30일째, 999회)은 안쪽 (T40)', () => {
		expect(registrySignal(found(daysAgo(1), 10), NOW)).toBe('suspicious');
		expect(registrySignal(found(daysAgo(30), 999), NOW)).toBe('suspicious');
		// 바깥쪽: 30일 넘음, 1,000회 이상, 한쪽만 안쪽
		expect(registrySignal(found(new Date(daysAgo(30).getTime() - 1), 10), NOW)).toBeNull();
		expect(registrySignal(found(daysAgo(1), 1000), NOW)).toBeNull();
		expect(registrySignal(found(daysAgo(400), 10), NOW)).toBeNull();
	});

	it('registry 장애이거나 값을 모르면 판정하지 않는다 (T40)', () => {
		expect(registrySignal({ status: 'unknown' }, NOW)).toBeNull();
		expect(registrySignal(found(null, 10), NOW)).toBeNull();
		expect(registrySignal(found(daysAgo(1), null), NOW)).toBeNull();
	});
});
