import type { RegistryInfo } from '@/modules/registry/domain/registry-info';
import { type Advisory, checkPackage } from './check-package';

const NOW = new Date('2026-12-10T00:00:00Z');
const lodashRegistry: RegistryInfo = { status: 'found', versions: ['4.17.20', '4.17.21'], latest: '4.17.21', createdAt: new Date('2012-04-23T00:00:00Z'), weeklyDownloads: 50_000_000 };
const ghsa: Advisory = { id: 'GHSA-1', package: 'lodash', malicious: false, severity: 'HIGH', epss: 0.5, range: { introduced: '0', fixed: '4.17.21', last_affected: null, versions: [] } };

describe('checkPackage', () => {
	it('영향 범위에 들면 취약(수정 버전 포함), 패치 버전이면 결과 없음', () => {
		expect(checkPackage({ name: 'lodash', version: '4.17.20' }, lodashRegistry, [ghsa], NOW)).toEqual([
			{ verdict: 'vulnerable', package: 'lodash', version: '4.17.20', id: 'GHSA-1', severity: 'HIGH', fixed: '4.17.21', epss: 0.5 },
		]);
		expect(checkPackage({ name: 'lodash', version: '4.17.21' }, lodashRegistry, [ghsa], NOW)).toEqual([]);
	});

	it('버전이 없으면 latest로 본다', () => {
		expect(checkPackage({ name: 'lodash' }, lodashRegistry, [ghsa], NOW)).toEqual([]);
		expect(checkPackage({ name: 'lodash' }, { ...lodashRegistry, latest: '4.17.20' }, [ghsa], NOW)).toHaveLength(1);
	});

	it('같은 취약점의 여러 범위가 걸려도 한 번만 낸다', () => {
		const twoRanges = [ghsa, { ...ghsa, range: { ...ghsa.range, introduced: '4.0.0' } }];
		expect(checkPackage({ name: 'lodash', version: '4.17.20' }, lodashRegistry, twoRanges, NOW)).toHaveLength(1);
	});

	it('악성이면 버전·registry와 상관없이 악성만 낸다(registry에서 지워진 악성 패키지도)', () => {
		const mal: Advisory = { id: 'MAL-1', package: 'evil', malicious: true, severity: null, epss: null, range: { introduced: '0', fixed: null, last_affected: null, versions: [] } };
		expect(checkPackage({ name: 'evil' }, { status: 'missing' }, [mal, mal, { ...ghsa, package: 'evil' }], NOW)).toEqual([
			{ verdict: 'malicious', package: 'evil', version: null, id: 'MAL-1', severity: null, fixed: null, epss: null },
		]);
	});

	it('registry 404면 존재하지 않음, registry 장애면 registry 판정 없이 취약점만 본다', () => {
		expect(checkPackage({ name: 'nope' }, { status: 'missing' }, [], NOW)).toEqual([
			{ verdict: 'not_found', package: 'nope', version: null, id: null, severity: null, fixed: null, epss: null },
		]);
		expect(checkPackage({ name: 'lodash' }, { status: 'unknown' }, [ghsa], NOW)).toEqual([]);
		expect(checkPackage({ name: 'lodash', version: '4.17.20' }, { status: 'unknown' }, [ghsa], NOW)).toHaveLength(1);
	});

	it('의심 신호와 취약점을 같이 낸다', () => {
		const fresh: RegistryInfo = { status: 'found', versions: ['1.0.0'], latest: '1.0.0', createdAt: new Date('2026-12-01T00:00:00Z'), weeklyDownloads: 3 };
		const advisory = { ...ghsa, package: 'fresh', range: { ...ghsa.range, fixed: '2.0.0' } };
		expect(checkPackage({ name: 'fresh' }, fresh, [advisory], NOW).map((x) => x.verdict)).toEqual(['suspicious', 'vulnerable']);
	});
});
