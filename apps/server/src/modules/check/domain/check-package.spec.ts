import { type Advisory, checkPackage } from './check-package';

const ghsa: Advisory = { id: 'GHSA-1', package: 'lodash', malicious: false, known_exploited: false, severity: 'HIGH', range: { introduced: '0', fixed: '4.17.21', last_affected: null, versions: [] } };

describe('checkPackage', () => {
	it('영향 범위에 들면 취약(수정 버전 포함), 패치 버전이면 결과 없음', () => {
		expect(checkPackage({ name: 'lodash', version: '4.17.20' }, [ghsa])).toEqual([
			{ verdict: 'vulnerable', package: 'lodash', version: '4.17.20', id: 'GHSA-1', severity: 'HIGH', fixed: '4.17.21', known_exploited: false },
		]);
		expect(checkPackage({ name: 'lodash', version: '4.17.21' }, [ghsa])).toEqual([]);
	});

	it('버전이 없거나 범위·잘못된 값이면 취약점은 보지 않는다', () => {
		for (const version of [undefined, '', '^4.17.0', 'latest']) expect(checkPackage({ name: 'lodash', version }, [ghsa])).toEqual([]);
	});

	it('같은 취약점의 여러 범위가 걸려도 한 번만 낸다', () => {
		const twoRanges = [ghsa, { ...ghsa, range: { ...ghsa.range, introduced: '4.0.0' } }];
		expect(checkPackage({ name: 'lodash', version: '4.17.20' }, twoRanges)).toHaveLength(1);
	});

	it('특정 버전만 감염된 악성 신고는 그 버전일 때만 악성, 버전을 모르면 내지 않는다', () => {
		const infected: Advisory = { id: 'MAL-2', package: 'chalk', malicious: true, known_exploited: false, severity: null, range: { introduced: null, fixed: null, last_affected: null, versions: ['5.6.1'] } };
		const later: Advisory = { ...infected, id: 'MAL-3', range: { introduced: '9.0.0', fixed: null, last_affected: null, versions: [] } };
		expect(checkPackage({ name: 'chalk', version: '5.6.1' }, [infected, later])).toEqual([
			{ verdict: 'malicious', package: 'chalk', version: '5.6.1', id: 'MAL-2', severity: null, fixed: null, known_exploited: false },
		]);
		expect(checkPackage({ name: 'chalk', version: '5.6.2' }, [infected, later])).toEqual([]);
		for (const version of [undefined, '^5.0.0']) expect(checkPackage({ name: 'chalk', version }, [infected, later])).toEqual([]);
		// 악성 신고는 취약으로 내지 않는다
		expect(checkPackage({ name: 'chalk', version: '9.1.0' }, [later, { ...ghsa, package: 'chalk', id: 'GHSA-2', range: { ...ghsa.range, fixed: null } }])).toEqual([
			{ verdict: 'malicious', package: 'chalk', version: '9.1.0', id: 'MAL-3', severity: null, fixed: null, known_exploited: false },
		]);
	});

	it('모든 버전을 덮는 악성 신고는 버전과 상관없이 악성만 낸다(버전이 없어도)', () => {
		const mal: Advisory = { id: 'MAL-1', package: 'evil', malicious: true, known_exploited: false, severity: null, range: { introduced: '0', fixed: null, last_affected: null, versions: [] } };
		expect(checkPackage({ name: 'evil' }, [mal, mal, { ...ghsa, package: 'evil' }])).toEqual([
			{ verdict: 'malicious', package: 'evil', version: null, id: 'MAL-1', severity: null, fixed: null, known_exploited: false },
		]);
		expect(checkPackage({ name: 'evil', version: '1.0.0' }, [mal])).toEqual([{ verdict: 'malicious', package: 'evil', version: '1.0.0', id: 'MAL-1', severity: null, fixed: null, known_exploited: false }]);
	});

	it('취약은 Advisory의 known_exploited를 잇고, 악성은 KEV에 있어도 항상 false (T19)', () => {
		const exploited: Advisory = { ...ghsa, known_exploited: true };
		expect(checkPackage({ name: 'lodash', version: '4.17.20' }, [exploited])).toEqual([
			{ verdict: 'vulnerable', package: 'lodash', version: '4.17.20', id: 'GHSA-1', severity: 'HIGH', fixed: '4.17.21', known_exploited: true },
		]);
		expect(checkPackage({ name: 'lodash', version: '4.17.20' }, [ghsa])[0]?.known_exploited).toBe(false);

		const mal: Advisory = { id: 'MAL-1', package: 'evil', malicious: true, known_exploited: true, severity: null, range: { introduced: '0', fixed: null, last_affected: null, versions: [] } };
		expect(checkPackage({ name: 'evil', version: '1.0.0' }, [mal])).toEqual([
			{ verdict: 'malicious', package: 'evil', version: '1.0.0', id: 'MAL-1', severity: null, fixed: null, known_exploited: false },
		]);
	});
});
