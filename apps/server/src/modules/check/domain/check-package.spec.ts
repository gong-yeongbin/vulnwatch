import { type Advisory, checkPackage } from './check-package';

const ghsa: Advisory = { id: 'GHSA-1', package: 'lodash', malicious: false, severity: 'HIGH', range: { introduced: '0', fixed: '4.17.21', last_affected: null, versions: [] } };

describe('checkPackage', () => {
	it('영향 범위에 들면 취약(수정 버전 포함), 패치 버전이면 결과 없음', () => {
		expect(checkPackage({ name: 'lodash', version: '4.17.20' }, [ghsa])).toEqual([
			{ verdict: 'vulnerable', package: 'lodash', version: '4.17.20', id: 'GHSA-1', severity: 'HIGH', fixed: '4.17.21' },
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

	it('악성이면 버전과 상관없이 악성만 낸다(버전이 없어도)', () => {
		const mal: Advisory = { id: 'MAL-1', package: 'evil', malicious: true, severity: null, range: { introduced: '0', fixed: null, last_affected: null, versions: [] } };
		expect(checkPackage({ name: 'evil' }, [mal, mal, { ...ghsa, package: 'evil' }])).toEqual([
			{ verdict: 'malicious', package: 'evil', version: null, id: 'MAL-1', severity: null, fixed: null },
		]);
		expect(checkPackage({ name: 'evil', version: '1.0.0' }, [mal])).toEqual([{ verdict: 'malicious', package: 'evil', version: '1.0.0', id: 'MAL-1', severity: null, fixed: null }]);
	});
});
