import type { Advisory } from '@/modules/check/domain/check-package';
import { suggestFix } from './suggest-fix';

const range = (r: Partial<Advisory['range']>, extra: Partial<Advisory> = {}): Advisory => ({
	id: 'GHSA-unit-0001',
	package: 'pkg',
	malicious: false,
	severity: null,
	epss: null,
	range: { introduced: null, fixed: null, last_affected: null, versions: [], ...r },
	...extra,
});
const KEYS = ['status', 'package', 'current', 'suggested', 'major_change', 'vulnerabilities', 'message'];

describe('suggestFix (T112 단위)', () => {
	it('(1) 같은 메이저의 가장 낮은 안전한 버전', () => {
		const fix = suggestFix('lodash', '4.17.20', ['4.17.19', '4.17.20', '4.17.21', '4.17.22', '5.0.0'], [range({ introduced: '0', fixed: '4.17.21' })]);
		expect(Object.keys(fix)).toEqual(KEYS);
		expect(fix).toEqual({
			status: 'upgrade',
			package: 'lodash',
			current: '4.17.20',
			suggested: '4.17.21',
			major_change: false,
			vulnerabilities: ['GHSA-unit-0001'],
			message: '4.17.21로 올리세요',
		});
	});

	it('(2) 같은 메이저에 없으면 전체에서. versions 행에 걸린 버전과 prerelease는 뺀다', () => {
		const fix = suggestFix('pkg', '1.0.0', ['1.0.0', '1.1.0', '1.2.0-beta.1', '2.0.0', '2.1.0'], [
			range({ introduced: '0', fixed: '2.0.0' }),
			range({ versions: ['2.0.0'] }, { id: 'GHSA-unit-0002' }),
		]);
		expect(fix).toMatchObject({ status: 'upgrade', suggested: '2.1.0', major_change: true, vulnerabilities: ['GHSA-unit-0001'], message: '2.1.0로 올리세요 (메이저 변경)' });
	});

	it('(3) 모든 버전이 범위 안이면 no_safe_version', () => {
		const fix = suggestFix('pkg', '1.0.0', ['1.0.0', '1.1.0', '2.0.0'], [range({ introduced: '0' })]);
		expect(fix).toMatchObject({ status: 'no_safe_version', suggested: null, major_change: false, vulnerabilities: ['GHSA-unit-0001'], message: '안전한 버전 없음' });
	});

	it('(4) 악성 항목이 있으면 현재 버전이 안 걸려도 remove', () => {
		const fix = suggestFix('pkg', '1.0.0', [], [range({ versions: ['9.9.9'] }, { id: 'MAL-unit-1', malicious: true })]);
		expect(Object.keys(fix)).toEqual(KEYS);
		expect(fix).toMatchObject({ status: 'remove', suggested: null, major_change: false, vulnerabilities: ['MAL-unit-1'], message: '제거 권장' });
	});

	it('(5) 현재 버전이 어떤 범위에도 안 걸리면 already_safe', () => {
		const fix = suggestFix('pkg', '1.0.0', ['1.0.0', '2.0.0'], [range({ introduced: '2.0.0' })]);
		expect(fix).toMatchObject({ status: 'already_safe', suggested: null, vulnerabilities: [], message: '이미 안전함' });
	});

	it('(6) 같은 메이저 안에서 prerelease를 건너뛰고 정식 버전', () => {
		const fix = suggestFix('pkg', '1.0.0', ['1.0.0', '1.0.1-rc.1', '1.0.2', '2.0.0'], [range({ introduced: '0', fixed: '1.0.1' })]);
		expect(fix).toMatchObject({ status: 'upgrade', suggested: '1.0.2', major_change: false, vulnerabilities: ['GHSA-unit-0001'], message: '1.0.2로 올리세요' });
	});

	it('(7)(8) 0.x는 0.minor가 메이저', () => {
		const versions = ['0.3.1', '0.3.2', '0.4.0'];
		expect(suggestFix('pkg', '0.3.1', versions, [range({ introduced: '0', fixed: '0.3.2' })])).toMatchObject({ suggested: '0.3.2', major_change: false, message: '0.3.2로 올리세요' });
		expect(suggestFix('pkg', '0.3.1', versions, [range({ introduced: '0', fixed: '0.4.0' })])).toMatchObject({
			suggested: '0.4.0',
			major_change: true,
			message: '0.4.0로 올리세요 (메이저 변경)',
		});
	});

	it('(9) 현재 버전이 registry 목록에 없어도 계산한다', () => {
		const fix = suggestFix('lodash', '4.17.18', ['4.17.19', '4.17.20', '4.17.21', '4.17.22', '5.0.0'], [range({ introduced: '0', fixed: '4.17.21' })]);
		expect(fix).toMatchObject({ status: 'upgrade', suggested: '4.17.21', message: '4.17.21로 올리세요' });
	});

	it('같은 ID의 범위가 여러 행이면 ID는 한 번', () => {
		const fix = suggestFix('pkg', '1.0.0', [], [range({ introduced: '0' }), range({ versions: ['1.0.0'] })]);
		expect(fix.vulnerabilities).toEqual(['GHSA-unit-0001']);
	});
});

