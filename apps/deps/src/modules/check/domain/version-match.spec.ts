import { type AffectedRange, isAffected, resolveVersion } from './version-match';

const range = (r: Partial<AffectedRange>): AffectedRange => ({ introduced: null, fixed: null, last_affected: null, versions: [], ...r });

describe('isAffected', () => {
	it('취약 버전은 잡히고 패치 버전은 통과한다 (T34)', () => {
		const lodash = range({ introduced: '0', fixed: '4.17.21' });
		expect(isAffected('4.17.20', lodash)).toBe(true);
		expect(isAffected('4.17.21', lodash)).toBe(false);
	});

	it('introduced 포함, fixed 제외, last_affected 포함 (T35)', () => {
		expect(isAffected('1.2.0', range({ introduced: '1.2.0', fixed: '1.5.0' }))).toBe(true);
		expect(isAffected('1.1.9', range({ introduced: '1.2.0', fixed: '1.5.0' }))).toBe(false);
		expect(isAffected('1.5.0', range({ introduced: '1.2.0', fixed: '1.5.0' }))).toBe(false);
		expect(isAffected('2.0.0', range({ introduced: '1.0.0', last_affected: '2.0.0' }))).toBe(true);
		expect(isAffected('2.0.1', range({ introduced: '1.0.0', last_affected: '2.0.0' }))).toBe(false);
		// 끝이 열린 범위
		expect(isAffected('99.0.0', range({ introduced: '1.0.0' }))).toBe(true);
	});

	it('프리릴리스는 semver 순서대로 비교한다 (T35)', () => {
		expect(isAffected('4.17.21-beta.1', range({ introduced: '0', fixed: '4.17.21' }))).toBe(true);
		expect(isAffected('1.2.0-rc.1', range({ introduced: '1.2.0', fixed: '1.5.0' }))).toBe(false);
	});

	it('명시 버전 목록이 있으면 목록에 있는 버전만 취약 (T35)', () => {
		const listed = range({ versions: ['1.0.0', '1.0.1'] });
		expect(isAffected('1.0.1', listed)).toBe(true);
		expect(isAffected('1.0.2', listed)).toBe(false);
	});

	it('semver가 아닌 버전과 범위 값은 오류 없이 결과 없음 (T35)', () => {
		expect(isAffected('latest', range({ introduced: '0' }))).toBe(false);
		expect(isAffected('not-a-version', range({ introduced: '0', fixed: '1.0.0' }))).toBe(false);
		expect(isAffected('1.0.0', range({ introduced: 'garbage' }))).toBe(false);
		expect(isAffected('1.0.0', range({ introduced: '0', fixed: 'garbage' }))).toBe(false);
		expect(isAffected('1.0.0', range({ introduced: '0', last_affected: 'garbage' }))).toBe(false);
		expect(isAffected('1.0.0', range({}))).toBe(false);
	});
});

describe('resolveVersion', () => {
	const registry = { versions: ['4.17.19', '4.17.20', '4.17.21', '5.0.0-beta.1'], latest: '4.17.21' };

	it('정확한 버전은 그대로, 없으면 latest, 범위면 맞는 최신', () => {
		expect(resolveVersion('4.17.20', null)).toBe('4.17.20');
		expect(resolveVersion(undefined, registry)).toBe('4.17.21');
		expect(resolveVersion('', registry)).toBe('4.17.21');
		expect(resolveVersion('~4.17.19', registry)).toBe('4.17.21');
		expect(resolveVersion('<4.17.21', registry)).toBe('4.17.20');
	});

	it('정할 수 없으면 null', () => {
		expect(resolveVersion(undefined, null)).toBeNull();
		expect(resolveVersion(undefined, { versions: [], latest: null })).toBeNull();
		expect(resolveVersion('^4.17.0', null)).toBeNull();
		expect(resolveVersion('^9.0.0', registry)).toBeNull();
		expect(resolveVersion('next', registry)).toBeNull();
	});
});
