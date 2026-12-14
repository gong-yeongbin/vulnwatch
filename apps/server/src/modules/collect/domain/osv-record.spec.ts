import { osvFixture } from '../../../../test/fixtures';
import { toVulnerability } from './osv-record';

describe('toVulnerability', () => {
	it('실제 lodash 레코드(GHSA-p6mc-m468-83gw)를 영향 범위·심각도·별칭이 있는 행으로 바꾼다', () => {
		const v = toVulnerability(osvFixture('GHSA-p6mc-m468-83gw'))!;

		expect(v).toMatchObject({
			id: 'GHSA-p6mc-m468-83gw',
			summary: 'Prototype Pollution in lodash',
			severity: 'HIGH',
			malicious: false,
			published: new Date('2020-07-15T19:15:48Z'),
			modified: new Date('2025-08-12T21:56:17.174859Z'),
			withdrawn: null,
			aliases: ['CVE-2020-8203'],
		});
		expect(v.ranges).toContainEqual({ package: 'lodash', introduced: '3.7.0', fixed: '4.17.19', last_affected: null, versions: [] });
		expect(v.ranges).toContainEqual({ package: 'lodash.pick', introduced: '4.0.0', fixed: null, last_affected: '4.4.0', versions: [] });
		// RubyGems 항목(lodash-rails)은 버린다
		expect(v.ranges.map((r) => r.package)).not.toContain('lodash-rails');
		expect(v.ranges).toHaveLength(7);
	});

	it('MAL- 레코드는 악성으로 표시하고 OSV에 적힌 버전 목록을 그대로 둔다', () => {
		const v = toVulnerability(osvFixture('MAL-2023-1'))!;

		expect(v.malicious).toBe(true);
		expect(v.severity).toBeNull();
		expect(v.ranges).toEqual([{ package: '@hyperion-util/cookies', introduced: null, fixed: null, last_affected: null, versions: ['77.77.79'] }]);
	});

	it('MAL- 레코드의 범위는 그대로, 범위·버전이 하나도 없으면 패키지 전체로 본다', () => {
		const mal = { id: 'MAL-2099-9', modified: '2024-01-01T00:00:00Z' };
		const ranged = toVulnerability({ ...mal, affected: [{ package: { name: 'a', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '1.2.2' }] }] }] })!;
		expect(ranged.ranges).toEqual([{ package: 'a', introduced: '1.2.2', fixed: null, last_affected: null, versions: [] }]);

		const bare = toVulnerability({ ...mal, affected: [{ package: { name: 'a', ecosystem: 'npm' } }] })!;
		expect(bare.ranges).toEqual([{ package: 'a', introduced: '0', fixed: null, last_affected: null, versions: [] }]);
	});

	it('필수 필드가 빠졌거나 패키지 이름이 npm 규칙에 맞지 않으면 null', () => {
		expect(toVulnerability(osvFixture('INVALID-missing-modified'))).toBeNull();
		expect(toVulnerability(osvFixture('INVALID-bad-name'))).toBeNull();
		expect(toVulnerability(null)).toBeNull();
		expect(toVulnerability({ id: 'X', modified: 'not a date', affected: [] })).toBeNull();
	});

	const base = { id: 'GHSA-xxxx', modified: '2024-01-01T00:00:00Z' };
	const npm = (name: string, extra: object) => ({ package: { name, ecosystem: 'npm' }, ...extra });

	it('닫히지 않은 introduced는 끝이 열린 범위, introduced 없는 fixed는 무시한다', () => {
		const v = toVulnerability({ ...base, affected: [npm('a', { ranges: [{ type: 'SEMVER', events: [{ fixed: '0.1.0' }, { introduced: '1.0.0' }, { fixed: '1.2.0' }, { introduced: '2.0.0' }] }] })] })!;

		expect(v.ranges).toEqual([
			{ package: 'a', introduced: '1.0.0', fixed: '1.2.0', last_affected: null, versions: [] },
			{ package: 'a', introduced: '2.0.0', fixed: null, last_affected: null, versions: [] },
		]);
	});

	it('범위가 없으면 버전 목록을 쓰고, 둘 다 없는 항목만 있으면 null', () => {
		const withVersions = toVulnerability({ ...base, affected: [npm('a', { versions: ['1.0.0', '1.0.1'] })] })!;
		expect(withVersions.ranges).toEqual([{ package: 'a', introduced: null, fixed: null, last_affected: null, versions: ['1.0.0', '1.0.1'] }]);

		expect(toVulnerability({ ...base, affected: [npm('a', { ranges: [{ type: 'GIT', events: [{ introduced: '0' }] }] })] })).toBeNull();
		expect(toVulnerability({ ...base, affected: [npm('a', {})] })).toBeNull();
	});

	it('SEMVER 범위가 없으면 ECOSYSTEM 범위를 쓰고, 숫자만인 버전은 semver로 맞춘다(npm 버전은 semver다)', () => {
		const eco = (events: object[]) => ({ ranges: [{ type: 'ECOSYSTEM', events }] });
		const v = toVulnerability({
			...base,
			affected: [
				// 실제 레코드 형태: GHSA-4w6r-5c2j-qf5f(nocodb), GHSA-3h52-269p-cp9r(next), GHSA-wq4c-wm6x-jw44(node-inspector)
				npm('nocodb', eco([{ introduced: '0' }, { fixed: '2026.04.1' }])),
				npm('next', eco([{ introduced: '13.0' }, { fixed: '14.2.30' }])),
				npm('node-inspector', eco([{ introduced: '6.0' }])),
				npm('qooxdoo', eco([{ introduced: '0' }, { last_affected: '1.3' }])),
				npm('odd', eco([{ introduced: '1.0.0-beta.1' }, { fixed: 'v2' }])),
			],
		})!;

		expect(v.ranges).toEqual([
			{ package: 'nocodb', introduced: '0', fixed: '2026.4.1', last_affected: null, versions: [] },
			{ package: 'next', introduced: '13.0.0', fixed: '14.2.30', last_affected: null, versions: [] },
			{ package: 'node-inspector', introduced: '6.0.0', fixed: null, last_affected: null, versions: [] },
			{ package: 'qooxdoo', introduced: '0', fixed: null, last_affected: '1.3.0', versions: [] },
			// 숫자만이 아닌 값은 손대지 않는다(semver면 그대로 비교되고, 아니면 검사에서 "들지 않음")
			{ package: 'odd', introduced: '1.0.0-beta.1', fixed: 'v2', last_affected: null, versions: [] },
		]);
	});

	it('SEMVER와 ECOSYSTEM 범위가 같이 있으면 SEMVER만 쓴다(같은 범위가 두 번 들어가지 않게)', () => {
		const v = toVulnerability({
			...base,
			affected: [
				npm('a', {
					ranges: [
						{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '9.0' }] },
						{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.2.0' }] },
					],
				}),
			],
		})!;

		expect(v.ranges).toEqual([{ package: 'a', introduced: '0', fixed: '1.2.0', last_affected: null, versions: [] }]);
	});

	it('예전 패키지의 대문자 이름도 적재한다(GHSA-w5m8-5v9m-xhx5 Haraka 형태)', () => {
		const v = toVulnerability({ ...base, affected: [npm('Haraka', { ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '3.1.2' }] }] })] })!;

		expect(v.ranges.map((r) => r.package)).toEqual(['Haraka']);
	});

	it('이름이 틀린 패키지만 빼고 나머지는 남긴다. 별칭은 CVE·GHSA만 중복 없이', () => {
		const v = toVulnerability({
			...base,
			withdrawn: '2024-02-01T00:00:00Z',
			aliases: ['CVE-2024-1', 'PYSEC-1', 'CVE-2024-1', 'GHSA-aaaa'],
			affected: [npm('Bad Name', { versions: ['1.0.0'] }), npm('good', { versions: ['1.0.0'] })],
		})!;

		expect(v.ranges.map((r) => r.package)).toEqual(['good']);
		expect(v.aliases).toEqual(['CVE-2024-1', 'GHSA-aaaa']);
		expect(v.withdrawn).toEqual(new Date('2024-02-01T00:00:00Z'));
		expect(v.published).toBeNull();
	});
});
