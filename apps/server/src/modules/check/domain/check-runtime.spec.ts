import { type RuntimeAdvisory, checkRuntimeEol, checkRuntimeVulnerabilities, isStrictSemver, projectVersionKind, runtimeTargets } from './check-runtime';

const day = (value: string) => new Date(`${value}T00:00:00Z`);

describe('isStrictSemver (T16)', () => {
	it.each(['24.1.0', '0.10.48'])('%j는 정식 semver', (version) => expect(isStrictSemver(version)).toBe(true));

	it.each(['v24.1.0', '24.1.0-nightly20261201abc', '24.1.0+build', '24.1', '24', ' 24.1.0', '24.1.0 ', '024.1.0', '', '24.x'])('%j는 아니다', (version) => {
		expect(isStrictSemver(version)).toBe(false);
	});
});

describe('projectVersionKind (T17)', () => {
	it('정확한 버전과 메이저만을 구분한다', () => {
		expect(projectVersionKind('22.11.0')).toBe('exact');
		expect(projectVersionKind('18')).toBe('major');
		expect(projectVersionKind('0')).toBe('major');
	});

	it.each(['v18', '18.x', '018', '22.11', 'v22.11.0', 'lts/*', 'node', '', ' 18', '22.11.0-rc.1'])('%j는 형식이 아니다', (version) => {
		expect(projectVersionKind(version)).toBeNull();
	});
});

describe('checkRuntimeVulnerabilities (T18, T19)', () => {
	const a: RuntimeAdvisory = {
		id: '10',
		cves: ['CVE-2026-1111', 'CVE-2026-2222'],
		vulnerable: '22.x || 24.x',
		patched: '^22.23.4 || ^24.22.1',
		severity: 'high',
		known_exploited: true,
	};
	const b: RuntimeAdvisory = { id: '11', cves: ['CVE-2026-3333'], vulnerable: '24.x', patched: '^22.1.0', severity: 'medium', known_exploited: false };
	const runtime = { version: '24.1.0', exact: true, source: 'runtime' as const };

	it('범위에 드는 항목마다 한 건. id·severity·fixed·known_exploited·source', () => {
		expect(checkRuntimeVulnerabilities(runtime, [a, b])).toEqual([
			{ verdict: 'runtime-vulnerable', package: 'node', version: '24.1.0', id: 'CVE-2026-1111', severity: 'HIGH', fixed: '24.22.1', known_exploited: true, source: 'runtime' },
			{ verdict: 'runtime-vulnerable', package: 'node', version: '24.1.0', id: 'CVE-2026-3333', severity: 'MODERATE', fixed: null, known_exploited: false, source: 'runtime' },
		]);
	});

	it.each([
		['critical', 'CRITICAL'],
		['low', 'LOW'],
		['unknown', null],
		['weird', null],
	])('severity %j → %j', (severity, expected) => {
		expect(checkRuntimeVulnerabilities(runtime, [{ ...a, severity }])[0]?.severity).toBe(expected);
	});

	it('source는 대상의 출처를 그대로 쓴다', () => {
		const [finding] = checkRuntimeVulnerabilities({ ...runtime, source: '.nvmrc' }, [a]);
		expect(finding).toMatchObject({ id: 'CVE-2026-1111', source: '.nvmrc' });
	});

	it('범위 밖이면 결과가 없다. 메이저만 있는 대상은 취약 판정을 하지 않는다', () => {
		expect(checkRuntimeVulnerabilities({ ...runtime, version: '20.0.0' }, [a, b])).toEqual([]);
		expect(checkRuntimeVulnerabilities({ version: '24', exact: false, source: '.nvmrc' }, [a, b])).toEqual([]);
	});

	// 피드는 vulnerable을 메이저 전체(24.x)로 적고 수정된 버전은 patched에 따로 둔다
	it.each([
		['24.22.0', 1],
		['24.22.1', 0],
		['24.23.0', 0],
		['22.23.3', 1],
		['22.23.4', 0],
	])('patched 범위에 드는 버전은 취약이 아니다: %s → %i건', (version, count) => {
		expect(checkRuntimeVulnerabilities({ ...runtime, version }, [a])).toHaveLength(count);
	});

	it('CVE가 없으면 id는 NSWG-COR-<번호>', () => {
		const [finding] = checkRuntimeVulnerabilities(runtime, [{ id: '150', cves: [], vulnerable: '24.x', patched: null, severity: 'low', known_exploited: false }]);
		expect(finding).toMatchObject({ id: 'NSWG-COR-150', known_exploited: false, fixed: null });
	});

	it('patched가 읽을 수 없는 범위면 fixed는 null', () => {
		expect(checkRuntimeVulnerabilities(runtime, [{ ...a, patched: 'not a range' }])[0]?.fixed).toBeNull();
	});
});

describe('checkRuntimeEol (T20)', () => {
	const ends: Record<string, Date> = { v18: day('2025-04-30'), v24: day('2028-04-30'), v20: day('2026-12-21') };
	const endOf = (version: string) => ends[`v${version.split('.')[0]}`] ?? null;
	const now = new Date('2026-12-21T15:30:00Z'); // 서울 2026-12-22 00:30
	const eol = (version: string, source: 'runtime' | '.nvmrc' | 'engines', at = now) => checkRuntimeEol({ version, exact: version.includes('.'), source }, endOf(version), at);

	it('지원 종료일이 오늘(서울)보다 앞이면 한 건', () => {
		expect(eol('18.20.0', 'runtime')).toEqual([
			{ verdict: 'runtime-eol', package: 'node', version: '18.20.0', id: null, severity: null, fixed: null, known_exploited: false, source: 'runtime' },
		]);
		expect(eol('18', '.nvmrc')).toEqual([
			{ verdict: 'runtime-eol', package: 'node', version: '18', id: null, severity: null, fixed: null, known_exploited: false, source: '.nvmrc' },
		]);
	});

	it('지원 중이거나 일정에 없는 메이저면 결과가 없다', () => {
		expect(eol('24.1.0', 'runtime')).toEqual([]);
		expect(eol('24', 'engines')).toEqual([]);
		expect(eol('16.0.0', 'runtime')).toEqual([]);
	});

	it('서울 날짜로 본다: end와 같은 날은 아직 지원 중이다', () => {
		expect(eol('20.1.0', 'runtime')).toHaveLength(1);
		expect(eol('20.1.0', 'runtime', new Date('2026-12-21T14:59:59Z'))).toEqual([]);
	});
});

describe('runtimeTargets (T22)', () => {
	it.each([
		['(a) 같은 정확한 버전이면 runtime 하나', { node: '24.1.0', project: { version: '24.1.0', source: 'volta' as const } }, [{ version: '24.1.0', exact: true, source: 'runtime' }]],
		[
			'(b) 메이저만 같으면 각각',
			{ node: '24.1.0', project: { version: '24', source: '.nvmrc' as const } },
			[
				{ version: '24.1.0', exact: true, source: 'runtime' },
				{ version: '24', exact: false, source: '.nvmrc' },
			],
		],
		[
			'(c) 다른 버전이면 각각',
			{ node: '24.1.0', project: { version: '18.0.0', source: '.node-version' as const } },
			[
				{ version: '24.1.0', exact: true, source: 'runtime' },
				{ version: '18.0.0', exact: true, source: '.node-version' },
			],
		],
		['(d) node가 형식이 아니면 project만', { node: 'v24.1.0', project: { version: '24.1.0', source: '.nvmrc' as const } }, [{ version: '24.1.0', exact: true, source: '.nvmrc' }]],
		['(e) project 메이저만', { project: { version: '18', source: 'engines' as const } }, [{ version: '18', exact: false, source: 'engines' }]],
		['(f) project가 형식이 아니면 node만', { node: '24.1.0', project: { version: 'lts/*', source: '.nvmrc' as const } }, [{ version: '24.1.0', exact: true, source: 'runtime' }]],
		['(g) 둘 다 없음', {}, []],
	])('%s', (_, runtime, expected) => {
		expect(runtimeTargets(runtime)).toEqual(expected);
	});

	it('runtime이 없으면 빈 배열', () => {
		expect(runtimeTargets(undefined)).toEqual([]);
	});
});
