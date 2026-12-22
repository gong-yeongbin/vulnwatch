import { type Finding, sortFindings } from './finding';

const f = (id: string | null, over: Partial<Finding>): Finding => ({ verdict: 'vulnerable', package: 'p', version: '1.0.0', id, severity: null, fixed: null, known_exploited: false, ...over });

describe('sortFindings', () => {
	it('악성 → CRITICAL → HIGH → MODERATE → LOW → 정보 없음 (T36)', () => {
		const input = [
			f('none', {}),
			f('low', { severity: 'LOW' }),
			f('moderate', { severity: 'MODERATE' }),
			f('critical', { severity: 'CRITICAL' }),
			f('mal', { verdict: 'malicious' }),
			f('high', { severity: 'HIGH' }),
		];

		expect(sortFindings(input).map((x) => x.id)).toEqual(['mal', 'critical', 'high', 'moderate', 'low', 'none']);
		// 원본은 바꾸지 않는다
		expect(input[0]?.id).toBe('none');
	});

	it('악성 → 취약. 같은 조건이면 패키지·id 순', () => {
		const input = [
			f('v', { severity: 'CRITICAL' }),
			f('m', { verdict: 'malicious' }),
			f('b-same', { severity: 'HIGH', package: 'b' }),
			f('a-same', { severity: 'HIGH', package: 'a' }),
			f('unknown-severity', { severity: 'WEIRD' }),
		];

		expect(sortFindings(input).map((x) => `${x.verdict}:${x.id}`)).toEqual([
			'malicious:m',
			'vulnerable:v',
			'vulnerable:a-same',
			'vulnerable:b-same',
			'vulnerable:unknown-severity',
		]);
	});

	it('악성 → KEV 취약(심각도 → package·id) → 나머지 취약 (T20)', () => {
		const input = [
			f('none', {}),
			f('ke-low', { severity: 'LOW', known_exploited: true }),
			f('critical', { severity: 'CRITICAL' }),
			f('ke-high', { severity: 'HIGH', known_exploited: true, package: 'b' }),
			f('mal', { verdict: 'malicious' }),
			f('ke-high-a', { severity: 'HIGH', known_exploited: true, package: 'a' }),
		];

		expect(sortFindings(input).map((x) => x.id)).toEqual(['mal', 'ke-high-a', 'ke-high', 'ke-low', 'critical', 'none']);
		expect(input[0]?.id).toBe('none');
	});

	it('런타임 결과도 같은 묶음에 섞이고 EOL은 맨 끝이다. source는 순서에 영향이 없다 (T15)', () => {
		const rt = (id: string, over: Partial<Finding>) => f(id, { package: 'node', verdict: 'runtime-vulnerable', source: 'runtime', ...over });
		const input = [
			f('rt-eol', { package: 'node', verdict: 'runtime-eol', source: 'runtime' }),
			f('npm-low', { severity: 'LOW' }),
			rt('rt-null', {}),
			f('pj-eol', { package: 'node', verdict: 'runtime-eol', source: '.nvmrc' }),
			f('npm-high', { severity: 'HIGH' }),
			rt('rt-critical', { severity: 'CRITICAL' }),
			f('npm-ke-high', { severity: 'HIGH', known_exploited: true }),
			rt('rt-ke-low', { severity: 'LOW', known_exploited: true }),
			f('mal', { verdict: 'malicious' }),
		];

		const ids = sortFindings(input).map((x) => x.id);
		expect(ids.slice(0, 7)).toEqual(['mal', 'npm-ke-high', 'rt-ke-low', 'rt-critical', 'npm-high', 'npm-low', 'rt-null']);
		expect(ids.slice(7).sort()).toEqual(['pj-eol', 'rt-eol']);
		expect(input[0]?.id).toBe('rt-eol');
	});
});
