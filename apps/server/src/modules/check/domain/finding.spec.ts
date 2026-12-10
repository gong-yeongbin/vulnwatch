import { type Finding, sortFindings } from './finding';

const f = (id: string | null, over: Partial<Finding>): Finding => ({ verdict: 'vulnerable', package: 'p', version: '1.0.0', id, severity: null, fixed: null, epss: null, ...over });

describe('sortFindings', () => {
	it('악성 → EPSS 0.9 → EPSS 0.1 → CRITICAL → LOW → 정보 없음 (T36)', () => {
		const input = [
			f('none', {}),
			f('low', { severity: 'LOW' }),
			f('epss-low', { epss: 0.1, severity: 'CRITICAL' }),
			f('critical', { severity: 'CRITICAL' }),
			f('mal', { verdict: 'malicious' }),
			f('epss-high', { epss: 0.9 }),
		];

		expect(sortFindings(input).map((x) => x.id)).toEqual(['mal', 'epss-high', 'epss-low', 'critical', 'low', 'none']);
		// 원본은 바꾸지 않는다
		expect(input[0]?.id).toBe('none');
	});

	it('악성 → 존재하지 않음 → 의심 → 취약. 같은 조건이면 패키지·id 순', () => {
		const input = [
			f('v', { epss: 0.99 }),
			f(null, { verdict: 'suspicious', package: 'b' }),
			f(null, { verdict: 'not_found', package: 'a' }),
			f('m', { verdict: 'malicious' }),
			f('b-same', { severity: 'HIGH', package: 'b' }),
			f('a-same', { severity: 'HIGH', package: 'a' }),
			f('unknown-severity', { severity: 'WEIRD' }),
			f('same-epss-b', { epss: 0.5, package: 'b' }),
			f('same-epss-a', { epss: 0.5, package: 'a' }),
		];

		expect(sortFindings(input).map((x) => `${x.verdict}:${x.id}`)).toEqual([
			'malicious:m',
			'not_found:null',
			'suspicious:null',
			'vulnerable:v',
			'vulnerable:same-epss-a',
			'vulnerable:same-epss-b',
			'vulnerable:a-same',
			'vulnerable:b-same',
			'vulnerable:unknown-severity',
		]);
	});
});
