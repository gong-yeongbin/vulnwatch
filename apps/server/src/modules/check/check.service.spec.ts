import { CheckService } from './check.service';
import type { Advisory } from './domain/check-package';
import type { AdvisoryReader } from './ports/advisory.reader';

const advisory = (id: string, pkg: string, malicious = false, known_exploited = false): Advisory => ({
	id,
	package: pkg,
	malicious,
	known_exploited,
	severity: 'HIGH',
	range: { introduced: '0', fixed: malicious ? null : '2.0.0', last_affected: null, versions: [] },
});

function setup(advisories: Advisory[]) {
	const reader = { findByPackages: vi.fn((names: string[]) => Promise.resolve(advisories.filter((a) => names.includes(a.package)))) } satisfies AdvisoryReader;
	return { service: new CheckService(reader), reader };
}

describe('CheckService', () => {
	it('잘못된 이름은 버리고, 같은 요청은 한 번만 보고, 결과를 정렬한다', async () => {
		const { service, reader } = setup([advisory('GHSA-a', 'a'), advisory('MAL-1', 'evil', true), advisory('GHSA-k', 'k', false, true)]);

		const results = await service.check([{ name: 'a', version: '1.0.0' }, { name: 'a', version: '1.0.0' }, { name: 'Bad Name' }, { name: '../x' }, { name: 'ghost' }, { name: 'evil' }, { name: 'k', version: '1.0.0' }]);

		expect(results.map((r) => `${r.verdict}:${r.package}:${String(r.known_exploited)}`)).toEqual(['malicious:evil:false', 'vulnerable:k:true', 'vulnerable:a:false']);
		expect(reader.findByPackages).toHaveBeenCalledWith(['a', 'ghost', 'evil', 'k']);
	});

	it('패키지가 없으면 빈 결과', async () => {
		const { service } = setup([]);
		expect(await service.check([])).toEqual([]);
	});
});
