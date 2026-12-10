import type { RegistryInfo } from '@/modules/registry/domain/registry-info';
import type { PackageRegistry } from '@/modules/registry/ports/package-registry';
import { CheckService, REGISTRY_CONCURRENCY } from './check.service';
import type { Advisory } from './domain/check-package';
import type { AdvisoryReader } from './ports/advisory.reader';

const NOW = new Date('2026-12-10T00:00:00Z');
const found: RegistryInfo = { status: 'found', versions: ['1.0.0'], latest: '1.0.0', createdAt: new Date('2020-01-01T00:00:00Z'), weeklyDownloads: 1_000_000 };
const advisory = (id: string, pkg: string, malicious = false): Advisory => ({
	id,
	package: pkg,
	malicious,
	severity: 'HIGH',
	epss: null,
	range: { introduced: '0', fixed: '2.0.0', last_affected: null, versions: [] },
});

function setup(registryOf: (name: string) => RegistryInfo, advisories: Advisory[]) {
	let inFlight = 0;
	let maxInFlight = 0;
	const registry = {
		lookup: vi.fn(async (name: string) => {
			maxInFlight = Math.max(maxInFlight, ++inFlight);
			await new Promise((resolve) => setTimeout(resolve, 1));
			inFlight--;
			return registryOf(name);
		}),
	} satisfies PackageRegistry;
	const reader = { findByPackages: vi.fn((names: string[]) => Promise.resolve(advisories.filter((a) => names.includes(a.package)))) } satisfies AdvisoryReader;
	return { service: new CheckService(reader, registry), registry, reader, maxInFlight: () => maxInFlight };
}

describe('CheckService', () => {
	it('잘못된 이름은 버리고, 같은 요청은 한 번만 보고, 결과를 정렬한다', async () => {
		const { service, registry, reader } = setup((name) => (name === 'ghost' ? { status: 'missing' } : found), [advisory('GHSA-a', 'a'), advisory('MAL-1', 'evil', true)]);

		const results = await service.check(
			[{ name: 'a', version: '1.0.0' }, { name: 'a', version: '1.0.0' }, { name: 'Bad Name' }, { name: '../x' }, { name: 'ghost' }, { name: 'evil' }],
			NOW,
		);

		expect(results.map((r) => `${r.verdict}:${r.package}`)).toEqual(['malicious:evil', 'not_found:ghost', 'vulnerable:a']);
		expect(registry.lookup.mock.calls.map(([name]) => name).sort()).toEqual(['a', 'evil', 'ghost']);
		expect(reader.findByPackages).toHaveBeenCalledWith(['a', 'ghost', 'evil']);
	});

	it('registry는 동시에 10개까지만 조회한다', async () => {
		const { service, registry, maxInFlight } = setup(() => found, []);
		const packages = Array.from({ length: 35 }, (_, i) => ({ name: `pkg-${i}` }));

		expect(await service.check(packages)).toEqual([]);
		expect(registry.lookup).toHaveBeenCalledTimes(35);
		expect(maxInFlight()).toBe(REGISTRY_CONCURRENCY);
	});

	it('패키지가 없으면 빈 결과', async () => {
		const { service, registry } = setup(() => found, []);
		expect(await service.check([])).toEqual([]);
		expect(registry.lookup).not.toHaveBeenCalled();
	});
});
