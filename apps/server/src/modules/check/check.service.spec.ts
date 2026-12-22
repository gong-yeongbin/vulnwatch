import { CheckService } from './check.service';
import type { Advisory } from './domain/check-package';
import type { RuntimeAdvisory } from './domain/check-runtime';
import type { AdvisoryReader } from './ports/advisory.reader';
import type { RuntimeAdvisoryReader } from './ports/runtime-advisory.reader';

const advisory = (id: string, pkg: string, malicious = false, known_exploited = false): Advisory => ({
	id,
	package: pkg,
	malicious,
	known_exploited,
	severity: 'HIGH',
	range: { introduced: '0', fixed: malicious ? null : '2.0.0', last_affected: null, versions: [] },
});

const day = (value: string) => new Date(`${value}T00:00:00Z`);
const NODE_A: RuntimeAdvisory = { id: '1', cves: ['CVE-2099-7001'], vulnerable: '18.x || 24.x', patched: '^24.22.1', severity: 'high', known_exploited: true };
const ENDS: Record<string, Date> = { v18: day('2000-01-01'), v24: day('2999-12-31') };
const NOW = new Date('2026-12-22T00:00:00Z');

function setup(advisories: Advisory[], runtime: RuntimeAdvisory[] = []) {
	const reader = { findByPackages: vi.fn((names: string[]) => Promise.resolve(advisories.filter((a) => names.includes(a.package)))) } satisfies AdvisoryReader;
	const runtimeReader = {
		findAll: vi.fn(() => Promise.resolve(runtime)),
		findReleaseEnd: vi.fn((major: string) => Promise.resolve(ENDS[major] ?? null)),
	} satisfies RuntimeAdvisoryReader;
	return { service: new CheckService(reader, runtimeReader), reader, runtimeReader };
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

	describe('런타임 (T23)', () => {
		const lodash = advisory('GHSA-l', 'lodash');
		const packages = [{ name: 'lodash', version: '1.0.0' }];
		const run = (runtime?: Parameters<CheckService['check']>[1]) => {
			const { service, runtimeReader } = setup([lodash], [NODE_A]);
			return { results: service.check(packages, runtime, NOW), runtimeReader };
		};
		const summary = async (runtime?: Parameters<CheckService['check']>[1]) =>
			(await run(runtime).results).map((r) => [r.verdict, `${r.package}@${r.version}`, r.source ?? '-'].join(' '));

		it('(1) runtime이 없으면 패키지 결과만이고 런타임 리더를 부르지 않는다. 결과에 source 키가 없다', async () => {
			const { results, runtimeReader } = run();
			const found = await results;

			expect(found.map((r) => r.package)).toEqual(['lodash']);
			expect(Object.keys(found[0]!)).not.toContain('source');
			expect(runtimeReader.findAll).not.toHaveBeenCalled();
			expect(runtimeReader.findReleaseEnd).not.toHaveBeenCalled();
		});

		it('(2) node만: 런타임 취약 결과', async () => {
			expect(await summary({ node: '24.1.0' })).toEqual(['runtime-vulnerable node@24.1.0 runtime', 'vulnerable lodash@1.0.0 -']);
		});

		it('(3) project 메이저만: EOL만 보고 취약점 목록을 읽지 않는다', async () => {
			const { results, runtimeReader } = run({ project: { version: '18', source: '.nvmrc' } });

			expect((await results).map((r) => [r.verdict, r.version, r.source ?? '-'].join(' '))).toEqual(['vulnerable 1.0.0 -', 'runtime-eol 18 .nvmrc']);
			expect(runtimeReader.findAll).not.toHaveBeenCalled();
		});

		it('(4) 같은 정확한 버전이면 runtime 결과 하나만', async () => {
			expect(await summary({ node: '24.1.0', project: { version: '24.1.0', source: 'volta' } })).toEqual(await summary({ node: '24.1.0' }));
		});

		it('(5) node가 형식이 아니면 project만 본다', async () => {
			expect(await summary({ node: 'v24.1.0', project: { version: '18.0.0', source: '.node-version' } })).toEqual([
				'runtime-vulnerable node@18.0.0 .node-version',
				'vulnerable lodash@1.0.0 -',
				'runtime-eol node@18.0.0 .node-version',
			]);
		});

		it('(6) project가 형식이 아니면 node만 본다', async () => {
			expect(await summary({ node: '24.1.0', project: { version: 'lts/*', source: '.nvmrc' } })).toEqual(await summary({ node: '24.1.0' }));
		});

		it('(7) EOL이어도 취약 판정이 따로 나오고, 정렬된다', async () => {
			const found = await run({ node: '18.20.0' }).results;

			expect(found.map((r) => [r.verdict, `${r.package}@${r.version}`, r.source ?? '-'].join(' '))).toEqual([
				'runtime-vulnerable node@18.20.0 runtime',
				'vulnerable lodash@1.0.0 -',
				'runtime-eol node@18.20.0 runtime',
			]);
			expect(found[0]).toMatchObject({ id: 'CVE-2099-7001', severity: 'HIGH', fixed: null, known_exploited: true });
		});
	});

	it('런타임만 보내면(packages 빈 배열) 패키지 리더는 빈 이름으로 불리고 오류 없이 런타임 결과만 나온다 (T65)', async () => {
		const { service, reader } = setup([], [NODE_A]);

		const results = await service.check([], { node: '24.1.0' }, NOW);
		expect(reader.findByPackages).toHaveBeenCalledWith([]);
		expect(results.map((r) => r.verdict)).toEqual(['runtime-vulnerable']);
	});

	it('now를 주지 않으면 지금 시각으로 본다', async () => {
		const { service } = setup([], [NODE_A]);
		expect((await service.check([], { node: '18.20.0' })).map((r) => r.verdict)).toEqual(['runtime-vulnerable', 'runtime-eol']);
	});
});
