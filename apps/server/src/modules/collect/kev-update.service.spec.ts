import { Logger } from '@nestjs/common';
import { KevUpdateService } from './kev-update.service';
import type { KevSource } from './ports/kev.source';
import type { KnownExploitedRepository } from './ports/known-exploited.repository';

const day = (value: string) => new Date(`${value}T00:00:00Z`);
const feedOf = (items: [string, string][]) => ({ vulnerabilities: items.map(([cveID, dateAdded]) => ({ cveID, dateAdded })) });
const cves = (count: number) => Array.from({ length: count }, (_, i) => `CVE-2021-${String(1000 + i)}`);

function setup(current: string[], feed: unknown) {
	const source = { fetchFeed: vi.fn(() => Promise.resolve(feed)) } satisfies KevSource;
	const repository = { cves: vi.fn(() => Promise.resolve(current)), applyChanges: vi.fn(() => Promise.resolve()) } satisfies KnownExploitedRepository;
	return { service: new KevUpdateService(source, repository), repository };
}

describe('KevUpdateService', () => {
	let log: ReturnType<typeof vi.spyOn>;
	beforeEach(() => (log = vi.spyOn(Logger.prototype, 'log').mockImplementation(() => undefined)));
	afterEach(() => vi.restoreAllMocks());

	it('변경분만 반영하고(dateAdded만 바뀐 CVE는 대상이 아니다) 성공 로그를 남긴다', async () => {
		const { service, repository } = setup(
			['CVE-2021-0001', 'CVE-2021-0002', 'CVE-2021-0003'],
			feedOf([
				['CVE-2021-0002', '2021-01-02'],
				['CVE-2021-0003', '2025-05-05'],
				['CVE-2022-0004', '2022-03-04'],
				['CVE-2022-0004', '2022-01-01'],
				['GHSA-xxxx-xxxx-xxxx', '2021-01-01'],
			]),
		);

		expect(await service.update()).toEqual({ added: 1, removed: 1, skipped: 1 });
		expect(repository.applyChanges).toHaveBeenCalledTimes(1);
		expect(repository.applyChanges).toHaveBeenCalledWith([{ cve: 'CVE-2022-0004', dateAdded: day('2022-01-01') }], ['CVE-2021-0001']);
		expect(log).toHaveBeenCalledWith('KEV: 1건 추가, 1건 삭제, 형식 오류로 건너뜀 1건');
	});

	it.each([
		['10 → 8', 10, cves(8).map((cve): [string, string] => [cve, '2021-01-01'])],
		['10 → 0(모두 형식 오류)', 10, [['bad', '2021-01-01'] as [string, string]]],
		[
			'10 → 합친 뒤 8',
			10,
			[...cves(8), cves(8)[0]!, cves(8)[1]!].map((cve): [string, string] => [cve, '2021-01-01']),
		],
	])('크게 줄었거나 비었으면 반영하지 않는다: %s', async (_name, previous, items) => {
		const { service, repository } = setup(cves(previous), feedOf(items));
		const next = new Set(items.map(([cve]) => cve).filter((cve) => cve.startsWith('CVE-'))).size;

		await expect(service.update()).rejects.toThrow(`KEV 목록을 반영하지 않는다: 기존 ${previous}건 → 새 ${next}건`);
		expect(repository.applyChanges).not.toHaveBeenCalled();
	});

	it.each([
		['10 → 9', 10, 9],
		['0 → 1', 0, 1],
	])('줄어든 정도가 기준 안이면 반영한다: %s', async (_name, previous, next) => {
		const { service, repository } = setup(cves(previous), feedOf(cves(next).map((cve): [string, string] => [cve, '2021-01-01'])));

		await service.update();
		expect(repository.applyChanges).toHaveBeenCalledTimes(1);
	});

	it('바뀐 것이 없으면 빈 변경분으로 끝나고 0건 로그를 남긴다', async () => {
		const { service, repository } = setup(['CVE-2021-0001', 'CVE-2021-0002'], feedOf([['CVE-2021-0001', '2021-01-01'], ['CVE-2021-0002', '2021-01-02']]));

		expect(await service.update()).toEqual({ added: 0, removed: 0, skipped: 0 });
		expect(repository.applyChanges).toHaveBeenCalledWith([], []);
		expect(log).toHaveBeenCalledWith('KEV: 0건 추가, 0건 삭제, 형식 오류로 건너뜀 0건');
	});

	it('피드 형식이 틀리면 예외이고 저장소를 건드리지 않는다', async () => {
		const { service, repository } = setup(['CVE-2021-0001'], { vulnerabilities: 'x' });

		await expect(service.update()).rejects.toThrow('KEV 피드 형식이 틀렸다');
		expect(repository.applyChanges).not.toHaveBeenCalled();
	});
});
