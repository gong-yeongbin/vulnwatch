import { Logger } from '@nestjs/common';
import { EpssCollectService } from './epss-collect.service';
import type { EpssRepository } from './ports/epss.repository';

const csv = (rows: string[]) => ['#model_version:v2026.06.15,score_date:2026-12-09T12:00:20Z', 'cve,epss,percentile', ...rows].join('\n');

function setup(text: string, existing: number) {
	const repository = { count: () => Promise.resolve(existing), replaceAll: vi.fn(() => Promise.resolve()) } satisfies EpssRepository;
	return { service: new EpssCollectService({ download: () => Promise.resolve(text) }, repository), repository };
}

describe('EpssCollectService', () => {
	beforeEach(() => vi.spyOn(Logger.prototype, 'log').mockImplementation(() => undefined));
	afterEach(() => vi.restoreAllMocks());

	it('형식이 맞으면 전체를 교체한다', async () => {
		const { service, repository } = setup(csv(['CVE-2020-8203,0.5,0.9', 'CVE-1999-0001,0.1,0.2']), 2);

		expect(await service.collect()).toEqual({ replaced: 2 });
		expect(repository.replaceAll).toHaveBeenCalledWith({
			scoreDate: new Date('2026-12-09T12:00:20Z'),
			rows: [
				{ cve: 'CVE-2020-8203', score: 0.5, percentile: 0.9 },
				{ cve: 'CVE-1999-0001', score: 0.1, percentile: 0.2 },
			],
		});
	});

	it('크게 줄었거나 형식이 틀리면 교체하지 않고 예외', async () => {
		const shrunk = setup(csv(['CVE-2020-8203,0.5,0.9']), 2);
		await expect(shrunk.service.collect()).rejects.toThrow('EPSS를 반영하지 않는다: 기존 2건 → 새 1건');
		expect(shrunk.repository.replaceAll).not.toHaveBeenCalled();

		const broken = setup(csv(['CVE-2020-8203,7,0.9']), 0);
		await expect(broken.service.collect()).rejects.toThrow('EPSS 3번째 줄');
		expect(broken.repository.replaceAll).not.toHaveBeenCalled();
	});
});
