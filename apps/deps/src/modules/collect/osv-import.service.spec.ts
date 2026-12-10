import { Logger } from '@nestjs/common';
import { osvFixture } from '../../../test/fixtures';
import type { Vulnerability } from './domain/osv-record';
import { OsvImportService } from './osv-import.service';
import type { OsvDump, OsvSource } from './ports/osv.source';
import type { VulnerabilityRepository } from './ports/vulnerability.repository';

const VALID = [osvFixture('GHSA-p6mc-m468-83gw'), osvFixture('MAL-2023-1')];
const INVALID = [osvFixture('INVALID-bad-name'), undefined];

function setup(records: unknown[], existing: number) {
	const dispose = vi.fn(() => Promise.resolve());
	const dump: OsvDump = {
		async *records() {
			yield* await Promise.resolve(records);
		},
		dispose,
	};
	const source: OsvSource = { downloadDump: () => Promise.resolve(dump), modifiedSince: vi.fn(), fetchRecord: vi.fn() };
	const written: Vulnerability[] = [];
	const repository = {
		count: () => Promise.resolve(existing),
		osvCursor: vi.fn(),
		replaceAll: vi.fn(async (input: AsyncIterable<Vulnerability>) => {
			for await (const v of input) written.push(v);
		}),
		applyChanges: vi.fn(),
	} satisfies VulnerabilityRepository;
	return { service: new OsvImportService(source, repository), dump: { dispose }, repository, written };
}

describe('OsvImportService', () => {
	beforeEach(() => vi.spyOn(Logger.prototype, 'log').mockImplementation(() => undefined));
	afterEach(() => vi.restoreAllMocks());

	it('형식이 맞는 레코드만 바꿔 전부 교체하고, 받기 전 시각을 반영 시각으로 남긴다', async () => {
		const { service, dump, repository, written } = setup([...VALID, ...INVALID], 0);
		const now = new Date('2026-12-10T00:00:00Z');

		expect(await service.importAll(now)).toEqual({ imported: 2, skipped: 2 });
		expect(written.map((v) => v.id)).toEqual(['GHSA-p6mc-m468-83gw', 'MAL-2023-1']);
		expect(repository.replaceAll).toHaveBeenCalledWith(expect.anything(), now);
		expect(dump.dispose).toHaveBeenCalledOnce();
	});

	it('기존보다 크게 줄면 아무것도 쓰지 않고 예외. 받은 덤프는 지운다', async () => {
		const { service, dump, repository } = setup(VALID, 3);

		await expect(service.importAll()).rejects.toThrow('OSV 덤프를 반영하지 않는다: 기존 3건 → 새 2건');
		expect(repository.replaceAll).not.toHaveBeenCalled();
		expect(dump.dispose).toHaveBeenCalledOnce();
	});

	it('유효한 레코드가 하나도 없으면 첫 적재여도 거부한다', async () => {
		const { service, repository } = setup(INVALID, 0);

		await expect(service.importAll()).rejects.toThrow('새 0건');
		expect(repository.replaceAll).not.toHaveBeenCalled();
	});
});
