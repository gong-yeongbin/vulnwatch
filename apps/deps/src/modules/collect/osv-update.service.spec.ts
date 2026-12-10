import { Logger } from '@nestjs/common';
import { osvFixture } from '../../../test/fixtures';
import type { ModifiedEntry } from './domain/modified-list';
import { OsvUpdateService } from './osv-update.service';
import type { OsvSource } from './ports/osv.source';
import type { VulnerabilityRepository } from './ports/vulnerability.repository';

const SINCE = new Date('2026-12-01T00:00:00Z');
const entry = (iso: string, id: string): ModifiedEntry => ({ modified: new Date(iso), id });

function setup(cursor: Date | null, entries: ModifiedEntry[], records: Record<string, unknown>) {
	const source = {
		downloadDump: vi.fn(),
		modifiedSince: vi.fn(() => Promise.resolve(entries)),
		fetchRecord: vi.fn((id: string) => (id in records ? Promise.resolve(records[id]) : Promise.reject(new Error(`다운로드 실패(500): ${id}`)))),
	} satisfies OsvSource;
	const repository = {
		count: vi.fn(),
		osvCursor: () => Promise.resolve(cursor),
		replaceAll: vi.fn(),
		applyChanges: vi.fn(() => Promise.resolve()),
	} satisfies VulnerabilityRepository;
	return { service: new OsvUpdateService(source, repository), source, repository };
}

describe('OsvUpdateService', () => {
	beforeEach(() => vi.spyOn(Logger.prototype, 'log').mockImplementation(() => undefined));
	afterEach(() => vi.restoreAllMocks());

	it('마지막 반영 이후 항목만 개별 조회해 upsert하고, 가장 새 시각을 반영 시각으로 남긴다', async () => {
		const { service, source, repository } = setup(
			SINCE,
			[entry('2026-12-03T00:00:00Z', 'MAL-2023-1'), entry('2026-12-02T00:00:00Z', 'GHSA-p6mc-m468-83gw'), entry('2026-12-01T12:00:00Z', 'MAL-2023-1')],
			{ 'MAL-2023-1': osvFixture('MAL-2023-1'), 'GHSA-p6mc-m468-83gw': osvFixture('GHSA-p6mc-m468-83gw') },
		);

		expect(await service.update()).toEqual({ updated: 2, skipped: 0, removed: 0 });
		expect(source.modifiedSince).toHaveBeenCalledWith(SINCE);
		// 같은 id는 한 번만 받는다
		expect(source.fetchRecord.mock.calls.map(([id]) => id)).toEqual(['MAL-2023-1', 'GHSA-p6mc-m468-83gw']);
		const [records, removedIds, cursor] = repository.applyChanges.mock.calls[0] as unknown as [{ id: string }[], string[], Date];
		expect(records.map((v) => v.id)).toEqual(['MAL-2023-1', 'GHSA-p6mc-m468-83gw']);
		expect(removedIds).toEqual([]);
		expect(cursor).toEqual(new Date('2026-12-03T00:00:00Z'));
	});

	it('레코드가 없으면(404) 지운 것으로 보고 삭제 목록에 넣고, 나머지는 반영하며 시각을 올린다', async () => {
		const { service, repository } = setup(SINCE, [entry('2026-12-03T00:00:00Z', 'GHSA-gone'), entry('2026-12-02T00:00:00Z', 'MAL-2023-1')], {
			'GHSA-gone': null,
			'MAL-2023-1': osvFixture('MAL-2023-1'),
		});

		expect(await service.update()).toEqual({ updated: 1, skipped: 0, removed: 1 });
		const [records, removedIds, cursor] = repository.applyChanges.mock.calls[0] as unknown as [{ id: string }[], string[], Date];
		expect(records.map((v) => v.id)).toEqual(['MAL-2023-1']);
		expect(removedIds).toEqual(['GHSA-gone']);
		expect(cursor).toEqual(new Date('2026-12-03T00:00:00Z'));
	});

	it('형식이 틀린 레코드는 건너뛰고 나머지는 반영한다', async () => {
		const { service } = setup(SINCE, [entry('2026-12-02T00:00:00Z', 'GHSA-test-badn-ame0')], { 'GHSA-test-badn-ame0': osvFixture('INVALID-bad-name') });

		expect(await service.update()).toEqual({ updated: 0, skipped: 1, removed: 0 });
	});

	it('바뀐 것이 없으면 아무것도 쓰지 않는다', async () => {
		const { service, repository } = setup(SINCE, [], {});

		expect(await service.update()).toEqual({ updated: 0, skipped: 0, removed: 0 });
		expect(repository.applyChanges).not.toHaveBeenCalled();
	});

	it('개별 조회가 하나라도 실패하면 아무것도 쓰지 않고 예외(시각도 그대로)', async () => {
		const { service, repository } = setup(SINCE, [entry('2026-12-02T00:00:00Z', 'MAL-2023-1'), entry('2026-12-02T00:00:00Z', 'GHSA-gone')], {
			'MAL-2023-1': osvFixture('MAL-2023-1'),
		});

		await expect(service.update()).rejects.toThrow('다운로드 실패(500)');
		expect(repository.applyChanges).not.toHaveBeenCalled();
	});

	it('전체 적재 전(반영 시각 없음)이면 예외', async () => {
		const { service, source } = setup(null, [], {});

		await expect(service.update()).rejects.toThrow('OSV 전체 적재');
		expect(source.modifiedSince).not.toHaveBeenCalled();
	});
});
