import { Logger } from '@nestjs/common';
import { ScheduleModule, SchedulerRegistry } from '@nestjs/schedule';
import { Test } from '@nestjs/testing';
import { COLLECT_CRON, COLLECT_JOB, CollectScheduler } from './collect.scheduler';
import { EpssCollectService } from './epss-collect.service';
import { OsvUpdateService } from './osv-update.service';
import { COLLECT_LOCK, type CollectLock } from './ports/collect.lock';

const lockThatRuns: CollectLock = { runExclusive: async (task) => (await task(), true) };

function setup(lock: CollectLock, osv: () => Promise<unknown>, epss: () => Promise<unknown>) {
	const update = vi.fn(osv);
	const collect = vi.fn(epss);
	const scheduler = new CollectScheduler(lock, { update } as unknown as OsvUpdateService, { collect } as unknown as EpssCollectService);
	return { scheduler, update, collect };
}

describe('CollectScheduler', () => {
	let errors: ReturnType<typeof vi.spyOn>;
	beforeEach(() => {
		errors = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);
		vi.spyOn(Logger.prototype, 'log').mockImplementation(() => undefined);
	});
	afterEach(() => vi.restoreAllMocks());

	it('락을 잡고 OSV 변경분 → EPSS 순서로 수집한다', async () => {
		const order: string[] = [];
		const { scheduler } = setup(
			lockThatRuns,
			() => Promise.resolve(order.push('osv')),
			() => Promise.resolve(order.push('epss')),
		);

		await scheduler.runDaily();
		expect(order).toEqual(['osv', 'epss']);
	});

	it('OSV가 실패해도 EPSS는 돌고, 예외를 밖으로 던지지 않는다(서버는 계속 산다)', async () => {
		const { scheduler, collect } = setup(
			lockThatRuns,
			() => Promise.reject(new Error('다운로드 실패(500)')),
			() => Promise.resolve(),
		);

		await expect(scheduler.runDaily()).resolves.toBeUndefined();
		expect(collect).toHaveBeenCalledOnce();
		expect(errors).toHaveBeenCalledWith('OSV 변경분 수집 실패: 다운로드 실패(500)');
	});

	it('다른 서버가 락을 잡고 있으면 아무것도 하지 않는다', async () => {
		const { scheduler, update, collect } = setup({ runExclusive: () => Promise.resolve(false) }, vi.fn(), vi.fn());

		await scheduler.runDaily();
		expect(update).not.toHaveBeenCalled();
		expect(collect).not.toHaveBeenCalled();
	});

	it('락을 잡다 실패해도(Valkey 오류) 예외를 던지지 않는다', async () => {
		const { scheduler } = setup({ runExclusive: () => Promise.reject(new Error('Connection is closed.')) }, vi.fn(), vi.fn());

		await expect(scheduler.runDaily()).resolves.toBeUndefined();
		expect(errors).toHaveBeenCalledWith('수집 실패: Connection is closed.');
	});

	it('하루 한 번(04:00 서울) cron으로 등록된다', async () => {
		const moduleRef = await Test.createTestingModule({
			imports: [ScheduleModule.forRoot()],
			providers: [
				CollectScheduler,
				{ provide: COLLECT_LOCK, useValue: lockThatRuns },
				{ provide: OsvUpdateService, useValue: {} },
				{ provide: EpssCollectService, useValue: {} },
			],
		}).compile();
		await moduleRef.init();

		const job = moduleRef.get(SchedulerRegistry).getCronJob(COLLECT_JOB);
		expect(COLLECT_CRON).toBe('0 4 * * *');
		expect(job.cronTime.source).toBe(COLLECT_CRON);
		expect(job.cronTime.timeZone).toBe('Asia/Seoul');
		await moduleRef.close();
	});
});
