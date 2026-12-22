import { Logger } from '@nestjs/common';
import { ScheduleModule, SchedulerRegistry } from '@nestjs/schedule';
import { Test } from '@nestjs/testing';
import { COLLECT_CRON, COLLECT_JOB, CollectScheduler } from './collect.scheduler';
import { KevUpdateService } from './kev-update.service';
import { NodeRuntimeUpdateService } from './node-runtime-update.service';
import { OsvUpdateService } from './osv-update.service';
import { COLLECT_LOCK, type CollectLock } from './ports/collect.lock';

function setup(lock: CollectLock, osv: () => Promise<unknown>, kev: () => Promise<unknown> = () => Promise.resolve(), node: () => Promise<unknown> = () => Promise.resolve()) {
	const calls: string[] = [];
	let inLock = false;
	const tracked = (name: string, run: () => Promise<unknown>) =>
		vi.fn(() => {
			calls.push(inLock ? name : `${name}(락 밖)`);
			return run();
		});
	const recording: CollectLock = {
		runExclusive: async (task) => {
			inLock = true;
			try {
				return await lock.runExclusive(task);
			} finally {
				inLock = false;
			}
		},
	};
	const osvUpdate = tracked('osv', osv);
	const kevUpdate = tracked('kev', kev);
	const nodeUpdate = tracked('node', node);
	const scheduler = new CollectScheduler(
		recording,
		{ update: osvUpdate } as unknown as OsvUpdateService,
		{ update: kevUpdate } as unknown as KevUpdateService,
		{ update: nodeUpdate } as unknown as NodeRuntimeUpdateService,
	);
	return { scheduler, osvUpdate, kevUpdate, nodeUpdate, calls };
}

const lockThatRuns: CollectLock = { runExclusive: async (task) => (await task(), true) };

describe('CollectScheduler', () => {
	let errors: ReturnType<typeof vi.spyOn>;
	let logs: ReturnType<typeof vi.spyOn>;
	beforeEach(() => {
		errors = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);
		logs = vi.spyOn(Logger.prototype, 'log').mockImplementation(() => undefined);
	});
	afterEach(() => vi.restoreAllMocks());

	it('락 안에서 OSV 변경분 → KEV → Node.js 순서로 수집한다 (T12)', async () => {
		const { scheduler, calls } = setup(lockThatRuns, () => Promise.resolve());

		await scheduler.runDaily();
		expect(calls).toEqual(['osv', 'kev', 'node']);
	});

	it('OSV·KEV가 실패해도 Node.js는 돈다 (T13 a)', async () => {
		const { scheduler, nodeUpdate } = setup(
			lockThatRuns,
			() => Promise.reject(new Error('다운로드 실패(500)')),
			() => Promise.reject(new Error('다운로드 실패(503)')),
		);

		await expect(scheduler.runDaily()).resolves.toBeUndefined();
		expect(nodeUpdate).toHaveBeenCalledOnce();
		expect(errors).toHaveBeenCalledTimes(2);
		expect(errors).toHaveBeenNthCalledWith(1, 'OSV 변경분 수집 실패: 다운로드 실패(500)');
		expect(errors).toHaveBeenNthCalledWith(2, 'KEV 수집 실패: 다운로드 실패(503)');
	});

	it('Node.js가 실패하면 Node.js 수집 실패만 남기고 OSV·KEV에는 영향이 없다 (T13 b)', async () => {
		const message = 'Node.js 취약점 목록을 반영하지 않는다: 기존 10건 → 새 0건(비었거나 90% 미만)';
		const { scheduler, osvUpdate, kevUpdate } = setup(lockThatRuns, () => Promise.resolve(), undefined, () => Promise.reject(new Error(message)));

		await expect(scheduler.runDaily()).resolves.toBeUndefined();
		expect(osvUpdate).toHaveBeenCalledOnce();
		expect(kevUpdate).toHaveBeenCalledOnce();
		expect(errors).toHaveBeenCalledOnce();
		expect(errors).toHaveBeenCalledWith(`Node.js 수집 실패: ${message}`);
	});

	it('OSV가 실패해도 KEV는 돌고, 예외를 밖으로 던지지 않는다(서버는 계속 산다)', async () => {
		const { scheduler, kevUpdate } = setup(lockThatRuns, () => Promise.reject(new Error('다운로드 실패(500)')));

		await expect(scheduler.runDaily()).resolves.toBeUndefined();
		expect(kevUpdate).toHaveBeenCalledOnce();
		expect(errors).toHaveBeenCalledOnce();
		expect(errors).toHaveBeenCalledWith('OSV 변경분 수집 실패: 다운로드 실패(500)');
	});

	it('KEV가 실패하면 KEV 수집 실패만 남기고 OSV에는 영향이 없다', async () => {
		const { scheduler, osvUpdate } = setup(lockThatRuns, () => Promise.resolve(), () => Promise.reject(new Error('KEV 목록을 반영하지 않는다: 기존 10건 → 새 0건')));

		await expect(scheduler.runDaily()).resolves.toBeUndefined();
		expect(osvUpdate).toHaveBeenCalledOnce();
		expect(errors).toHaveBeenCalledOnce();
		expect(errors).toHaveBeenCalledWith('KEV 수집 실패: KEV 목록을 반영하지 않는다: 기존 10건 → 새 0건');
	});

	it('다른 서버가 락을 잡고 있으면 아무것도 하지 않는다', async () => {
		const { scheduler, osvUpdate, kevUpdate, nodeUpdate } = setup({ runExclusive: () => Promise.resolve(false) }, vi.fn());

		await scheduler.runDaily();
		expect(osvUpdate).not.toHaveBeenCalled();
		expect(kevUpdate).not.toHaveBeenCalled();
		expect(nodeUpdate).not.toHaveBeenCalled();
		expect(logs).toHaveBeenCalledWith('다른 서버가 수집 중이라 건너뛴다');
	});

	it('락을 잡다 실패해도(Valkey 오류) 예외를 던지지 않는다', async () => {
		const { scheduler } = setup({ runExclusive: () => Promise.reject(new Error('Connection is closed.')) }, vi.fn());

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
				{ provide: KevUpdateService, useValue: {} },
				{ provide: NodeRuntimeUpdateService, useValue: {} },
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
