import { Inject, Injectable, Logger } from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { EpssCollectService } from './epss-collect.service';
import { OsvUpdateService } from './osv-update.service';
import { COLLECT_LOCK, type CollectLock } from './ports/collect.lock';

export const COLLECT_JOB = 'collect-daily';
// 매일 04:00(서울). 사용량이 적은 시간
export const COLLECT_CRON = '0 4 * * *';

// 매일 OSV 변경분 → EPSS 순서로 수집한다. 하나가 실패해도 다른 하나는 돌고, 서버는 계속 산다
@Injectable()
export class CollectScheduler {
	private readonly logger = new Logger(CollectScheduler.name);

	constructor(
		@Inject(COLLECT_LOCK) private readonly lock: CollectLock,
		private readonly osv: OsvUpdateService,
		private readonly epss: EpssCollectService,
	) {}

	@Cron(COLLECT_CRON, { name: COLLECT_JOB, timeZone: 'Asia/Seoul' })
	async runDaily(): Promise<void> {
		await this.attempt('수집', async () => {
			const ran = await this.lock.runExclusive(async () => {
				await this.attempt('OSV 변경분 수집', () => this.osv.update());
				await this.attempt('EPSS 수집', () => this.epss.collect());
			});
			if (!ran) this.logger.log('다른 서버가 수집 중이라 건너뛴다');
		});
	}

	private async attempt(name: string, task: () => Promise<unknown>): Promise<void> {
		try {
			await task();
		} catch (error) {
			this.logger.error(`${name} 실패: ${(error as Error).message}`);
		}
	}
}
