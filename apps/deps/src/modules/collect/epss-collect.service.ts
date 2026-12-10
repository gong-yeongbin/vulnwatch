import { Inject, Injectable, Logger } from '@nestjs/common';
import { parseEpssCsv } from './domain/epss-csv';
import { MIN_KEEP_RATIO, isAcceptableCount } from './domain/shrink-guard';
import { EPSS_REPOSITORY, type EpssRepository } from './ports/epss.repository';
import { EPSS_SOURCE, type EpssSource } from './ports/epss.source';

// EPSS 하루치 전체 교체. 형식이 틀리거나 급감이면 기존 것을 그대로 둔다
@Injectable()
export class EpssCollectService {
	private readonly logger = new Logger(EpssCollectService.name);

	constructor(
		@Inject(EPSS_SOURCE) private readonly source: EpssSource,
		@Inject(EPSS_REPOSITORY) private readonly epss: EpssRepository,
	) {}

	async collect(): Promise<{ replaced: number }> {
		const file = parseEpssCsv(await this.source.download());
		const previous = await this.epss.count();
		if (!isAcceptableCount(previous, file.rows.length)) {
			throw new Error(`EPSS를 반영하지 않는다: 기존 ${previous}건 → 새 ${file.rows.length}건(비었거나 ${MIN_KEEP_RATIO * 100}% 미만)`);
		}

		await this.epss.replaceAll(file);
		this.logger.log(`EPSS 교체: ${file.rows.length}건(${file.scoreDate.toISOString().slice(0, 10)})`);
		return { replaced: file.rows.length };
	}
}
