import { Module } from '@nestjs/common';
import { EpssDownloadSource } from './adapters/epss-download.source';
import { PrismaEpssRepository } from './adapters/prisma-epss.repository';
import { ValkeyCollectLock } from './adapters/valkey-collect.lock';
import { osvProviders } from './collect.providers';
import { CollectScheduler } from './collect.scheduler';
import { EpssCollectService } from './epss-collect.service';
import { OsvUpdateService } from './osv-update.service';
import { COLLECT_LOCK } from './ports/collect.lock';
import { EPSS_REPOSITORY } from './ports/epss.repository';
import { EPSS_SOURCE } from './ports/epss.source';

// 서버에서 매일 도는 수집(OSV 변경분, EPSS). OSV 전체 적재는 여기 없다(ImportOsvModule)
@Module({
	providers: [
		...osvProviders,
		{ provide: EPSS_SOURCE, useClass: EpssDownloadSource },
		{ provide: EPSS_REPOSITORY, useClass: PrismaEpssRepository },
		{ provide: COLLECT_LOCK, useClass: ValkeyCollectLock },
		OsvUpdateService,
		EpssCollectService,
		CollectScheduler,
	],
})
export class CollectModule {}
