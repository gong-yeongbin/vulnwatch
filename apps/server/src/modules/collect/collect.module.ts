import { Module } from '@nestjs/common';
import { CisaKevSource } from './adapters/cisa-kev.source';
import { PrismaKnownExploitedRepository } from './adapters/prisma-known-exploited.repository';
import { ValkeyCollectLock } from './adapters/valkey-collect.lock';
import { osvProviders } from './collect.providers';
import { CollectScheduler } from './collect.scheduler';
import { KevUpdateService } from './kev-update.service';
import { OsvUpdateService } from './osv-update.service';
import { COLLECT_LOCK } from './ports/collect.lock';
import { KEV_SOURCE } from './ports/kev.source';
import { KNOWN_EXPLOITED_REPOSITORY } from './ports/known-exploited.repository';

// 서버에서 매일 도는 수집(OSV 변경분, CISA KEV). OSV 전체 적재는 여기 없다(ImportOsvModule).
// KEV provider는 import-osv와 같이 쓰는 osvProviders에 넣지 않는다(일회성 적재에는 KEV가 없다)
@Module({
	providers: [
		...osvProviders,
		{ provide: KEV_SOURCE, useClass: CisaKevSource },
		{ provide: KNOWN_EXPLOITED_REPOSITORY, useClass: PrismaKnownExploitedRepository },
		{ provide: COLLECT_LOCK, useClass: ValkeyCollectLock },
		OsvUpdateService,
		KevUpdateService,
		CollectScheduler,
	],
})
export class CollectModule {}
