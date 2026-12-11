import { Module } from '@nestjs/common';
import { ValkeyCollectLock } from './adapters/valkey-collect.lock';
import { osvProviders } from './collect.providers';
import { CollectScheduler } from './collect.scheduler';
import { OsvUpdateService } from './osv-update.service';
import { COLLECT_LOCK } from './ports/collect.lock';

// 서버에서 매일 도는 수집(OSV 변경분). OSV 전체 적재는 여기 없다(ImportOsvModule)
@Module({
	providers: [...osvProviders, { provide: COLLECT_LOCK, useClass: ValkeyCollectLock }, OsvUpdateService, CollectScheduler],
})
export class CollectModule {}
