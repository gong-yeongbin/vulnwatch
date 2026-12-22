import { Module } from '@nestjs/common';
import { CisaKevSource } from './adapters/cisa-kev.source';
import { NodejsGithubSource } from './adapters/nodejs-github.source';
import { PrismaKnownExploitedRepository } from './adapters/prisma-known-exploited.repository';
import { PrismaNodeRuntimeRepository } from './adapters/prisma-node-runtime.repository';
import { ValkeyCollectLock } from './adapters/valkey-collect.lock';
import { osvProviders } from './collect.providers';
import { CollectScheduler } from './collect.scheduler';
import { KevUpdateService } from './kev-update.service';
import { NodeRuntimeUpdateService } from './node-runtime-update.service';
import { OsvUpdateService } from './osv-update.service';
import { COLLECT_LOCK } from './ports/collect.lock';
import { KEV_SOURCE } from './ports/kev.source';
import { KNOWN_EXPLOITED_REPOSITORY } from './ports/known-exploited.repository';
import { NODE_RUNTIME_REPOSITORY } from './ports/node-runtime.repository';
import { NODE_RUNTIME_SOURCE } from './ports/node-runtime.source';

// 서버에서 매일 도는 수집(OSV 변경분, CISA KEV, Node.js 런타임 데이터). OSV 전체 적재는 여기 없다(ImportOsvModule).
// KEV·Node provider는 import-osv와 같이 쓰는 osvProviders에 넣지 않는다(일회성 적재에는 KEV·Node가 없다)
@Module({
	providers: [
		...osvProviders,
		{ provide: KEV_SOURCE, useClass: CisaKevSource },
		{ provide: KNOWN_EXPLOITED_REPOSITORY, useClass: PrismaKnownExploitedRepository },
		{ provide: NODE_RUNTIME_SOURCE, useClass: NodejsGithubSource },
		{ provide: NODE_RUNTIME_REPOSITORY, useClass: PrismaNodeRuntimeRepository },
		{ provide: COLLECT_LOCK, useClass: ValkeyCollectLock },
		OsvUpdateService,
		KevUpdateService,
		NodeRuntimeUpdateService,
		CollectScheduler,
	],
})
export class CollectModule {}
