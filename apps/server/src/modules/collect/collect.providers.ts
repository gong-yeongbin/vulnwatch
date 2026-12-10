import type { Provider } from '@nestjs/common';
import { OsvStorageSource } from './adapters/osv-storage.source';
import { PrismaVulnerabilityRepository } from './adapters/prisma-vulnerability.repository';
import { OSV_SOURCE } from './ports/osv.source';
import { VULNERABILITY_REPOSITORY } from './ports/vulnerability.repository';

// 서버(CollectModule)와 일회성 적재 명령(ImportOsvModule)이 같이 쓰는 OSV provider
export const osvProviders: Provider[] = [
	{ provide: OSV_SOURCE, useClass: OsvStorageSource },
	{ provide: VULNERABILITY_REPOSITORY, useClass: PrismaVulnerabilityRepository },
];
