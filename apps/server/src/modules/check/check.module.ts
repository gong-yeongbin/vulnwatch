import { Module } from '@nestjs/common';
import { RateLimitGuard } from '@/common/http/rate-limit.guard';
import { PrismaAdvisoryReader } from './adapters/prisma-advisory.reader';
import { PrismaRuntimeAdvisoryReader } from './adapters/prisma-runtime-advisory.reader';
import { CheckController } from './check.controller';
import { CheckService } from './check.service';
import { ADVISORY_READER } from './ports/advisory.reader';
import { RUNTIME_ADVISORY_READER } from './ports/runtime-advisory.reader';

@Module({
	controllers: [CheckController],
	providers: [{ provide: ADVISORY_READER, useClass: PrismaAdvisoryReader }, { provide: RUNTIME_ADVISORY_READER, useClass: PrismaRuntimeAdvisoryReader }, CheckService, RateLimitGuard],
	exports: [CheckService, ADVISORY_READER],
})
export class CheckModule {}
