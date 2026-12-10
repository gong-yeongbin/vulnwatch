import { Module } from '@nestjs/common';
import { RateLimitGuard } from '@/common/http/rate-limit.guard';
import { RegistryModule } from '@/modules/registry/registry.module';
import { PrismaAdvisoryReader } from './adapters/prisma-advisory.reader';
import { CheckController } from './check.controller';
import { CheckService } from './check.service';
import { ADVISORY_READER } from './ports/advisory.reader';

@Module({
	imports: [RegistryModule],
	controllers: [CheckController],
	providers: [{ provide: ADVISORY_READER, useClass: PrismaAdvisoryReader }, CheckService, RateLimitGuard],
	exports: [CheckService, ADVISORY_READER],
})
export class CheckModule {}
