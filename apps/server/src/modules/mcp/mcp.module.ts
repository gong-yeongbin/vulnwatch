import { Module } from '@nestjs/common';
import { RateLimitGuard } from '@/common/http/rate-limit.guard';
import { CheckModule } from '@/modules/check/check.module';
import { RegistryModule } from '@/modules/registry/registry.module';
import { PrismaVulnerabilityDetailReader } from './adapters/prisma-vulnerability-detail.reader';
import { McpController } from './mcp.controller';
import { McpService } from './mcp.service';
import { VULNERABILITY_DETAIL_READER } from './ports/vulnerability-detail.reader';

@Module({
	imports: [CheckModule, RegistryModule],
	controllers: [McpController],
	providers: [{ provide: VULNERABILITY_DETAIL_READER, useClass: PrismaVulnerabilityDetailReader }, McpService, RateLimitGuard],
})
export class McpModule {}
