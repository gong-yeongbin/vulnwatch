import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { LoggerModule } from 'nestjs-pino';
import { loggerOptions } from './common/logger-options';
import { HttpsModule } from './infra/https/https.module';
import { PrismaModule } from './infra/prisma/prisma.module';
import { osvProviders } from './modules/collect/collect.providers';
import { OsvImportService } from './modules/collect/osv-import.service';

// OSV 전체 적재 명령(main.import-osv.ts)만 쓰는 모듈. HTTP 서버·스케줄·Valkey 없이 뜬다
@Module({
	imports: [ConfigModule.forRoot({ isGlobal: true }), LoggerModule.forRoot(loggerOptions()), PrismaModule, HttpsModule],
	providers: [...osvProviders, OsvImportService],
})
export class ImportOsvModule {}
