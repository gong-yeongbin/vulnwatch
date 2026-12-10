import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { ScheduleModule } from '@nestjs/schedule';
import { LoggerModule } from 'nestjs-pino';
import { loggerOptions } from './common/logger-options';
import { HttpsModule } from './infra/https/https.module';
import { PrismaModule } from './infra/prisma/prisma.module';
import { ValkeyModule } from './infra/valkey/valkey.module';
import { AuthModule } from './modules/auth/auth.module';
import { CheckModule } from './modules/check/check.module';
import { CollectModule } from './modules/collect/collect.module';
import { HealthModule } from './modules/health/health.module';

@Module({
	imports: [
		ConfigModule.forRoot({ isGlobal: true }),
		LoggerModule.forRoot(loggerOptions()),
		ScheduleModule.forRoot(),
		PrismaModule,
		ValkeyModule,
		HttpsModule,
		AuthModule,
		HealthModule,
		CollectModule,
		CheckModule,
	],
})
export class AppModule {}
