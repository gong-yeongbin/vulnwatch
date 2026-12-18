import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { ScheduleModule } from '@nestjs/schedule';
import { LoggerModule } from 'nestjs-pino';
import { loggerOptions } from './common/logger-options';
import { CipherModule } from './infra/cipher/cipher.module';
import { HttpsModule } from './infra/https/https.module';
import { PrismaModule } from './infra/prisma/prisma.module';
import { ValkeyModule } from './infra/valkey/valkey.module';
import { AuthModule } from './modules/auth/auth.module';
import { CheckModule } from './modules/check/check.module';
import { CollectModule } from './modules/collect/collect.module';
import { GoogleModule } from './modules/google/google.module';
import { HealthModule } from './modules/health/health.module';
import { HomeModule } from './modules/home/home.module';

@Module({
	imports: [
		ConfigModule.forRoot({ isGlobal: true }),
		LoggerModule.forRoot(loggerOptions()),
		ScheduleModule.forRoot(),
		PrismaModule,
		ValkeyModule,
		HttpsModule,
		CipherModule,
		AuthModule,
		HealthModule,
		HomeModule,
		CollectModule,
		CheckModule,
		GoogleModule,
	],
})
export class AppModule {}
