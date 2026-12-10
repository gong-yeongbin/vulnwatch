import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { LoggerModule } from 'nestjs-pino';
import { loggerOptions } from './common/logger-options';
import { PrismaModule } from './infra/prisma/prisma.module';
import { AuthModule } from './modules/auth/auth.module';
import { HealthModule } from './modules/health/health.module';

@Module({
	imports: [ConfigModule.forRoot({ isGlobal: true }), LoggerModule.forRoot(loggerOptions()), PrismaModule, AuthModule, HealthModule],
})
export class AppModule {}
