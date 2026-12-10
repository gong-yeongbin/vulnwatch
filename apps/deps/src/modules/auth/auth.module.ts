import { Module } from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { OAuthModule } from '@/modules/oauth/oauth.module';
import { AuthGuard } from './auth.guard';

@Module({ imports: [OAuthModule], providers: [{ provide: APP_GUARD, useClass: AuthGuard }] })
export class AuthModule {}
