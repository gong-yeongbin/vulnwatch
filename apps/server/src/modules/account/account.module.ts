import { Module } from '@nestjs/common';
import { PrismaUserRepository } from './adapters/prisma-user.repository';
import { ValkeySessionStore } from './adapters/valkey-session.store';
import { SESSION_STORE } from './ports/session.store';
import { USER_REPOSITORY } from './ports/user.repository';
import { SessionService } from './session.service';

// 사용자(users)와 브라우저 세션. Google 로그인(google)이 만들고 OAuth 화면(oauth)이 읽는다
@Module({
	providers: [
		{ provide: USER_REPOSITORY, useClass: PrismaUserRepository },
		{ provide: SESSION_STORE, useClass: ValkeySessionStore },
		SessionService,
	],
	exports: [USER_REPOSITORY, SESSION_STORE, SessionService],
})
export class AccountModule {}
