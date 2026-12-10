import { Module } from '@nestjs/common';
import { RateLimitGuard } from '@/common/http/rate-limit.guard';
import { AccountModule } from '@/modules/account/account.module';
import { PrismaClientRepository } from './adapters/prisma-client.repository';
import { PrismaRefreshTokenRepository } from './adapters/prisma-refresh-token.repository';
import { PrismaSigningKeyRepository } from './adapters/prisma-signing-key.repository';
import { ValkeyGrantStore } from './adapters/valkey-grant.store';
import { ValkeyKeyRotationLock } from './adapters/valkey-key-rotation.lock';
import { AuthorizationService } from './authorization.service';
import { BrowserFlowService } from './browser-flow.service';
import { BrowserController } from './browser.controller';
import { ClientRegistrationService } from './client-registration.service';
import { DeviceService } from './device.service';
import { CLIENT_REPOSITORY } from './ports/client.repository';
import { GRANT_STORE } from './ports/grant.store';
import { REFRESH_TOKEN_REPOSITORY } from './ports/refresh-token.repository';
import { KEY_ROTATION_LOCK, SIGNING_KEY_REPOSITORY } from './ports/signing-key.repository';
import { SigningKeyService } from './signing-key.service';
import { TokenEndpointService } from './token-endpoint.service';
import { TokenController } from './token.controller';
import { TokenService } from './token.service';
import { WellKnownController } from './well-known.controller';

// 자체 OAuth 2.1 인가 서버: 메타데이터, DCR, 인가 코드 + PKCE, Device Flow, 리프레시 교체, 폐기
@Module({
	imports: [AccountModule],
	controllers: [WellKnownController, TokenController, BrowserController],
	providers: [
		{ provide: CLIENT_REPOSITORY, useClass: PrismaClientRepository },
		{ provide: REFRESH_TOKEN_REPOSITORY, useClass: PrismaRefreshTokenRepository },
		{ provide: SIGNING_KEY_REPOSITORY, useClass: PrismaSigningKeyRepository },
		{ provide: KEY_ROTATION_LOCK, useClass: ValkeyKeyRotationLock },
		{ provide: GRANT_STORE, useClass: ValkeyGrantStore },
		SigningKeyService,
		TokenService,
		ClientRegistrationService,
		AuthorizationService,
		DeviceService,
		TokenEndpointService,
		BrowserFlowService,
		RateLimitGuard,
	],
	exports: [TokenService],
})
export class OAuthModule {}
