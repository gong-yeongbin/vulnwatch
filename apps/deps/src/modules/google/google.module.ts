import { Module } from '@nestjs/common';
import { AccountModule } from '@/modules/account/account.module';
import { GoogleOidcClient } from './adapters/google-oidc.client';
import { GoogleLoginService } from './google-login.service';
import { GoogleController } from './google.controller';
import { GOOGLE_OIDC } from './ports/google-oidc';

@Module({
	imports: [AccountModule],
	controllers: [GoogleController],
	providers: [{ provide: GOOGLE_OIDC, useClass: GoogleOidcClient }, GoogleLoginService],
})
export class GoogleModule {}
