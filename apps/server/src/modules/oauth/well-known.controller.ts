import { Controller, Get } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { publicUrlOf } from '@/common/public-url';
import { Public } from '@/modules/auth/decorators';
import { GRANT_DEVICE_CODE, GRANT_REFRESH_TOKEN } from './ports/client.repository';
import { SigningKeyService } from './signing-key.service';

// 인가 서버 메타데이터(RFC 8414), JWKS
@Controller('.well-known')
export class WellKnownController {
	private readonly issuer: string;

	constructor(
		private readonly keys: SigningKeyService,
		config: ConfigService,
	) {
		this.issuer = publicUrlOf(config);
	}

	@Public()
	@Get('oauth-authorization-server')
	authorizationServer() {
		const base = this.issuer;
		return {
			issuer: base,
			token_endpoint: `${base}/oauth/token`,
			device_authorization_endpoint: `${base}/oauth/device/code`,
			revocation_endpoint: `${base}/oauth/revoke`,
			jwks_uri: `${base}/.well-known/jwks.json`,
			grant_types_supported: [GRANT_REFRESH_TOKEN, GRANT_DEVICE_CODE],
			token_endpoint_auth_methods_supported: ['none'],
			revocation_endpoint_auth_methods_supported: ['none'],
		};
	}

	@Public()
	@Get('jwks.json')
	jwks() {
		return this.keys.jwks(new Date());
	}
}
