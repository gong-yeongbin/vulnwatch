import { Controller, Get } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { publicUrlOf } from '@/common/public-url';
import { Public } from '@/modules/auth/decorators';
import { GRANT_AUTHORIZATION_CODE, GRANT_DEVICE_CODE, GRANT_REFRESH_TOKEN } from './ports/client.repository';
import { SigningKeyService } from './signing-key.service';

// 인가 서버 메타데이터(RFC 8414), 보호 리소스 메타데이터(RFC 9728), JWKS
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
			authorization_endpoint: `${base}/oauth/authorize`,
			token_endpoint: `${base}/oauth/token`,
			registration_endpoint: `${base}/oauth/register`,
			device_authorization_endpoint: `${base}/oauth/device/code`,
			revocation_endpoint: `${base}/oauth/revoke`,
			jwks_uri: `${base}/.well-known/jwks.json`,
			response_types_supported: ['code'],
			grant_types_supported: [GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN, GRANT_DEVICE_CODE],
			code_challenge_methods_supported: ['S256'],
			token_endpoint_auth_methods_supported: ['none'],
			revocation_endpoint_auth_methods_supported: ['none'],
			authorization_response_iss_parameter_supported: true,
		};
	}

	// resource는 액세스 토큰의 aud와 같다
	@Public()
	@Get('oauth-protected-resource')
	protectedResource() {
		return { resource: this.issuer, authorization_servers: [this.issuer], bearer_methods_supported: ['header'] };
	}

	@Public()
	@Get('jwks.json')
	jwks() {
		return this.keys.jwks(new Date());
	}
}
