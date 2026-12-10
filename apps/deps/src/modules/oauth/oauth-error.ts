import { HttpException } from '@nestjs/common';

// RFC 6749 5.2·RFC 8628 3.5·RFC 7591 3.2.2 오류 코드. 전역 필터가 { error, error_description }을 그대로 낸다
export type OAuthErrorCode =
	| 'invalid_request'
	| 'invalid_client'
	| 'invalid_grant'
	| 'unsupported_grant_type'
	| 'invalid_target'
	| 'invalid_redirect_uri'
	| 'invalid_client_metadata'
	| 'authorization_pending'
	| 'slow_down'
	| 'access_denied'
	| 'expired_token';

export const oauthError = (error: OAuthErrorCode, description: string, status = 400) =>
	new HttpException({ error, error_description: description }, status);
