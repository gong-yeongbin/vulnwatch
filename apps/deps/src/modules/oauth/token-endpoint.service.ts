import { Injectable } from '@nestjs/common';
import { AuthorizationService } from './authorization.service';
import { ClientRegistrationService, type RegistrationResponse } from './client-registration.service';
import { type DeviceAuthorization, DeviceService } from './device.service';
import { oauthError } from './oauth-error';
import { GRANT_AUTHORIZATION_CODE, GRANT_DEVICE_CODE, GRANT_REFRESH_TOKEN } from './ports/client.repository';
import { type TokenResponse, TokenService } from './token.service';

// OAuth 프로토콜 엔드포인트의 본문. 폼(application/x-www-form-urlencoded) 또는 JSON(DCR)이고 형식이 RFC로 정해져 있어
// class-validator DTO 대신 필드를 직접 읽는다(DCR은 모르는 메타데이터 필드도 받아야 한다)
export type OAuthBody = Record<string, unknown>;

// 같은 이름이 여러 번 오면(배열) 받지 않는다
export function field(body: OAuthBody, name: string): string | undefined {
	const value = body[name];
	if (value === undefined) return undefined;
	if (typeof value !== 'string') throw oauthError('invalid_request', `${name}는 문자열 하나여야 합니다.`);
	return value;
}

const isObject = (body: unknown): body is OAuthBody => typeof body === 'object' && body !== null && !Array.isArray(body);

// /oauth/register·token·device/code·revoke 요청을 각 서비스로 나눈다
@Injectable()
export class TokenEndpointService {
	constructor(
		private readonly registration: ClientRegistrationService,
		private readonly authorization: AuthorizationService,
		private readonly devices: DeviceService,
		private readonly tokens: TokenService,
	) {}

	async register(body: unknown): Promise<RegistrationResponse> {
		if (!isObject(body)) throw oauthError('invalid_client_metadata', 'JSON 객체가 필요합니다.');
		return this.registration.register(body);
	}

	async token(body: unknown, now: Date): Promise<TokenResponse> {
		if (!isObject(body)) throw oauthError('invalid_request', '요청 본문이 필요합니다.');
		const clientId = field(body, 'client_id');
		switch (field(body, 'grant_type')) {
			case GRANT_AUTHORIZATION_CODE:
				return this.authorization.exchange(
					{ code: field(body, 'code'), code_verifier: field(body, 'code_verifier'), client_id: clientId, redirect_uri: field(body, 'redirect_uri') },
					now,
				);
			case GRANT_REFRESH_TOKEN: {
				const refreshToken = field(body, 'refresh_token');
				if (!refreshToken || !clientId) throw oauthError('invalid_request', 'refresh_token·client_id가 필요합니다.');
				return this.tokens.refresh(refreshToken, clientId, now);
			}
			case GRANT_DEVICE_CODE:
				return this.devices.poll(field(body, 'device_code'), clientId, now);
			default:
				throw oauthError('unsupported_grant_type', '지원하지 않는 grant_type입니다.');
		}
	}

	async deviceCode(body: unknown, device: { user_agent: string; ip: string }, now: Date): Promise<DeviceAuthorization> {
		return this.devices.start(isObject(body) ? field(body, 'client_id') : undefined, device, now);
	}

	// RFC 7009. 모르는 토큰이어도 성공이다(토큰이 있었는지 알려주지 않는다)
	async revoke(body: unknown, now: Date): Promise<void> {
		const token = isObject(body) ? field(body, 'token') : undefined;
		if (!token) throw oauthError('invalid_request', 'token이 필요합니다.');
		await this.tokens.revoke(token, now);
	}
}
