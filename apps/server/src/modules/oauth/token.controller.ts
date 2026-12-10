import { Body, Controller, Header, HttpCode, Post, Req } from '@nestjs/common';
import { RateLimit } from '@/common/http/rate-limit.guard';
import { headerOf, type HttpRequest } from '@/common/http/request';
import { Public } from '@/modules/auth/decorators';
import type { RegistrationResponse } from './client-registration.service';
import type { DeviceAuthorization } from './device.service';
import { TokenEndpointService } from './token-endpoint.service';
import type { TokenResponse } from './token.service';

// OAuth 프로토콜 엔드포인트. 오류는 RFC 형식 { error, error_description }이다(작업 41 아래 결정)
@Controller('oauth')
export class TokenController {
	constructor(private readonly endpoint: TokenEndpointService) {}

	// RFC 7591 DCR. IP당 시간당 10회
	@Public()
	@RateLimit('register')
	@Post('register')
	@HttpCode(201)
	@Header('Cache-Control', 'no-store')
	register(@Body() body: unknown): Promise<RegistrationResponse> {
		return this.endpoint.register(body);
	}

	@Public()
	@Post('token')
	@HttpCode(200)
	@Header('Cache-Control', 'no-store')
	token(@Body() body: unknown): Promise<TokenResponse> {
		return this.endpoint.token(body, new Date());
	}

	// RFC 8628 Device Flow 시작. IP당 분당 10회
	@Public()
	@RateLimit('device_code')
	@Post('device/code')
	@HttpCode(200)
	@Header('Cache-Control', 'no-store')
	deviceCode(@Body() body: unknown, @Req() request: HttpRequest): Promise<DeviceAuthorization> {
		return this.endpoint.deviceCode(body, { user_agent: headerOf(request, 'user-agent') ?? '', ip: request.ip }, new Date());
	}

	@Public()
	@Post('revoke')
	@HttpCode(200)
	async revoke(@Body() body: unknown): Promise<Record<string, never>> {
		await this.endpoint.revoke(body, new Date());
		return {};
	}
}
