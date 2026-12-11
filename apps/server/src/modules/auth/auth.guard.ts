import { CanActivate, ExecutionContext, ForbiddenException, Injectable, UnauthorizedException } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { headerOf, type HttpReply, type HttpRequest } from '@/common/http/request';
import { TokenService } from '@/modules/oauth/token.service';
import { AUTHENTICATED, IS_PUBLIC } from './decorators';

// 전역 가드, deny-by-default. 모든 라우트는 @Public 또는 @Authenticated 중 하나가 있어야 한다.
// @Authenticated는 Bearer 액세스 토큰(서명·만료·iss·aud·폐기)을 검증하고 request.actor를 채운다
@Injectable()
export class AuthGuard implements CanActivate {
	constructor(
		private readonly reflector: Reflector,
		private readonly tokens: TokenService,
	) {}

	async canActivate(ctx: ExecutionContext): Promise<boolean> {
		const targets = [ctx.getHandler(), ctx.getClass()];
		if (this.reflector.getAllAndOverride<boolean>(IS_PUBLIC, targets)) return true;
		if (!this.reflector.getAllAndOverride<boolean>(AUTHENTICATED, targets)) {
			throw new ForbiddenException({ code: 'forbidden', message: '접근 규칙이 지정되지 않은 라우트입니다.' });
		}

		const http = ctx.switchToHttp();
		const request = http.getRequest<HttpRequest>();
		const match = /^Bearer ([^\s]+)$/i.exec(headerOf(request, 'authorization') ?? '');
		if (!match) return this.reject(http.getResponse<HttpReply>(), false);
		const verified = await this.tokens.verify(match[1]!, new Date());
		if (!verified.ok) return this.reject(http.getResponse<HttpReply>(), true);
		request.actor = verified.actor;
		return true;
	}

	// RFC 6750 3: 토큰을 보냈는데 틀렸으면(만료·변조·다른 aud·폐기) error="invalid_token"을 붙인다
	private reject(reply: HttpReply, tokenSent: boolean): never {
		reply.header('www-authenticate', tokenSent ? 'Bearer error="invalid_token"' : 'Bearer');
		throw new UnauthorizedException({ code: 'unauthenticated', message: '인증이 필요합니다.' });
	}
}
