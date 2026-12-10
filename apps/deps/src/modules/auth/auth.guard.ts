import { CanActivate, ExecutionContext, ForbiddenException, Injectable, UnauthorizedException } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { AUTHENTICATED, IS_PUBLIC } from './decorators';

// 전역 가드, deny-by-default. 모든 라우트는 @Public 또는 @Authenticated 중 하나가 있어야 한다.
@Injectable()
export class AuthGuard implements CanActivate {
	constructor(private readonly reflector: Reflector) {}

	canActivate(ctx: ExecutionContext): boolean {
		const targets = [ctx.getHandler(), ctx.getClass()];
		if (this.reflector.getAllAndOverride<boolean>(IS_PUBLIC, targets)) return true;
		if (!this.reflector.getAllAndOverride<boolean>(AUTHENTICATED, targets)) {
			throw new ForbiddenException({ code: 'forbidden', message: '접근 규칙이 지정되지 않은 라우트입니다.' });
		}
		// 토큰 검증이 아직 없다(단계 4). 그 전까지 @Authenticated 라우트는 모두 401이다.
		throw new UnauthorizedException({ code: 'unauthenticated', message: '인증이 필요합니다.' });
	}
}
