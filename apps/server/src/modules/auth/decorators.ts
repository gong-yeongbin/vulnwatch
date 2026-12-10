import { createParamDecorator, type ExecutionContext, SetMetadata } from '@nestjs/common';
import type { Actor as ActorType, HttpRequest } from '@/common/http/request';

export const IS_PUBLIC = 'auth:public';
export const AUTHENTICATED = 'auth:authenticated';

// 인증 없이 호출할 수 있는 라우트
export const Public = () => SetMetadata(IS_PUBLIC, true);

// Bearer 액세스 토큰이 필요한 라우트(AuthGuard가 검증한다)
export const Authenticated = () => SetMetadata(AUTHENTICATED, true);

// @Authenticated 라우트에서 토큰의 사용자. 가드가 request.actor에 넣는다
export const Actor = createParamDecorator((_data: unknown, ctx: ExecutionContext): ActorType => ctx.switchToHttp().getRequest<HttpRequest>().actor!);
