import { applyDecorators, CanActivate, ExecutionContext, HttpException, HttpStatus, Injectable, Logger, SetMetadata, UseGuards } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { ValkeyService } from '@/infra/valkey/valkey.service';
import type { HttpRequest } from './request';

// 라우트별 호출 제한. 값은 docs/tasks/deps-mvp-4.md 작업 41 아래 결정.
// user는 액세스 토큰의 사용자(전역 인증 가드가 먼저 돌아 request.actor가 있다), ip는 Fastify trustProxy가 정한 request.ip다
export const RATE_LIMITS = {
	check: { limit: 120, windowSec: 60, by: 'user' },
	// 원격 MCP(/mcp). check와 값은 같지만 카운터를 따로 둔다(훅과 MCP가 서로의 한도를 깎지 않게)
	mcp: { limit: 120, windowSec: 60, by: 'user' },
	register: { limit: 10, windowSec: 60 * 60, by: 'ip' },
	device_code: { limit: 10, windowSec: 60, by: 'ip' },
} as const;
export type RateLimitPolicy = keyof typeof RATE_LIMITS;

const RATE_LIMIT = 'rate-limit:policy';

export const rateLimitKey = (policy: RateLimitPolicy, subject: string, now: Date) =>
	`vulnwatch:rl:${policy}:${subject}:${Math.floor(now.getTime() / (RATE_LIMITS[policy].windowSec * 1000))}`;

// 고정 창 카운터. Valkey 오류면 막지 않는다(fail-open)
@Injectable()
export class RateLimitGuard implements CanActivate {
	private readonly logger = new Logger(RateLimitGuard.name);

	constructor(
		private readonly valkey: ValkeyService,
		private readonly reflector: Reflector,
	) {}

	async canActivate(context: ExecutionContext): Promise<boolean> {
		const policy = this.reflector.get<RateLimitPolicy | undefined>(RATE_LIMIT, context.getHandler());
		if (!policy) return true;
		const { limit, windowSec, by } = RATE_LIMITS[policy];
		const request = context.switchToHttp().getRequest<HttpRequest>();
		const subject = by === 'user' ? `u${request.actor?.user_id}` : request.ip;
		let count: number;
		try {
			const key = rateLimitKey(policy, subject, new Date());
			count = await this.valkey.incr(key);
			// 만료는 키가 처음 생길 때 한 번만 건다. 창이 끝난 뒤에도 잠시 남게 창의 두 배
			if (count === 1) await this.valkey.expire(key, windowSec * 2);
		} catch (error) {
			this.logger.warn(`호출 제한 카운터 실패: ${(error as Error).message}`);
			return true;
		}
		if (count > limit) throw new HttpException({ code: 'rate_limited', message: '요청이 너무 많습니다.' }, HttpStatus.TOO_MANY_REQUESTS);
		return true;
	}
}

// 라우트에 호출 제한을 건다. 가드를 쓰는 모듈의 providers에 RateLimitGuard를 넣는다
export const RateLimit = (policy: RateLimitPolicy) => applyDecorators(SetMetadata(RATE_LIMIT, policy), UseGuards(RateLimitGuard));
