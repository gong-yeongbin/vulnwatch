import { CanActivate, ExecutionContext, HttpException, HttpStatus, Injectable, Logger } from '@nestjs/common';
import { ValkeyService } from '@/infra/valkey/valkey.service';

// IP별 분당 호출 수
export const RATE_LIMIT_PER_MINUTE = 60;
const MINUTE_MS = 60_000;
export const rateLimitKey = (ip: string, now: Date) => `deps:rl:${ip}:${Math.floor(now.getTime() / MINUTE_MS)}`;

// 1분 단위 고정 창 카운터(백엔드 ingress 카운터와 같은 방식). IP는 Fastify trustProxy가 정한 request.ip다.
// Valkey 오류면 막지 않는다(fail-open)
@Injectable()
export class RateLimitGuard implements CanActivate {
	private readonly logger = new Logger(RateLimitGuard.name);

	constructor(private readonly valkey: ValkeyService) {}

	async canActivate(context: ExecutionContext): Promise<boolean> {
		const { ip } = context.switchToHttp().getRequest<{ ip: string }>();
		let count: number;
		try {
			const key = rateLimitKey(ip, new Date());
			count = await this.valkey.incr(key);
			// 만료는 키가 처음 생길 때 한 번만 건다. 창이 끝난 뒤에도 잠시 남게 2분
			if (count === 1) await this.valkey.expire(key, 2 * 60);
		} catch (error) {
			this.logger.warn(`호출 제한 카운터 실패: ${(error as Error).message}`);
			return true;
		}
		if (count > RATE_LIMIT_PER_MINUTE) throw new HttpException({ code: 'rate_limited', message: '요청이 너무 많습니다.' }, HttpStatus.TOO_MANY_REQUESTS);
		return true;
	}
}
