import type { ExecutionContext } from '@nestjs/common';
import { HttpException, Logger } from '@nestjs/common';
import type { ValkeyService } from '@/infra/valkey/valkey.service';
import { RATE_LIMIT_PER_MINUTE, RateLimitGuard, rateLimitKey } from './rate-limit.guard';

const contextFor = (ip: string) => ({ switchToHttp: () => ({ getRequest: () => ({ ip }) }) }) as unknown as ExecutionContext;

describe('RateLimitGuard', () => {
	afterEach(() => vi.restoreAllMocks());

	it('IP·분 단위 키로 세고, 처음 생긴 키에만 만료를 건다. 상한을 넘으면 429 rate_limited', async () => {
		const counts = new Map<string, number>();
		const valkey = {
			incr: vi.fn((key: string) => {
				counts.set(key, (counts.get(key) ?? 0) + 1);
				return Promise.resolve(counts.get(key)!);
			}),
			expire: vi.fn(() => Promise.resolve(1)),
		};
		const guard = new RateLimitGuard(valkey as unknown as ValkeyService);

		for (let i = 0; i < RATE_LIMIT_PER_MINUTE; i++) expect(await guard.canActivate(contextFor('1.2.3.4'))).toBe(true);
		const error = await guard.canActivate(contextFor('1.2.3.4')).catch((e: unknown) => e);

		expect(error).toBeInstanceOf(HttpException);
		expect((error as HttpException).getStatus()).toBe(429);
		expect((error as HttpException).getResponse()).toEqual({ code: 'rate_limited', message: '요청이 너무 많습니다.' });
		expect(valkey.expire).toHaveBeenCalledOnce();
		expect([...counts.keys()][0]).toBe(rateLimitKey('1.2.3.4', new Date()));
		expect(rateLimitKey('1.2.3.4', new Date('2026-12-10T00:00:30Z'))).toBe(`deps:rl:1.2.3.4:${Math.floor(Date.parse('2026-12-10T00:00:00Z') / 60_000)}`);
	});

	it('Valkey 오류면 막지 않는다(fail-open)', async () => {
		vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
		const guard = new RateLimitGuard({ incr: () => Promise.reject(new Error('down')) } as unknown as ValkeyService);
		expect(await guard.canActivate(contextFor('1.2.3.4'))).toBe(true);
	});
});
