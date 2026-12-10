import type { ExecutionContext } from '@nestjs/common';
import { HttpException, Logger } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { ValkeyService } from '@/infra/valkey/valkey.service';
import { RATE_LIMITS, RateLimit, RateLimitGuard, rateLimitKey, type RateLimitPolicy } from './rate-limit.guard';
import type { Actor } from './request';

class Routes {
	@RateLimit('check')
	check() {}
	@RateLimit('mcp')
	mcp() {}
	@RateLimit('register')
	register() {}
	open() {}
}

const contextFor = (handler: keyof Routes, request: { ip: string; actor?: Partial<Actor> }) =>
	({
		getHandler: () => (Routes.prototype as unknown as Record<string, unknown>)[handler],
		switchToHttp: () => ({ getRequest: () => request }),
	}) as unknown as ExecutionContext;

function fakeValkey() {
	const counts = new Map<string, number>();
	return {
		counts,
		incr: vi.fn((key: string) => {
			counts.set(key, (counts.get(key) ?? 0) + 1);
			return Promise.resolve(counts.get(key)!);
		}),
		expire: vi.fn(() => Promise.resolve(1)),
	};
}

const statusOf = async (promise: Promise<boolean>) => promise.then(() => 200).catch((error: unknown) => (error as HttpException).getStatus());

describe('RateLimitGuard', () => {
	afterEach(() => vi.restoreAllMocks());

	it('사용자 기준 정책(check)은 사용자별로 세고, 상한을 넘으면 429 rate_limited. 다른 사용자는 따로 센다 (T87)', async () => {
		const valkey = fakeValkey();
		const guard = new RateLimitGuard(valkey as unknown as ValkeyService, new Reflector());
		const alice = { ip: '1.1.1.1', actor: { user_id: 1 } };

		for (let i = 0; i < RATE_LIMITS.check.limit; i++) expect(await guard.canActivate(contextFor('check', alice))).toBe(true);
		// IP가 달라도 같은 사용자면 같은 카운터다
		const error = await guard.canActivate(contextFor('check', { ...alice, ip: '2.2.2.2' })).catch((e: unknown) => e);
		expect((error as HttpException).getStatus()).toBe(429);
		expect((error as HttpException).getResponse()).toEqual({ code: 'rate_limited', message: '요청이 너무 많습니다.' });
		expect(await guard.canActivate(contextFor('check', { ip: '1.1.1.1', actor: { user_id: 2 } }))).toBe(true);

		expect(valkey.expire).toHaveBeenCalledWith(rateLimitKey('check', 'u1', new Date()), RATE_LIMITS.check.windowSec * 2);
		expect(valkey.expire).toHaveBeenCalledTimes(2);
	});

	it('mcp 정책은 사용자별 60초 120회이고 check와 다른 카운터다 (T169)', async () => {
		expect(RATE_LIMITS.mcp).toEqual({ limit: 120, windowSec: 60, by: 'user' });
		const guard = new RateLimitGuard(fakeValkey() as unknown as ValkeyService, new Reflector());
		const alice = { ip: '1.1.1.1', actor: { user_id: 1 } };
		for (let i = 0; i < RATE_LIMITS.mcp.limit; i++) expect(await statusOf(guard.canActivate(contextFor('mcp', alice)))).toBe(200);
		const error = await guard.canActivate(contextFor('mcp', alice)).catch((e: unknown) => e);
		expect((error as HttpException).getStatus()).toBe(429);
		expect((error as HttpException).getResponse()).toEqual({ code: 'rate_limited', message: '요청이 너무 많습니다.' });
		expect(await statusOf(guard.canActivate(contextFor('check', alice)))).toBe(200);
		expect(await statusOf(guard.canActivate(contextFor('mcp', { ip: '1.1.1.1', actor: { user_id: 2 } })))).toBe(200);

		const at = new Date('2026-12-10T00:00:30Z');
		expect(rateLimitKey('mcp', 'u1', at)).toBe(`vulnwatch:rl:mcp:u1:${Math.floor(at.getTime() / 60_000)}`);
		expect(rateLimitKey('mcp', 'u1', at)).not.toBe(rateLimitKey('check', 'u1', at));
	});

	it('IP 기준 정책(register)은 IP별로 센다', async () => {
		const guard = new RateLimitGuard(fakeValkey() as unknown as ValkeyService, new Reflector());
		for (let i = 0; i < RATE_LIMITS.register.limit; i++) expect(await statusOf(guard.canActivate(contextFor('register', { ip: '1.1.1.1' })))).toBe(200);
		expect(await statusOf(guard.canActivate(contextFor('register', { ip: '1.1.1.1' })))).toBe(429);
		expect(await statusOf(guard.canActivate(contextFor('register', { ip: '3.3.3.3' })))).toBe(200);
	});

	it('키는 vulnwatch:rl:<정책>:<주체>:<창 번호>이고 창 길이는 정책마다 다르다', () => {
		const at = new Date('2026-12-10T00:00:30Z');
		const policies: RateLimitPolicy[] = ['check', 'mcp', 'register', 'device_code'];
		for (const policy of policies) {
			expect(rateLimitKey(policy, 's', at)).toBe(`vulnwatch:rl:${policy}:s:${Math.floor(at.getTime() / (RATE_LIMITS[policy].windowSec * 1000))}`);
		}
	});

	it('정책이 없는 라우트는 세지 않는다', async () => {
		const valkey = fakeValkey();
		expect(await new RateLimitGuard(valkey as unknown as ValkeyService, new Reflector()).canActivate(contextFor('open', { ip: '1.1.1.1' }))).toBe(true);
		expect(valkey.incr).not.toHaveBeenCalled();
	});

	it('Valkey 오류면 막지 않는다(fail-open)', async () => {
		vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
		const guard = new RateLimitGuard({ incr: () => Promise.reject(new Error('down')) } as unknown as ValkeyService, new Reflector());
		expect(await guard.canActivate(contextFor('register', { ip: '1.2.3.4' }))).toBe(true);
	});
});
