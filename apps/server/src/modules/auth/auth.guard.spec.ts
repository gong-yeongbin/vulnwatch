import { type ExecutionContext, ForbiddenException, UnauthorizedException } from '@nestjs/common';
import type { ConfigService } from '@nestjs/config';
import { Reflector } from '@nestjs/core';
import type { Actor } from '@/common/http/request';
import type { TokenService, VerifyResult } from '@/modules/oauth/token.service';
import { AuthGuard } from './auth.guard';
import { Authenticated, Public } from './decorators';

class Routes {
	@Public()
	open() {}
	bare() {}
	@Authenticated()
	loggedIn() {}
}

@Public()
class PublicRoutes {
	any() {}
}

const ACTOR: Actor = { user_id: 7, email: 'a@example.com', client_id: 'vulnwatch-cli', family_id: 'f1' };
const METADATA = 'http://localhost:3002/.well-known/oauth-protected-resource';

function setup(result: VerifyResult = { ok: true, actor: ACTOR }) {
	const verify = vi.fn<(token: string, now: Date) => Promise<VerifyResult>>(() => Promise.resolve(result));
	const config = { getOrThrow: () => 'http://localhost:3002' } as unknown as ConfigService;
	const guard = new AuthGuard(new Reflector(), { verify } as unknown as TokenService, config);
	const headers: Record<string, string> = {};
	const reply = { header: (name: string, value: string) => (headers[name] = value) };
	const contextFor = (cls: object, handler: string, authorization?: string) => {
		const target = cls as { prototype: Record<string, () => void> };
		const request: { headers: Record<string, string>; actor?: Actor } = { headers: authorization ? { authorization } : {} };
		const ctx = {
			getHandler: () => target.prototype[handler],
			getClass: () => cls,
			switchToHttp: () => ({ getRequest: () => request, getResponse: () => reply }),
		} as unknown as ExecutionContext;
		return { ctx, request };
	};
	return { guard, verify, headers, contextFor };
}

describe('AuthGuard', () => {
	it('@Public 라우트는 통과한다(클래스에 붙은 것도)', async () => {
		const { guard, contextFor, verify } = setup();
		expect(await guard.canActivate(contextFor(Routes, 'open').ctx)).toBe(true);
		expect(await guard.canActivate(contextFor(PublicRoutes, 'any').ctx)).toBe(true);
		expect(verify).not.toHaveBeenCalled();
	});

	it('@Public·@Authenticated가 모두 없으면 403 forbidden (deny-by-default)', async () => {
		const { guard, contextFor } = setup();
		const error = await guard.canActivate(contextFor(Routes, 'bare').ctx).catch((e: unknown) => e);
		expect(error).toBeInstanceOf(ForbiddenException);
		expect((error as ForbiddenException).getResponse()).toMatchObject({ code: 'forbidden' });
	});

	it('토큰이 없으면 401 unauthenticated와 보호 리소스 메타데이터 주소를 알린다 (T84)', async () => {
		const { guard, contextFor, headers } = setup();
		for (const authorization of [undefined, 'Basic abc', 'Bearer', 'Bearer a b']) {
			const error = await guard.canActivate(contextFor(Routes, 'loggedIn', authorization).ctx).catch((e: unknown) => e);
			expect(error).toBeInstanceOf(UnauthorizedException);
			expect((error as UnauthorizedException).getResponse()).toEqual({ code: 'unauthenticated', message: '인증이 필요합니다.' });
			expect(headers['www-authenticate']).toBe(`Bearer resource_metadata="${METADATA}"`);
		}
	});

	it('검증에 실패한 토큰은 401과 error="invalid_token" (T85)', async () => {
		const { guard, contextFor, headers, verify } = setup({ ok: false });
		await expect(guard.canActivate(contextFor(Routes, 'loggedIn', 'Bearer bad.token.here').ctx)).rejects.toBeInstanceOf(UnauthorizedException);
		expect(verify).toHaveBeenCalledWith('bad.token.here', expect.any(Date));
		expect(headers['www-authenticate']).toBe(`Bearer resource_metadata="${METADATA}", error="invalid_token"`);
	});

	it('검증한 토큰의 사용자를 request.actor에 넣는다', async () => {
		const { guard, contextFor } = setup();
		const { ctx, request } = contextFor(Routes, 'loggedIn', 'bearer good.token.value');
		expect(await guard.canActivate(ctx)).toBe(true);
		expect(request.actor).toEqual(ACTOR);
	});
});
