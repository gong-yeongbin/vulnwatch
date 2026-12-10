import { type ExecutionContext, ForbiddenException, UnauthorizedException } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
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

function contextFor(cls: object, handler: string): ExecutionContext {
	const target = cls as { prototype: Record<string, () => void> };
	return { getHandler: () => target.prototype[handler], getClass: () => cls } as unknown as ExecutionContext;
}

describe('AuthGuard', () => {
	const guard = new AuthGuard(new Reflector());

	it('@Public 라우트는 통과한다', () => {
		expect(guard.canActivate(contextFor(Routes, 'open'))).toBe(true);
	});

	it('클래스에 붙은 @Public도 통과한다', () => {
		expect(guard.canActivate(contextFor(PublicRoutes, 'any'))).toBe(true);
	});

	it('@Public·@Authenticated가 모두 없으면 403 forbidden (deny-by-default)', () => {
		const error = (() => {
			try {
				guard.canActivate(contextFor(Routes, 'bare'));
			} catch (thrown) {
				return thrown;
			}
		})();
		expect(error).toBeInstanceOf(ForbiddenException);
		expect((error as ForbiddenException).getResponse()).toMatchObject({ code: 'forbidden' });
	});

	it('@Authenticated 라우트는 토큰 검증이 붙기 전까지 401', () => {
		expect(() => guard.canActivate(contextFor(Routes, 'loggedIn'))).toThrow(UnauthorizedException);
	});
});
