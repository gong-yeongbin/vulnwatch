import { SetMetadata } from '@nestjs/common';

export const IS_PUBLIC = 'auth:public';
export const AUTHENTICATED = 'auth:authenticated';

// 인증 없이 호출할 수 있는 라우트
export const Public = () => SetMetadata(IS_PUBLIC, true);

// 로그인이 필요한 라우트. 토큰 검증은 단계 4(인증)에서 붙는다.
export const Authenticated = () => SetMetadata(AUTHENTICATED, true);
