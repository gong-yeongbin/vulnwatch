import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { randomToken, safeEqual } from '@/common/crypto/token';
import { parseCookies, serializeCookie } from '@/common/http/cookies';
import { page, type PageResult } from '@/common/http/html';
import { publicUrlOf } from '@/common/public-url';
import { safeNextPath } from '@/modules/account/domain/next-path';
import { SESSION_STORE, type SessionStore } from '@/modules/account/ports/session.store';
import { USER_REPOSITORY, type UserRepository } from '@/modules/account/ports/user.repository';
import { SessionService } from '@/modules/account/session.service';
import { GOOGLE_OIDC, type GoogleOidc } from './ports/google-oidc';

// state를 이 브라우저에 묶는 쿠키. 다른 사람이 시작한 로그인의 콜백 주소를 열게 해 그 사람 계정으로 로그인시키는 공격(login CSRF)을 막는다
export const STATE_COOKIE = 'vulnwatch_login_state';
const STATE_PATH = '/auth/google';
export const LOGIN_STATE_TTL_SEC = 10 * 60;

export type LoginStart = { redirectUrl: string; cookie: string };
// 내보낼 쿠키(state 쿠키는 항상 지우고, 성공이면 세션 쿠키를 연다)와 화면. 성공이면 돌아갈 경로로 리다이렉트한다
export type LoginFinish = { cookies: string[]; result: PageResult };

const FAILED: PageResult = { kind: 'page', status: 400, html: page('로그인하지 못했습니다', '<p>로그인을 확인하지 못했습니다. 처음부터 다시 시도하세요.</p>') };

// Google 로그인. state·nonce를 만들어 보내고, 콜백에서 ID 토큰을 검증해 users를 upsert하고 세션을 연다
@Injectable()
export class GoogleLoginService {
	private readonly redirectUri: string;

	constructor(
		@Inject(GOOGLE_OIDC) private readonly oidc: GoogleOidc,
		@Inject(SESSION_STORE) private readonly store: SessionStore,
		@Inject(USER_REPOSITORY) private readonly users: UserRepository,
		private readonly sessions: SessionService,
		config: ConfigService,
	) {
		this.redirectUri = `${publicUrlOf(config)}/auth/google/callback`;
	}

	async start(next: unknown): Promise<LoginStart> {
		const state = randomToken();
		const nonce = randomToken();
		await this.store.saveLoginState(state, { nonce, next: safeNextPath(typeof next === 'string' ? next : undefined) }, LOGIN_STATE_TTL_SEC);
		return {
			redirectUrl: this.oidc.authorizationUrl({ state, nonce, redirectUri: this.redirectUri }),
			cookie: serializeCookie(STATE_COOKIE, state, { maxAgeSec: LOGIN_STATE_TTL_SEC, path: STATE_PATH, secure: this.sessions.secure }),
		};
	}

	async finish(query: { code?: unknown; state?: unknown }, cookieHeader: string | undefined): Promise<LoginFinish> {
		const cookies = [serializeCookie(STATE_COOKIE, '', { maxAgeSec: 0, path: STATE_PATH, secure: this.sessions.secure })];
		const fail: LoginFinish = { cookies, result: FAILED };
		const { code, state } = query;
		const cookieState = parseCookies(cookieHeader)[STATE_COOKIE];
		if (typeof code !== 'string' || typeof state !== 'string' || !cookieState || !safeEqual(state, cookieState)) return fail;
		const saved = await this.store.takeLoginState(state);
		if (!saved) return fail;
		const idToken = await this.oidc.exchange(code, this.redirectUri);
		const profile = idToken ? await this.oidc.verifyIdToken(idToken, saved.nonce) : null;
		if (!profile) return fail;
		const user = await this.users.upsertGoogle(profile);
		cookies.push(await this.sessions.start({ user_id: user.id, csrf: randomToken() }));
		return { cookies, result: { kind: 'redirect', url: saved.next } };
	}
}
