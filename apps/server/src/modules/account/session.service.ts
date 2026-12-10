import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { parseCookies, serializeCookie } from '@/common/http/cookies';
import { headerOf, type HttpRequest } from '@/common/http/request';
import { publicUrlOf } from '@/common/public-url';
import { type Session, SESSION_STORE, type SessionStore } from './ports/session.store';

export const SESSION_COOKIE = 'vulnwatch_session';
// 세션은 로그인 뒤 동의·승인을 마칠 때까지만 쓴다(작업 41 결정)
export const SESSION_TTL_SEC = 60 * 60;

// 브라우저 세션 쿠키를 만들고 읽는다. https 주소에서만 Secure를 붙인다(로컬 http 개발에서는 브라우저가 Secure 쿠키를 저장하지 않는다)
@Injectable()
export class SessionService {
	readonly secure: boolean;

	constructor(
		@Inject(SESSION_STORE) private readonly store: SessionStore,
		config: ConfigService,
	) {
		this.secure = publicUrlOf(config).startsWith('https:');
	}

	// Set-Cookie 헤더 값을 돌려준다
	async start(session: Session): Promise<string> {
		const id = await this.store.create(session, SESSION_TTL_SEC);
		return serializeCookie(SESSION_COOKIE, id, { maxAgeSec: SESSION_TTL_SEC, path: '/', secure: this.secure });
	}

	// 쿠키의 세션. 없거나 만료면 null
	async current(request: HttpRequest): Promise<Session | null> {
		const id = parseCookies(headerOf(request, 'cookie'))[SESSION_COOKIE];
		return id ? this.store.find(id) : null;
	}
}
