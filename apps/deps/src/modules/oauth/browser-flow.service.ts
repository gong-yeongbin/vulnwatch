import { Inject, Injectable } from '@nestjs/common';
import { safeEqual } from '@/common/crypto/token';
import type { PageResult } from '@/common/http/html';
import type { HttpRequest } from '@/common/http/request';
import type { Session } from '@/modules/account/ports/session.store';
import { USER_REPOSITORY, type UserRepository } from '@/modules/account/ports/user.repository';
import { SessionService } from '@/modules/account/session.service';
import { type AuthorizeParams, AuthorizationService } from './authorization.service';
import { DeviceService } from './device.service';
import { field, type OAuthBody } from './token-endpoint.service';
import { consentPage, deviceConfirmPage, messagePage, userCodePage } from './views';

const page = (status: number, html: string): PageResult => ({ kind: 'page', status, html });
const SESSION_EXPIRED = page(401, messagePage('다시 시도하세요', '로그인 세션이 만료됐습니다. 처음부터 다시 시도하세요.'));
const CSRF_FAILED = page(403, messagePage('요청을 처리할 수 없습니다', '화면을 새로 열어 다시 시도하세요.'));
const LOCKED = page(429, messagePage('잠시 뒤 다시 시도하세요', '코드를 여러 번 잘못 입력했습니다. 10분 뒤 다시 시도하세요.'));
// 틀린 사용자 코드는 로그인 사용자별로 센다(작업 41 아래 결정의 "세션당"을 사용자 단위로 적용. 세션을 새로 만들어 피할 수 없다). 입력·확인 두 단계가 같은 횟수를 쓴다
const failureSubject = (userId: number) => `user:${userId}`;

const asBody = (body: unknown): OAuthBody => (typeof body === 'object' && body !== null && !Array.isArray(body) ? (body as OAuthBody) : {});

// 브라우저 화면: authorize 동의, 기기 승인. 로그인 세션이 없으면 Google 로그인으로 보냈다가 돌아온다.
// 폼은 세션의 CSRF 토큰을 함께 보내야 처리한다
@Injectable()
export class BrowserFlowService {
	constructor(
		private readonly sessions: SessionService,
		private readonly authorization: AuthorizationService,
		private readonly devices: DeviceService,
		@Inject(USER_REPOSITORY) private readonly users: UserRepository,
	) {}

	async authorizePage(query: AuthorizeParams, request: HttpRequest): Promise<PageResult> {
		// 같은 이름이 여러 번 온 값(배열)은 없는 것으로 본다
		const params = Object.fromEntries(Object.entries(query ?? {}).filter(([, value]) => typeof value === 'string')) as AuthorizeParams;
		const checked = await this.authorization.check(params);
		if (checked.kind === 'error_page') return page(400, messagePage('요청을 처리할 수 없습니다', checked.message));
		if (checked.kind === 'redirect') return { kind: 'redirect', url: checked.url };
		const session = await this.sessions.current(request);
		if (!session) return this.toLogin(request);
		const email = await this.emailOf(session);
		if (!email) return this.toLogin(request);
		return page(200, consentPage(checked.request, email, session.csrf));
	}

	// 동의 폼 제출. 화면을 그린 뒤 값이 바뀌었을 수 있어 처음부터 다시 검사한다
	async authorizeSubmit(rawBody: unknown, request: HttpRequest): Promise<PageResult> {
		const body = asBody(rawBody);
		const session = await this.sessions.current(request);
		if (!session) return SESSION_EXPIRED;
		if (!safeEqual(field(body, 'csrf') ?? '', session.csrf)) return CSRF_FAILED;
		const checked = await this.authorization.check({
			response_type: 'code',
			code_challenge_method: 'S256',
			client_id: field(body, 'client_id'),
			redirect_uri: field(body, 'redirect_uri'),
			code_challenge: field(body, 'code_challenge'),
			state: field(body, 'state'),
			resource: field(body, 'resource'),
		});
		if (checked.kind === 'error_page') return page(400, messagePage('요청을 처리할 수 없습니다', checked.message));
		if (checked.kind === 'redirect') return { kind: 'redirect', url: checked.url };
		const url = field(body, 'decision') === 'approve' ? await this.authorization.approve(checked.request, session.user_id) : this.authorization.deny(checked.request);
		return { kind: 'redirect', url };
	}

	async devicePage(userCode: string | undefined, request: HttpRequest): Promise<PageResult> {
		const session = await this.sessions.current(request);
		if (!session) return this.toLogin(request);
		return page(200, userCodePage(session.csrf, typeof userCode === 'string' ? userCode.slice(0, 9) : ''));
	}

	async deviceLookup(rawBody: unknown, request: HttpRequest): Promise<PageResult> {
		const body = asBody(rawBody);
		const session = await this.sessions.current(request);
		if (!session) return SESSION_EXPIRED;
		if (!safeEqual(field(body, 'csrf') ?? '', session.csrf)) return CSRF_FAILED;
		const found = await this.devices.lookup(field(body, 'user_code') ?? '', failureSubject(session.user_id));
		if (found.status === 'locked') return LOCKED;
		if (found.status === 'not_found') return page(400, userCodePage(session.csrf, '', '코드가 맞지 않거나 만료됐습니다.'));
		const email = (await this.emailOf(session)) ?? '';
		return page(200, deviceConfirmPage(found.user_code, found.grant, email, session.csrf));
	}

	async deviceConfirm(rawBody: unknown, request: HttpRequest): Promise<PageResult> {
		const body = asBody(rawBody);
		const session = await this.sessions.current(request);
		if (!session) return SESSION_EXPIRED;
		if (!safeEqual(field(body, 'csrf') ?? '', session.csrf)) return CSRF_FAILED;
		const approve = field(body, 'decision') === 'approve';
		const decided = await this.devices.decide(field(body, 'user_code') ?? '', session.user_id, approve, failureSubject(session.user_id));
		if (decided === 'locked') return LOCKED;
		if (decided === 'not_found') {
			return page(400, messagePage('요청을 처리할 수 없습니다', '코드가 만료됐거나 이미 처리됐습니다. 터미널에서 다시 로그인하세요.'));
		}
		return approve
			? page(200, messagePage('연결했습니다', '터미널로 돌아가세요. 이 창은 닫아도 됩니다.'))
			: page(200, messagePage('거부했습니다', '기기 연결을 거부했습니다.'));
	}

	private toLogin(request: HttpRequest): PageResult {
		return { kind: 'redirect', url: `/auth/google/login?next=${encodeURIComponent(request.url)}` };
	}

	private async emailOf(session: Session): Promise<string | null> {
		return (await this.users.findById(session.user_id))?.email ?? null;
	}
}
