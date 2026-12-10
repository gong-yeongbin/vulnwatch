import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { randomToken } from '@/common/crypto/token';
import { publicUrlOf } from '@/common/public-url';
import { USER_REPOSITORY, type UserRepository } from '@/modules/account/ports/user.repository';
import { isValidChallenge, verifyPkce } from './domain/pkce';
import { matchesRegistered } from './domain/redirect-uri';
import { acceptsResource } from './domain/resource';
import { oauthError } from './oauth-error';
import { CLIENT_REPOSITORY, type ClientRepository, GRANT_AUTHORIZATION_CODE } from './ports/client.repository';
import { GRANT_STORE, type GrantStore } from './ports/grant.store';
import { type TokenResponse, TokenService } from './token.service';

// 인가 코드 수명(계획서 6-1 "약 1분")
export const AUTH_CODE_TTL_SEC = 60;

export type AuthorizeParams = Partial<
	Record<'response_type' | 'client_id' | 'redirect_uri' | 'code_challenge' | 'code_challenge_method' | 'state' | 'resource', string>
>;
export type AuthorizeRequest = { client_id: string; client_name: string; redirect_uri: string; code_challenge: string; state?: string; resource?: string };

// client·redirect_uri를 믿을 수 없으면 리다이렉트하지 않고 오류 화면을 낸다(RFC 6749 4.1.2.1). 그 밖의 오류는 클라이언트로 돌려보낸다
export type AuthorizeCheck =
	| { kind: 'ok'; request: AuthorizeRequest }
	| { kind: 'error_page'; message: string }
	| { kind: 'redirect'; url: string };

export type CodeExchange = { code?: string; code_verifier?: string; client_id?: string; redirect_uri?: string };

// 인가 코드 + PKCE(S256만). MCP 클라이언트가 쓴다
@Injectable()
export class AuthorizationService {
	private readonly issuer: string;

	constructor(
		@Inject(CLIENT_REPOSITORY) private readonly clients: ClientRepository,
		@Inject(GRANT_STORE) private readonly grants: GrantStore,
		@Inject(USER_REPOSITORY) private readonly users: UserRepository,
		private readonly tokens: TokenService,
		config: ConfigService,
	) {
		this.issuer = publicUrlOf(config);
	}

	async check(params: AuthorizeParams): Promise<AuthorizeCheck> {
		const client = params.client_id ? await this.clients.findById(params.client_id) : null;
		if (!client || !client.grant_types.includes(GRANT_AUTHORIZATION_CODE)) return { kind: 'error_page', message: '등록되지 않은 클라이언트입니다.' };
		if (!params.redirect_uri || !matchesRegistered(params.redirect_uri, client.redirect_uris)) {
			return { kind: 'error_page', message: '등록한 redirect_uri와 다릅니다.' };
		}
		const fail = (error: string, description: string): AuthorizeCheck => ({
			kind: 'redirect',
			url: this.redirectUrl(params.redirect_uri!, { error, error_description: description, state: params.state }),
		});
		if (params.response_type !== 'code') return fail('unsupported_response_type', 'response_type은 code만 지원합니다.');
		if (params.code_challenge_method !== 'S256' || !params.code_challenge || !isValidChallenge(params.code_challenge)) {
			return fail('invalid_request', 'PKCE(code_challenge_method=S256)가 필요합니다.');
		}
		if (!acceptsResource(params.resource, this.issuer)) return fail('invalid_target', 'resource가 이 서버가 아닙니다.');
		return {
			kind: 'ok',
			request: {
				client_id: client.id,
				client_name: client.client_name,
				redirect_uri: params.redirect_uri,
				code_challenge: params.code_challenge,
				state: params.state,
				resource: params.resource,
			},
		};
	}

	// 동의하면 1회용 코드(수명 1분)를 만들어 redirect_uri로 보낸다
	async approve(request: AuthorizeRequest, userId: number): Promise<string> {
		const code = randomToken();
		await this.grants.saveAuthCode(
			code,
			{ client_id: request.client_id, redirect_uri: request.redirect_uri, code_challenge: request.code_challenge, user_id: userId },
			AUTH_CODE_TTL_SEC,
		);
		return this.redirectUrl(request.redirect_uri, { code, state: request.state });
	}

	deny(request: AuthorizeRequest): string {
		return this.redirectUrl(request.redirect_uri, { error: 'access_denied', error_description: '사용자가 거부했습니다.', state: request.state });
	}

	// 코드는 검증이 실패해도 꺼낸 순간 지워진다(같은 코드로 다시 시도할 수 없다)
	async exchange({ code, code_verifier: verifier, client_id: clientId, redirect_uri: redirectUri }: CodeExchange, now: Date): Promise<TokenResponse> {
		if (!code || !verifier || !clientId || !redirectUri) throw oauthError('invalid_request', 'code·code_verifier·client_id·redirect_uri가 필요합니다.');
		const grant = await this.grants.takeAuthCode(code);
		if (!grant || grant.client_id !== clientId || grant.redirect_uri !== redirectUri || !verifyPkce(verifier, grant.code_challenge)) {
			throw oauthError('invalid_grant', '인가 코드가 유효하지 않습니다.');
		}
		const user = await this.users.findById(grant.user_id);
		if (!user) throw oauthError('invalid_grant', '인가 코드가 유효하지 않습니다.');
		return this.tokens.issue(user, clientId, now);
	}

	// RFC 9207: 응답에 iss를 붙여 클라이언트가 다른 인가 서버의 응답과 섞지 않게 한다
	private redirectUrl(redirectUri: string, params: Record<string, string | undefined>): string {
		const url = new URL(redirectUri);
		for (const [name, value] of Object.entries(params)) if (value !== undefined) url.searchParams.set(name, value);
		url.searchParams.set('iss', this.issuer);
		return url.toString();
	}
}
