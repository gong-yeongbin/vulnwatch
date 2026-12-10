import { type Credentials, fromTokenResponse } from './credentials';
import { CLIENT_ID, postForm } from './oauth';
import type { TokenStore } from './token-store';

// 만료까지 이보다 적게 남았으면 요청 전에 미리 재발급한다
export const REFRESH_MARGIN_MS = 60_000;

// ok: 쓸 토큰, login: 다시 로그인해야 함(저장된 토큰 없음·리프레시 거부), unavailable: 서버에 닿지 못함(fail-open으로 건너뜀)
export type TokenResult = { kind: 'ok'; token: string } | { kind: 'login' } | { kind: 'unavailable' };

export class Session {
	private credentials: Credentials | null = null;

	constructor(
		private readonly serverUrl: string,
		private readonly store: TokenStore,
		private readonly now: () => number = Date.now,
	) {}

	async accessToken(): Promise<TokenResult> {
		this.credentials = (await this.store.load(this.serverUrl))?.credentials ?? null;
		if (!this.credentials) return { kind: 'login' };
		if (this.credentials.expires_at - this.now() > REFRESH_MARGIN_MS) return { kind: 'ok', token: this.credentials.access_token };
		return this.refresh();
	}

	// 리프레시 토큰은 매번 바뀌므로 새 묶음을 바로 저장한다
	async refresh(): Promise<TokenResult> {
		if (!this.credentials) return { kind: 'login' };
		const response = await postForm(this.serverUrl, '/oauth/token', { grant_type: 'refresh_token', refresh_token: this.credentials.refresh_token, client_id: CLIENT_ID });
		if (response.status === 0 || response.status >= 500) return { kind: 'unavailable' };
		const next = response.status === 200 ? fromTokenResponse(response.body, this.now()) : null;
		if (!next) return { kind: 'login' };
		this.credentials = next;
		await this.store.save(this.serverUrl, next);
		return { kind: 'ok', token: next.access_token };
	}
}
