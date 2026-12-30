import { type Credentials, fromTokenResponse } from './credentials';
import type { Link } from './link';
import { CLIENT_ID, postFormUntil } from './oauth';
import { withRefreshLock } from './refresh-lock';
import type { TokenStore } from './token-store';

// 만료까지 이보다 적게 남았으면 요청 전에 미리 재발급한다
export const REFRESH_MARGIN_MS = 60_000;

// ok: 쓸 토큰, login: 다시 로그인해야 함(저장된 토큰 없음·리프레시 거부), unavailable: 서버에 닿지 못함(fail-open으로 건너뜀)
export type TokenResult = { kind: 'ok'; token: string } | { kind: 'login' } | { kind: 'unavailable' };

// 재발급 잠금. dir은 잠금 파일 폴더, waitUntil은 잠금을 기다릴 끝 시각(epoch ms)을 잠금을 잡으려는 때 계산한다
export type RefreshLock = { dir: string; waitUntil: () => number };

export class Session {
	private credentials: Credentials | null = null;
	// 이번 accessToken에서 훅 로그인 요청으로 토큰을 처음 받았는지(UserPromptSubmit이 연결 안내·미뤄 둔 검사를 한다)
	linked = false;

	constructor(
		private readonly serverUrl: string,
		private readonly store: TokenStore,
		private readonly now: () => number = Date.now,
		private readonly lock: RefreshLock | null = null,
		private readonly link: Link | null = null,
		// 재발급 응답을 기다릴 끝 시각(epoch ms). 훅만 넘긴다
		private readonly deadline = Infinity,
	) {}

	async accessToken(): Promise<TokenResult> {
		const linked = await this.open();
		if (linked) return linked;
		if (this.credentials && this.credentials.expires_at - this.now() > REFRESH_MARGIN_MS) return { kind: 'ok', token: this.credentials.access_token };
		return this.refresh();
	}

	// 저장된 토큰이 서버에서 아직 유효한지 만료 시각과 상관없이 재발급해 확인한다(폐기됐으면 login). 승인된 로그인 요청이 있으면 그 토큰을 받는다
	async verify(): Promise<TokenResult> {
		return (await this.open()) ?? this.refresh();
	}

	// 리프레시 토큰은 매번 바뀌므로 새 묶음을 바로 저장한다.
	// 잠금이 있으면 재발급 구간을 감싸고, 잠금을 얻은 뒤 저장소를 다시 읽어 다른 프로세스가 이미 갱신했으면 그 토큰을 쓴다(서버에 보내지 않음).
	// 잠금을 기다리다 시간이 지나면 unavailable(건너뜀)
	async refresh(): Promise<TokenResult> {
		if (!this.credentials) return { kind: 'login' };
		if (!this.lock) return this.renew(this.credentials);
		const current = this.credentials;
		const result = await withRefreshLock(this.lock.dir, this.lock.waitUntil(), async () => {
			const latest = (await this.store.load(this.serverUrl))?.credentials;
			if (latest && latest.refresh_token !== current.refresh_token) {
				this.credentials = latest;
				return { kind: 'ok', token: latest.access_token } as const;
			}
			return this.renew(latest ?? current);
		});
		return result === 'busy' ? { kind: 'unavailable' } : result;
	}

	// 기다리던 로그인 요청이 승인됐으면 그 토큰을 저장해 돌려주고, 아니면 저장된 토큰을 읽어 두고 null.
	// 저장된 토큰보다 먼저 본다(만료·폐기된 토큰이 남아 있어도 새 로그인이 적용되게).
	// 저장된 토큰을 이미 읽었으면 다시 묻지 않는다(한 훅에서 여러 번 불린다. 서버는 5초 안에 다시 물으면 slow_down을 준다)
	private async open(): Promise<TokenResult | null> {
		const result = this.link && !this.credentials ? await this.link.complete() : null;
		if (result?.kind === 'linked') {
			this.credentials = result.credentials;
			await this.store.save(this.serverUrl, result.credentials);
			this.linked = true;
			return { kind: 'ok', token: result.credentials.access_token };
		}
		this.credentials = (await this.store.load(this.serverUrl))?.credentials ?? null;
		return null;
	}

	private async renew(credentials: Credentials): Promise<TokenResult> {
		const response = await postFormUntil(this.deadline, this.serverUrl, '/oauth/token', { grant_type: 'refresh_token', refresh_token: credentials.refresh_token, client_id: CLIENT_ID });
		if (response.status === 0 || response.status >= 500) return { kind: 'unavailable' };
		const next = response.status === 200 ? fromTokenResponse(response.body, this.now()) : null;
		if (!next) return { kind: 'login' };
		this.credentials = next;
		await this.store.save(this.serverUrl, next);
		return { kind: 'ok', token: next.access_token };
	}
}
