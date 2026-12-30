import { chmod, mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { type Credentials, fromTokenResponse } from './credentials';
import { CLIENT_ID, DEVICE_CODE_GRANT, postFormUntil } from './oauth';

// 훅 로그인: 훅이 쓸 수 있는 토큰 없이(없음·만료·폐기) 불리면 Device Flow 요청을 만들어 로그인 링크(코드가 들어 있는 주소)를 안내하고 기다리지 않는다.
// 사용자가 브라우저에서 승인하면 다음 훅이 기기 코드로 토큰을 한 번 받아 본다(폴링 대신 훅마다 한 번).
// 기다리는 요청은 서버 주소별로 ~/.config/vulnwatch/pending.json(폴더 700, 파일 600)에 기기 코드·사용자 코드·주소·만료 시각(epoch ms)만 둔다
export type Pending = { device_code: string; user_code: string; url: string; expires_at: number };
// 안내할 링크. created는 이번에 새로 만들었는지(이미 안내한 요청이면 false)
export type Started = { user_code: string; url: string; created: boolean };
// linked: 토큰을 받았다, waiting: 아직 승인 전·서버에 닿지 못함, none: 기다리는 요청이 없다(없거나 만료·거부돼 지웠다)
export type LinkResult = { kind: 'linked'; credentials: Credentials } | { kind: 'waiting' } | { kind: 'none' };

const isPending = (value: unknown): value is Pending => {
	if (typeof value !== 'object' || value === null) return false;
	const entry = value as Pending;
	return typeof entry.device_code === 'string' && typeof entry.user_code === 'string' && typeof entry.url === 'string' && typeof entry.expires_at === 'number';
};

export class Link {
	private readonly dir: string;
	private readonly path: string;

	constructor(
		private readonly serverUrl: string,
		home: string,
		private readonly now: () => number,
		// 서버 응답을 기다릴 끝 시각(epoch ms). 훅만 넘긴다
		private readonly deadline = Infinity,
	) {
		this.dir = join(home, '.config', 'vulnwatch');
		this.path = join(this.dir, 'pending.json');
	}

	// 아직 유효한 요청이 있으면 그 링크를, 없으면 새로 만들어 돌려준다. 서버에 닿지 못하면 null(다음 훅에서 다시 한다)
	async start(): Promise<Started | null> {
		const pending = await this.pending();
		if (pending) return { user_code: pending.user_code, url: pending.url, created: false };
		const response = await postFormUntil(this.deadline, this.serverUrl, '/oauth/device/code', { client_id: CLIENT_ID });
		const { device_code: deviceCode, user_code: userCode, verification_uri: uri, verification_uri_complete: complete, expires_in: expiresIn } = response.body;
		if (response.status !== 200 || typeof deviceCode !== 'string' || typeof userCode !== 'string' || typeof uri !== 'string' || typeof expiresIn !== 'number') return null;
		const url = typeof complete === 'string' ? complete : uri;
		await this.write({ device_code: deviceCode, user_code: userCode, url, expires_at: this.now() + expiresIn * 1000 });
		return { user_code: userCode, url, created: true };
	}

	// 직접 로그인(vulnwatch login)으로 토큰을 받았으면 기다리던 요청을 버린다
	async clear(): Promise<void> {
		await this.write(null);
	}

	// 유효한 요청(만료 전)이 있는지. 서버에 묻지 않는다
	async pending(): Promise<Pending | null> {
		const entry = (await this.read())[this.serverUrl];
		return isPending(entry) && entry.expires_at > this.now() ? entry : null;
	}

	// 기다리는 요청으로 토큰을 한 번 받아 본다. 승인 전·간격 초과·서버 장애면 waiting, 만료·거부·잘못된 응답이면 요청을 지우고 none
	async complete(): Promise<LinkResult> {
		const pending = await this.pending();
		if (!pending) {
			await this.write(null);
			return { kind: 'none' };
		}
		const response = await postFormUntil(this.deadline, this.serverUrl, '/oauth/token', { grant_type: DEVICE_CODE_GRANT, device_code: pending.device_code, client_id: CLIENT_ID });
		const error = response.body.error;
		if (response.status === 0 || response.status >= 500 || error === 'authorization_pending' || error === 'slow_down') return { kind: 'waiting' };
		await this.write(null);
		const credentials = response.status === 200 ? fromTokenResponse(response.body, this.now()) : null;
		return credentials ? { kind: 'linked', credentials } : { kind: 'none' };
	}

	// 이 안내(login: 로그인 링크, unreachable: 서버에 닿지 못해 요청을 못 만듦)를 이 세션에서 처음 하는지.
	// 서버 주소별로 마지막에 알린 세션 ID만 ~/.config/vulnwatch/<kind>.json에 둔다
	async firstNotice(kind: 'login' | 'unreachable', sessionId: string): Promise<boolean> {
		const path = join(this.dir, `${kind}.json`);
		const entries = await this.read(path);
		if (entries[this.serverUrl] === sessionId) return false;
		await this.save(path, { ...entries, [this.serverUrl]: sessionId });
		return true;
	}

	private async read(path = this.path): Promise<Record<string, unknown>> {
		try {
			const parsed: unknown = JSON.parse(await readFile(path, 'utf8'));
			return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : {};
		} catch {
			return {};
		}
	}

	// null이면 이 서버의 요청을 지운다(다른 서버 주소의 요청은 그대로)
	private async write(pending: Pending | null): Promise<void> {
		const entries = await this.read();
		if (pending === null && !(this.serverUrl in entries)) return;
		if (pending === null) delete entries[this.serverUrl];
		else entries[this.serverUrl] = pending;
		await this.save(this.path, entries);
	}

	private async save(path: string, entries: Record<string, unknown>): Promise<void> {
		await mkdir(this.dir, { recursive: true, mode: 0o700 });
		const tmp = `${path}.${process.pid}.tmp`;
		await writeFile(tmp, `${JSON.stringify(entries)}\n`, { mode: 0o600 });
		await chmod(tmp, 0o600);
		await rename(tmp, path);
	}
}
