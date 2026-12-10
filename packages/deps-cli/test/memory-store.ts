import type { Credentials } from '../src/auth/credentials';
import type { Loaded, StoreLocation, TokenStore } from '../src/auth/token-store';

// 키체인·파일을 건드리지 않는 저장소
export class MemoryStore implements TokenStore {
	readonly filePath = '/memory/credentials.json';
	readonly entries = new Map<string, Credentials>();
	saves = 0;

	constructor(private readonly location: StoreLocation = 'file') {}

	load(server: string): Promise<Loaded | null> {
		const credentials = this.entries.get(server);
		return Promise.resolve(credentials ? { credentials, location: this.location } : null);
	}

	save(server: string, credentials: Credentials): Promise<StoreLocation> {
		this.saves++;
		this.entries.set(server, credentials);
		return Promise.resolve(this.location);
	}
}

// payload에 email을 넣은 서명 없는 JWT 모양 문자열(CLI는 서명을 검증하지 않고 표시용으로만 읽는다)
export const fakeJwt = (payload: Record<string, unknown>) => `e30.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.sig`;
