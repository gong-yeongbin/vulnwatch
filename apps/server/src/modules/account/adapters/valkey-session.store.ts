import { Injectable } from '@nestjs/common';
import { randomToken, sha256Hex } from '@/common/crypto/token';
import { ValkeyService } from '@/infra/valkey/valkey.service';
import type { LoginState, Session, SessionStore } from '../ports/session.store';

// Valkey에 TLS·AUTH가 없어 키에는 원문 대신 해시를 쓴다(계획서 6-1)
export const sessionKey = (id: string) => `vulnwatch:session:${sha256Hex(id)}`;
export const loginStateKey = (state: string) => `vulnwatch:login-state:${sha256Hex(state)}`;

@Injectable()
export class ValkeySessionStore implements SessionStore {
	constructor(private readonly valkey: ValkeyService) {}

	async create(session: Session, ttlSec: number): Promise<string> {
		const id = randomToken();
		await this.valkey.set(sessionKey(id), JSON.stringify(session), 'EX', ttlSec);
		return id;
	}

	async find(id: string): Promise<Session | null> {
		const raw = await this.valkey.get(sessionKey(id));
		return raw === null ? null : (JSON.parse(raw) as Session);
	}

	async saveLoginState(state: string, value: LoginState, ttlSec: number): Promise<void> {
		await this.valkey.set(loginStateKey(state), JSON.stringify(value), 'EX', ttlSec);
	}

	async takeLoginState(state: string): Promise<LoginState | null> {
		const raw = await this.valkey.getdel(loginStateKey(state));
		return raw === null ? null : (JSON.parse(raw) as LoginState);
	}
}
