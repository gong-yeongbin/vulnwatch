import type { ConfigService } from '@nestjs/config';
import type { LoginState, Session, SessionStore } from '@/modules/account/ports/session.store';
import type { GoogleProfile, User, UserRepository } from '@/modules/account/ports/user.repository';
import type { ClientRepository, OAuthClient } from '@/modules/oauth/ports/client.repository';
import { CLI_CLIENT_ID, GRANT_DEVICE_CODE, GRANT_REFRESH_TOKEN } from '@/modules/oauth/ports/client.repository';
import type { AuthCodeGrant, DeviceGrant, GrantStore, PollState } from '@/modules/oauth/ports/grant.store';
import type { RefreshTokenRepository, RefreshTokenRow } from '@/modules/oauth/ports/refresh-token.repository';
import type { KeyRotationLock, SigningKeyRepository, StoredSigningKey } from '@/modules/oauth/ports/signing-key.repository';
import { SigningKeyService } from '@/modules/oauth/signing-key.service';
import { TokenService } from '@/modules/oauth/token.service';

// OAuth 서비스 유닛 테스트용 메모리 구현. 실제 Prisma·Valkey 어댑터는 adapters/*.spec.ts가 따로 본다

export const PUBLIC_URL = 'http://localhost:3002';

export const configOf = (values: Record<string, string> = {}) =>
	({
		getOrThrow: (key: string) => {
			const value = values[key] ?? { VULNWATCH_PUBLIC_URL: PUBLIC_URL }[key];
			if (value === undefined) throw new Error(`설정 없음: ${key}`);
			return value;
		},
	}) as unknown as ConfigService;

export class MemoryUsers implements UserRepository {
	readonly rows: (User & { sub: string })[] = [];

	upsertGoogle(profile: GoogleProfile): Promise<User> {
		let row = this.rows.find((candidate) => candidate.sub === profile.sub);
		if (!row) {
			row = { id: this.rows.length + 1, email: profile.email, sub: profile.sub };
			this.rows.push(row);
		}
		row.email = profile.email;
		return Promise.resolve({ id: row.id, email: row.email });
	}

	findById(id: number): Promise<User | null> {
		const row = this.rows.find((candidate) => candidate.id === id);
		return Promise.resolve(row ? { id: row.id, email: row.email } : null);
	}
}

export class MemoryClients implements ClientRepository {
	readonly rows: OAuthClient[] = [
		{ id: CLI_CLIENT_ID, client_name: 'vulnwatch CLI', redirect_uris: [], grant_types: [GRANT_DEVICE_CODE, GRANT_REFRESH_TOKEN], created_at: new Date(0) },
	];

	create(client: Omit<OAuthClient, 'created_at'>): Promise<OAuthClient> {
		const row = { ...client, created_at: new Date('2026-12-10T00:00:00Z') };
		this.rows.push(row);
		return Promise.resolve(row);
	}

	findById(id: string): Promise<OAuthClient | null> {
		return Promise.resolve(this.rows.find((row) => row.id === id) ?? null);
	}
}

export class MemoryRefreshTokens implements RefreshTokenRepository {
	readonly rows: (RefreshTokenRow & { token_hash: string })[] = [];

	create(row: { token_hash: string; family_id: string; user_id: number; client_id: string; expires_at: Date }): Promise<void> {
		this.rows.push({ ...row, id: BigInt(this.rows.length + 1), used_at: null, revoked_at: null });
		return Promise.resolve();
	}

	findByHash(tokenHash: string): Promise<RefreshTokenRow | null> {
		return Promise.resolve(this.rows.find((row) => row.token_hash === tokenHash) ?? null);
	}

	markUsed(id: bigint, now: Date): Promise<boolean> {
		const row = this.rows.find((candidate) => candidate.id === id);
		if (!row || row.used_at) return Promise.resolve(false);
		row.used_at = now;
		return Promise.resolve(true);
	}

	revokeFamily(familyId: string, now: Date): Promise<void> {
		for (const row of this.rows) if (row.family_id === familyId && !row.revoked_at) row.revoked_at = now;
		return Promise.resolve();
	}
}

export class MemorySigningKeys implements SigningKeyRepository {
	rows: StoredSigningKey[] = [];

	listUsable(retiredAfter: Date): Promise<StoredSigningKey[]> {
		const usable = this.rows.filter((row) => row.retired_at === null || row.retired_at > retiredAfter);
		return Promise.resolve([...usable].sort((a, b) => b.created_at.getTime() - a.created_at.getTime()));
	}

	rotate(next: Omit<StoredSigningKey, 'retired_at'>, now: Date, retiredBefore: Date): Promise<void> {
		for (const row of this.rows) if (row.retired_at === null) row.retired_at = now;
		this.rows.push({ ...next, retired_at: null });
		this.rows = this.rows.filter((row) => row.retired_at === null || row.retired_at >= retiredBefore);
		return Promise.resolve();
	}
}

export const freeLock: KeyRotationLock = {
	runExclusive: async (task) => {
		await task();
		return true;
	},
};

// 수명은 기록만 한다. 만료는 테스트가 expire()로 흉내 낸다
export class MemoryGrantStore implements GrantStore {
	readonly codes = new Map<string, AuthCodeGrant>();
	readonly devices = new Map<string, DeviceGrant>();
	readonly userCodes = new Map<string, string>();
	readonly claimed = new Set<string>();
	readonly polls = new Map<string, PollState>();
	readonly failures = new Map<string, number>();
	readonly revoked = new Set<string>();
	readonly ttls = new Map<string, number>();

	saveAuthCode(code: string, grant: AuthCodeGrant, ttlSec: number): Promise<void> {
		this.codes.set(code, grant);
		this.ttls.set(`code:${code}`, ttlSec);
		return Promise.resolve();
	}

	takeAuthCode(code: string): Promise<AuthCodeGrant | null> {
		const grant = this.codes.get(code) ?? null;
		this.codes.delete(code);
		return Promise.resolve(grant);
	}

	saveDevice(deviceCode: string, userCode: string, grant: DeviceGrant, ttlSec: number): Promise<void> {
		this.devices.set(deviceCode, grant);
		this.userCodes.set(userCode, deviceCode);
		this.ttls.set(`device:${deviceCode}`, ttlSec);
		return Promise.resolve();
	}

	findDevice(deviceCode: string): Promise<DeviceGrant | null> {
		return Promise.resolve(this.devices.get(deviceCode) ?? null);
	}

	findDeviceByUserCode(userCode: string): Promise<{ ref: string; grant: DeviceGrant } | null> {
		const ref = this.userCodes.get(userCode);
		const grant = ref === undefined ? undefined : this.devices.get(ref);
		return Promise.resolve(ref !== undefined && grant ? { ref, grant } : null);
	}

	decideDevice(ref: string, userCode: string, grant: DeviceGrant): Promise<void> {
		this.devices.set(ref, grant);
		this.userCodes.delete(userCode);
		return Promise.resolve();
	}

	claimDevice(deviceCode: string): Promise<boolean> {
		if (this.claimed.has(deviceCode)) return Promise.resolve(false);
		this.claimed.add(deviceCode);
		return Promise.resolve(true);
	}

	getPollState(deviceCode: string): Promise<PollState | null> {
		return Promise.resolve(this.polls.get(deviceCode) ?? null);
	}

	setPollState(deviceCode: string, state: PollState): Promise<void> {
		this.polls.set(deviceCode, state);
		return Promise.resolve();
	}

	countFailure(subject: string): Promise<number> {
		this.failures.set(subject, (this.failures.get(subject) ?? 0) + 1);
		return Promise.resolve(this.failures.get(subject)!);
	}

	failureCount(subject: string): Promise<number> {
		return Promise.resolve(this.failures.get(subject) ?? 0);
	}

	markFamilyRevoked(familyId: string): Promise<void> {
		this.revoked.add(familyId);
		return Promise.resolve();
	}

	isFamilyRevoked(familyId: string): Promise<boolean> {
		return Promise.resolve(this.revoked.has(familyId));
	}

	// 수명이 다 된 것처럼 모든 코드를 지운다
	expire(): void {
		this.codes.clear();
		this.devices.clear();
		this.userCodes.clear();
	}
}

export class MemorySessionStore implements SessionStore {
	readonly sessions = new Map<string, Session>();
	readonly states = new Map<string, LoginState>();

	create(session: Session): Promise<string> {
		const id = `sid-${this.sessions.size + 1}`;
		this.sessions.set(id, session);
		return Promise.resolve(id);
	}

	find(id: string): Promise<Session | null> {
		return Promise.resolve(this.sessions.get(id) ?? null);
	}

	saveLoginState(state: string, value: LoginState): Promise<void> {
		this.states.set(state, value);
		return Promise.resolve();
	}

	takeLoginState(state: string): Promise<LoginState | null> {
		const value = this.states.get(state) ?? null;
		this.states.delete(state);
		return Promise.resolve(value);
	}
}

// 메모리 저장소로 묶은 키·토큰 서비스
export async function tokenServices(now = new Date()) {
	const users = new MemoryUsers();
	const clients = new MemoryClients();
	const refreshTokens = new MemoryRefreshTokens();
	const signingKeys = new MemorySigningKeys();
	const grants = new MemoryGrantStore();
	const keys = new SigningKeyService(signingKeys, freeLock);
	await keys.activeKey(now);
	const tokens = new TokenService(keys, refreshTokens, grants, users, configOf());
	const user = await users.upsertGoogle({ sub: 'g-1', email: 'dev@example.com', name: null });
	return { users, clients, refreshTokens, signingKeys, grants, keys, tokens, user };
}
