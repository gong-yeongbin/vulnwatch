import { Injectable } from '@nestjs/common';
import { sha256Hex } from '@/common/crypto/token';
import { ValkeyService } from '@/infra/valkey/valkey.service';
import type { AuthCodeGrant, DeviceGrant, GrantStore, PollState } from '../ports/grant.store';

// 모든 키는 vulnwatch: 접두사 + 원문의 SHA-256 해시다. 키에도 값에도 코드 원문이 남지 않는다
export const authCodeKey = (code: string) => `vulnwatch:oauth:code:${sha256Hex(code)}`;
export const deviceKey = (deviceCode: string) => `vulnwatch:oauth:device:${sha256Hex(deviceCode)}`;
export const userCodeKey = (userCode: string) => `vulnwatch:oauth:user-code:${sha256Hex(userCode)}`;
const deviceClaimKey = (deviceCode: string) => `vulnwatch:oauth:device-claimed:${sha256Hex(deviceCode)}`;
const pollKey = (deviceCode: string) => `vulnwatch:oauth:device-poll:${sha256Hex(deviceCode)}`;
const failureKey = (subject: string) => `vulnwatch:oauth:fail:${sha256Hex(subject)}`;
const revokedFamilyKey = (familyId: string) => `vulnwatch:oauth:revoked-family:${familyId}`;

const parse = <T>(raw: string | null): T | null => (raw === null ? null : (JSON.parse(raw) as T));

@Injectable()
export class ValkeyGrantStore implements GrantStore {
	constructor(private readonly valkey: ValkeyService) {}

	async saveAuthCode(code: string, grant: AuthCodeGrant, ttlSec: number): Promise<void> {
		await this.valkey.set(authCodeKey(code), JSON.stringify(grant), 'EX', ttlSec);
	}

	async takeAuthCode(code: string): Promise<AuthCodeGrant | null> {
		return parse(await this.valkey.getdel(authCodeKey(code)));
	}

	async saveDevice(deviceCode: string, userCode: string, grant: DeviceGrant, ttlSec: number): Promise<void> {
		// 사용자 코드 키의 값은 기기 코드 키(해시)다. 승인 화면은 기기 코드 원문을 모른다
		await this.valkey.multi().set(deviceKey(deviceCode), JSON.stringify(grant), 'EX', ttlSec).set(userCodeKey(userCode), deviceKey(deviceCode), 'EX', ttlSec).exec();
	}

	async findDevice(deviceCode: string): Promise<DeviceGrant | null> {
		return parse(await this.valkey.get(deviceKey(deviceCode)));
	}

	async findDeviceByUserCode(userCode: string): Promise<{ ref: string; grant: DeviceGrant } | null> {
		const ref = await this.valkey.get(userCodeKey(userCode));
		if (ref === null) return null;
		const grant = parse<DeviceGrant>(await this.valkey.get(ref));
		return grant === null ? null : { ref, grant };
	}

	async decideDevice(ref: string, userCode: string, grant: DeviceGrant): Promise<void> {
		await this.valkey.multi().set(ref, JSON.stringify(grant), 'KEEPTTL').del(userCodeKey(userCode)).exec();
	}

	async claimDevice(deviceCode: string, ttlSec: number): Promise<boolean> {
		return (await this.valkey.set(deviceClaimKey(deviceCode), '1', 'EX', ttlSec, 'NX')) === 'OK';
	}

	async getPollState(deviceCode: string): Promise<PollState | null> {
		return parse(await this.valkey.get(pollKey(deviceCode)));
	}

	async setPollState(deviceCode: string, state: PollState, ttlSec: number): Promise<void> {
		await this.valkey.set(pollKey(deviceCode), JSON.stringify(state), 'EX', ttlSec);
	}

	async countFailure(subject: string, windowSec: number): Promise<number> {
		const key = failureKey(subject);
		const count = await this.valkey.incr(key);
		if (count === 1) await this.valkey.expire(key, windowSec);
		return count;
	}

	async failureCount(subject: string): Promise<number> {
		return Number((await this.valkey.get(failureKey(subject))) ?? 0);
	}

	async markFamilyRevoked(familyId: string, ttlSec: number): Promise<void> {
		await this.valkey.set(revokedFamilyKey(familyId), '1', 'EX', ttlSec);
	}

	async isFamilyRevoked(familyId: string): Promise<boolean> {
		return (await this.valkey.exists(revokedFamilyKey(familyId))) === 1;
	}
}
