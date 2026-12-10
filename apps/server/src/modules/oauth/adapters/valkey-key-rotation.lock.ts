import { randomUUID } from 'node:crypto';
import { Injectable } from '@nestjs/common';
import { ValkeyService } from '@/infra/valkey/valkey.service';
import type { KeyRotationLock } from '../ports/signing-key.repository';

export const KEY_ROTATION_LOCK_KEY = 'vulnwatch:lock:signing-key';
// 키 하나 만들고 저장하는 데 이보다 오래 걸리지 않는다. 락을 잡은 서버가 죽어도 이 시간 뒤 다른 서버가 잡는다
const TTL_MS = 30_000;

// 내가 잡은 락일 때만 지운다(collect 락과 같은 방식)
const RELEASE = "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end";

@Injectable()
export class ValkeyKeyRotationLock implements KeyRotationLock {
	constructor(private readonly valkey: ValkeyService) {}

	async runExclusive(task: () => Promise<void>): Promise<boolean> {
		const token = randomUUID();
		if ((await this.valkey.set(KEY_ROTATION_LOCK_KEY, token, 'PX', TTL_MS, 'NX')) !== 'OK') return false;
		try {
			await task();
		} finally {
			await this.valkey.eval(RELEASE, 1, KEY_ROTATION_LOCK_KEY, token);
		}
		return true;
	}
}
