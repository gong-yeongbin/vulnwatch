import { randomUUID } from 'node:crypto';
import { Injectable } from '@nestjs/common';
import { ValkeyService } from '@/infra/valkey/valkey.service';
import type { CollectLock } from '../ports/collect.lock';

export const COLLECT_LOCK_KEY = 'vulnwatch:lock:collect';
// 수집이 이보다 오래 걸릴 일은 없다. 락을 잡은 서버가 죽어도 이 시간이 지나면 다음 실행이 잡는다
export const COLLECT_LOCK_TTL_MS = 60 * 60 * 1000;

// 내가 잡은 락일 때만 지운다(만료 뒤 다른 서버가 잡은 락을 지우지 않게)
const RELEASE = "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end";

@Injectable()
export class ValkeyCollectLock implements CollectLock {
	constructor(private readonly valkey: ValkeyService) {}

	async runExclusive(task: () => Promise<void>): Promise<boolean> {
		const token = randomUUID();
		if ((await this.valkey.set(COLLECT_LOCK_KEY, token, 'PX', COLLECT_LOCK_TTL_MS, 'NX')) !== 'OK') return false;
		try {
			await task();
		} finally {
			await this.valkey.eval(RELEASE, 1, COLLECT_LOCK_KEY, token);
		}
		return true;
	}
}
