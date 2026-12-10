import { setTimeout as sleep } from 'node:timers/promises';
import { ConfigService } from '@nestjs/config';
import { ValkeyService } from '@/infra/valkey/valkey.service';
import { COLLECT_LOCK_KEY, COLLECT_LOCK_TTL_MS, ValkeyCollectLock } from './valkey-collect.lock';

// docker compose의 valkey 위에서 본다(`pnpm docker:up` 선행)
describe('ValkeyCollectLock (통합)', () => {
	const valkey = new ValkeyService(new ConfigService({ REDIS_URL: process.env.REDIS_URL }));
	const lock = new ValkeyCollectLock(valkey);

	beforeAll(() => valkey.onModuleInit());
	beforeEach(() => valkey.del(COLLECT_LOCK_KEY));
	afterAll(async () => {
		await valkey.del(COLLECT_LOCK_KEY);
		await valkey.onModuleDestroy();
	});

	it('동시에 두 번 부르면 한 번만 실행하고, 끝나면 락을 푼다', async () => {
		let runs = 0;
		let ttl = 0;
		const task = async () => {
			runs++;
			ttl = await valkey.pttl(COLLECT_LOCK_KEY);
			await sleep(50);
		};

		const results = await Promise.all([lock.runExclusive(task), lock.runExclusive(task)]);

		expect(runs).toBe(1);
		expect(results.sort()).toEqual([false, true]);
		// 락 키는 vulnwatch: 접두사이고 만료가 있다
		expect(COLLECT_LOCK_KEY.startsWith('vulnwatch:')).toBe(true);
		expect(ttl).toBeGreaterThan(0);
		expect(ttl).toBeLessThanOrEqual(COLLECT_LOCK_TTL_MS);
		expect(await valkey.exists(COLLECT_LOCK_KEY)).toBe(0);
	});

	it('작업이 실패해도 락을 풀고 예외를 그대로 낸다', async () => {
		await expect(lock.runExclusive(() => Promise.reject(new Error('boom')))).rejects.toThrow('boom');
		expect(await valkey.exists(COLLECT_LOCK_KEY)).toBe(0);
	});

	it('락을 잡은 프로세스가 죽어도 만료되면 다음 실행이 잡는다', async () => {
		// 죽은 프로세스가 남긴 락(곧 만료)
		await valkey.set(COLLECT_LOCK_KEY, 'dead-process', 'PX', 100);
		expect(await lock.runExclusive(() => Promise.resolve())).toBe(false);

		await sleep(150);
		expect(await lock.runExclusive(() => Promise.resolve())).toBe(true);
	});

	it('만료 뒤 다른 곳이 잡은 락은 지우지 않는다', async () => {
		await lock.runExclusive(async () => {
			await valkey.set(COLLECT_LOCK_KEY, 'someone-else');
		});
		expect(await valkey.get(COLLECT_LOCK_KEY)).toBe('someone-else');
	});
});
