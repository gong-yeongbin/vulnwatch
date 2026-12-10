import { randomUUID } from 'node:crypto';
import { ConfigService } from '@nestjs/config';
import { sha256Hex } from '@/common/crypto/token';
import { PrismaService } from '@/infra/prisma/prisma.service';
import { ValkeyService } from '@/infra/valkey/valkey.service';
import { PrismaUserRepository } from './prisma-user.repository';
import { loginStateKey, sessionKey, ValkeySessionStore } from './valkey-session.store';

// docker compose의 postgres(vulnwatch database)·valkey(1번) 위에서 본다(`pnpm docker:up` 선행)
describe('account 어댑터 (통합)', () => {
	const config = new ConfigService({ DATABASE_URL: process.env.DATABASE_URL, REDIS_URL: process.env.REDIS_URL });
	const prisma = new PrismaService(config);
	const valkey = new ValkeyService(config);
	const sub = `test-account-${randomUUID()}`;

	beforeAll(async () => {
		await prisma.onModuleInit();
		await valkey.onModuleInit();
	});
	afterAll(async () => {
		await prisma.users.deleteMany({ where: { google_sub: sub } });
		await prisma.onModuleDestroy();
		await valkey.onModuleDestroy();
	});

	it('같은 Google 계정은 행 하나를 갱신한다 (T72)', async () => {
		const users = new PrismaUserRepository(prisma);
		const first = await users.upsertGoogle({ sub, email: 'old@example.com', name: null });
		const second = await users.upsertGoogle({ sub, email: 'new@example.com', name: 'New' });
		expect(second).toEqual({ id: first.id, email: 'new@example.com' });
		expect(await prisma.users.count({ where: { google_sub: sub } })).toBe(1);
		expect(await users.findById(first.id)).toEqual({ id: first.id, email: 'new@example.com' });
		expect(await users.findById(-1)).toBeNull();
	});

	it('세션·로그인 state는 원문 대신 해시를 키로, vulnwatch: 접두사와 수명으로 둔다. state는 한 번만 꺼낸다', async () => {
		const store = new ValkeySessionStore(valkey);
		const id = await store.create({ user_id: 1, csrf: 'c' }, 60);
		expect(sessionKey(id)).toBe(`vulnwatch:session:${sha256Hex(id)}`);
		expect(await valkey.exists(`vulnwatch:session:${id}`)).toBe(0);
		expect(await valkey.ttl(sessionKey(id))).toBeGreaterThan(55);
		expect(await store.find(id)).toEqual({ user_id: 1, csrf: 'c' });
		expect(await store.find('missing')).toBeNull();

		await store.saveLoginState('st', { nonce: 'n', next: '/device' }, 60);
		expect(await valkey.exists(loginStateKey('st'))).toBe(1);
		expect(await store.takeLoginState('st')).toEqual({ nonce: 'n', next: '/device' });
		expect(await store.takeLoginState('st')).toBeNull();
		await valkey.del(sessionKey(id));
	});
});
