import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { ConfigService } from '@nestjs/config';
import { sha256Hex } from '@/common/crypto/token';
import { CipherService } from '@/infra/cipher/cipher.service';
import { PrismaService } from '@/infra/prisma/prisma.service';
import { ValkeyService } from '@/infra/valkey/valkey.service';
import { CLI_CLIENT_ID } from '../ports/client.repository';
import type { DeviceGrant } from '../ports/grant.store';
import { PrismaClientRepository } from './prisma-client.repository';
import { PrismaRefreshTokenRepository } from './prisma-refresh-token.repository';
import { PrismaSigningKeyRepository } from './prisma-signing-key.repository';
import { deviceKey, userCodeKey, ValkeyGrantStore } from './valkey-grant.store';
import { KEY_ROTATION_LOCK_KEY, ValkeyKeyRotationLock } from './valkey-key-rotation.lock';

// docker compose의 postgres(vulnwatch database)·valkey(1번) 위에서 본다(`pnpm docker:up` 선행).
// signing_keys는 비우고 쓴다(로컬 서버의 서명 키도 지워진다. 다음 기동 때 새로 만든다)
describe('oauth 어댑터 (통합)', () => {
	const config = new ConfigService({ DATABASE_URL: process.env.DATABASE_URL, REDIS_URL: process.env.REDIS_URL, ENCRYPTION_KEY: process.env.ENCRYPTION_KEY });
	const prisma = new PrismaService(config);
	const valkey = new ValkeyService(config);
	const sub = `test-oauth-${randomUUID()}`;
	const subB = `test-oauth-b-${randomUUID()}`;
	const subC = `test-oauth-c-${randomUUID()}`;
	let userId: number;
	let userB: number;
	let userC: number;

	beforeAll(async () => {
		await prisma.onModuleInit();
		await valkey.onModuleInit();
		userId = (await prisma.users.create({ data: { google_sub: sub, email: 'oauth@example.com' } })).id;
		userB = (await prisma.users.create({ data: { google_sub: subB, email: 'oauth-b@example.com' } })).id;
		userC = (await prisma.users.create({ data: { google_sub: subC, email: 'oauth-c@example.com' } })).id;
		await prisma.signing_keys.deleteMany();
	});
	afterAll(async () => {
		// 리프레시 토큰은 사용자를 지우면 함께 지워진다(onDelete: Cascade)
		await prisma.users.deleteMany({ where: { google_sub: { in: [sub, subB, subC] } } });
		await prisma.oauth_clients.deleteMany({ where: { id: { startsWith: 'test-' } } });
		await prisma.signing_keys.deleteMany();
		await prisma.onModuleDestroy();
		await valkey.onModuleDestroy();
	});

	it('마이그레이션이 CLI 클라이언트(device_code·refresh_token)만 남겨 두었다. redirect_uris 컬럼은 없다', async () => {
		const clients = new PrismaClientRepository(prisma);
		expect(await clients.findById(CLI_CLIENT_ID)).toMatchObject({ grant_types: ['urn:ietf:params:oauth:grant-type:device_code', 'refresh_token'] });
		expect(await clients.findById('none')).toBeNull();
		const columns = await prisma.$queryRaw<{ column_name: string }[]>`SELECT column_name FROM information_schema.columns WHERE table_name = 'oauth_clients'`;
		expect(columns.map((c) => c.column_name).sort()).toEqual(['client_name', 'created_at', 'grant_types', 'id']);
	});

	it('리프레시 토큰은 해시만 저장한다. 원문 컬럼이 없고 계열·폐기 시각 컬럼이 있다 (T65)', async () => {
		const columns = await prisma.$queryRaw<{ column_name: string }[]>`SELECT column_name FROM information_schema.columns WHERE table_name = 'refresh_tokens'`;
		expect(columns.map((c) => c.column_name).sort()).toEqual(['client_id', 'created_at', 'expires_at', 'family_id', 'id', 'revoked_at', 'token_hash', 'used_at', 'user_id']);

		const repository = new PrismaRefreshTokenRepository(prisma);
		const family = randomUUID();
		const raw = `raw-${randomUUID()}`;
		await repository.create({ token_hash: sha256Hex(raw), family_id: family, user_id: userId, client_id: CLI_CLIENT_ID, expires_at: new Date(Date.now() + 60_000) });
		const row = await repository.findByHash(sha256Hex(raw));
		expect(row).toMatchObject({ family_id: family, user_id: userId, client_id: CLI_CLIENT_ID, used_at: null, revoked_at: null });
		expect(row).not.toHaveProperty('token_hash');
		expect(JSON.stringify(await prisma.refresh_tokens.findMany({ where: { family_id: family } }), (_k, v: unknown) => (typeof v === 'bigint' ? String(v) : v))).not.toContain(raw);
		expect(await repository.findByHash('none')).toBeNull();
	});

	it('사용 처리는 동시에 와도 한 번만 성공하고, 계열 폐기는 계열의 모든 행에 시각을 찍는다 (T79)', async () => {
		const repository = new PrismaRefreshTokenRepository(prisma);
		const family = randomUUID();
		for (const raw of ['r1', 'r2']) {
			await repository.create({ token_hash: sha256Hex(`${family}${raw}`), family_id: family, user_id: userId, client_id: CLI_CLIENT_ID, expires_at: new Date(Date.now() + 60_000) });
		}
		const r1 = (await repository.findByHash(sha256Hex(`${family}r1`)))!;
		const now = new Date();
		expect((await Promise.all([repository.markUsed(r1.id, now), repository.markUsed(r1.id, now)])).sort()).toEqual([false, true]);

		await repository.revokeFamily(family, now);
		const rows = await prisma.refresh_tokens.findMany({ where: { family_id: family } });
		expect(rows).toHaveLength(2);
		expect(rows.every((row) => row.revoked_at !== null)).toBe(true);
	});

	it('만료 행 삭제는 그 사용자의 expires_at <= now 행만 지운다. 만료 전 used·revoked 행과 다른 사용자의 행은 남는다 (T1)', async () => {
		const repository = new PrismaRefreshTokenRepository(prisma);
		const now = new Date();
		const family = randomUUID();
		const at = (ms: number) => new Date(now.getTime() + ms);
		const rows = [
			{ key: '1', user_id: userId, family_id: family, expires_at: at(-1) },
			{ key: '2', user_id: userId, family_id: family, expires_at: now },
			{ key: '3', user_id: userId, family_id: family, expires_at: at(60_000), used_at: now },
			{ key: '4', user_id: userId, family_id: family, expires_at: at(60_000), revoked_at: now },
			{ key: '5', user_id: userId, family_id: randomUUID(), expires_at: at(-1) },
			{ key: '6', user_id: userB, family_id: randomUUID(), expires_at: at(-1) },
		];
		const hash = (key: string) => sha256Hex(`${family}-${key}`);
		await prisma.refresh_tokens.createMany({ data: rows.map(({ key, ...row }) => ({ ...row, token_hash: hash(key), client_id: CLI_CLIENT_ID })) });

		expect(await repository.deleteExpiredByUser(userId, now)).toBeUndefined();
		const left = await prisma.refresh_tokens.findMany({ where: { token_hash: { in: rows.map((row) => hash(row.key)) } } });
		expect(left.map((row) => row.token_hash).sort()).toEqual(['3', '4', '6'].map(hash).sort());
		for (const key of ['1', '2', '5']) expect(await repository.findByHash(hash(key))).toBeNull();
	});

	it('만료 행 삭제는 지울 행이 없어도 오류 없이 끝나고, 만료 전 행은 그대로 둔다 (T2)', async () => {
		const repository = new PrismaRefreshTokenRepository(prisma);
		const now = new Date();
		await expect(repository.deleteExpiredByUser(userC, now)).resolves.toBeUndefined();
		expect(await prisma.refresh_tokens.count({ where: { user_id: userC } })).toBe(0);

		const tokenHash = sha256Hex(`c-${randomUUID()}`);
		await repository.create({ token_hash: tokenHash, family_id: randomUUID(), user_id: userC, client_id: CLI_CLIENT_ID, expires_at: new Date(now.getTime() + 60_000) });
		await expect(repository.deleteExpiredByUser(userC, now)).resolves.toBeUndefined();
		expect(await prisma.refresh_tokens.count({ where: { user_id: userC } })).toBe(1);
		expect(await repository.findByHash(tokenHash)).not.toBeNull();
	});

	it('서명 키: 개인 JWK는 암호화해 두고 꺼낼 때 푼다. 교체하면 이전 키에 retired_at이 찍히고 오래된 키는 지운다', async () => {
		const repository = new PrismaSigningKeyRepository(prisma, new CipherService(config));
		const t0 = new Date('2026-12-10T00:00:00Z');
		const jwk = (kid: string) => ({ kid, public_jwk: { kty: 'EC', kid }, private_jwk: { kty: 'EC', d: `secret-${kid}` } });
		await repository.rotate({ ...jwk('k1'), created_at: t0 }, t0, new Date(0));
		const stored = await prisma.signing_keys.findUniqueOrThrow({ where: { kid: 'k1' } });
		expect(stored.private_jwk_enc).not.toContain('secret');
		expect(await repository.listUsable(new Date(0))).toEqual([{ ...jwk('k1'), created_at: t0, retired_at: null }]);

		const t1 = new Date(t0.getTime() + 1000);
		await repository.rotate({ ...jwk('k2'), created_at: t1 }, t1, new Date(0));
		expect((await repository.listUsable(new Date(0))).map((key) => [key.kid, key.retired_at])).toEqual([
			['k2', null],
			['k1', t1],
		]);
		// retiredAfter 이전에 교체된 키는 목록에서 빠진다
		expect((await repository.listUsable(t1)).map((key) => key.kid)).toEqual(['k2']);

		// 다음 교체 때 retiredBefore보다 먼저 교체된 키(k1)를 지운다
		const t2 = new Date(t1.getTime() + 1000);
		await repository.rotate({ ...jwk('k3'), created_at: t2 }, t2, t2);
		expect((await prisma.signing_keys.findMany({ orderBy: { kid: 'asc' } })).map((key) => key.kid)).toEqual(['k2', 'k3']);
	});

	it('키 교체 락은 한 곳만 잡는다', async () => {
		const lock = new ValkeyKeyRotationLock(valkey);
		await valkey.del(KEY_ROTATION_LOCK_KEY);
		let runs = 0;
		const task = async () => {
			runs++;
			await sleep(30);
		};
		expect((await Promise.all([lock.runExclusive(task), lock.runExclusive(task)])).sort()).toEqual([false, true]);
		expect(runs).toBe(1);
		expect(await valkey.exists(KEY_ROTATION_LOCK_KEY)).toBe(0);
	});

	it('기기 코드: 사용자 코드로 찾고, 승인을 기록하면 사용자 코드는 지우되 기기 코드는 남은 수명을 지킨다. 토큰은 한 번만 (T82)', async () => {
		const grants = new ValkeyGrantStore(valkey);
		const deviceCode = `dev-${randomUUID()}`;
		const userCode = randomUUID().slice(0, 8).toUpperCase();
		const grant: DeviceGrant = { client_id: CLI_CLIENT_ID, status: 'pending', user_id: null, user_agent: 'ua', ip: '1', created_at: 'now' };
		await grants.saveDevice(deviceCode, userCode, grant, 600);
		expect(await valkey.get(userCodeKey(userCode))).toBe(deviceKey(deviceCode));
		expect(userCodeKey(userCode)).not.toContain(userCode);
		expect(await grants.findDevice(deviceCode)).toEqual(grant);

		const found = (await grants.findDeviceByUserCode(userCode))!;
		await grants.decideDevice(found.ref, userCode, { ...grant, status: 'approved', user_id: 9 });
		expect(await grants.findDevice(deviceCode)).toMatchObject({ status: 'approved', user_id: 9 });
		expect(await valkey.ttl(deviceKey(deviceCode))).toBeGreaterThan(590);
		expect(await grants.findDeviceByUserCode(userCode)).toBeNull();
		expect(await grants.findDeviceByUserCode('NOPE')).toBeNull();

		expect(await grants.claimDevice(deviceCode, 600)).toBe(true);
		expect(await grants.claimDevice(deviceCode, 600)).toBe(false);

		expect(await grants.getPollState(deviceCode)).toBeNull();
		await grants.setPollState(deviceCode, { interval: 10, last_ms: 5 }, 600);
		expect(await grants.getPollState(deviceCode)).toEqual({ interval: 10, last_ms: 5 });

		// 사용자 코드 키만 남고 기기 레코드가 사라진 경우
		await grants.saveDevice(`${deviceCode}-2`, `${userCode}2`, grant, 600);
		await valkey.del(deviceKey(`${deviceCode}-2`));
		expect(await grants.findDeviceByUserCode(`${userCode}2`)).toBeNull();
	});

	it('실패 횟수와 폐기한 계열', async () => {
		const grants = new ValkeyGrantStore(valkey);
		const subject = `user:${randomUUID()}`;
		expect(await grants.failureCount(subject)).toBe(0);
		expect(await grants.countFailure(subject, 600)).toBe(1);
		expect(await grants.countFailure(subject, 600)).toBe(2);
		expect(await grants.failureCount(subject)).toBe(2);

		const family = randomUUID();
		expect(await grants.isFamilyRevoked(family)).toBe(false);
		await grants.markFamilyRevoked(family, 3600);
		expect(await grants.isFamilyRevoked(family)).toBe(true);
		expect(await valkey.ttl(`vulnwatch:oauth:revoked-family:${family}`)).toBeGreaterThan(3590);
	});
});
