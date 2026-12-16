import { Logger } from '@nestjs/common';
import { decodeJwt, decodeProtectedHeader, generateKeyPair, SignJWT, UnsecuredJWT } from 'jose';
import { sha256Hex } from '@/common/crypto/token';
import { configOf, freeLock, MemorySigningKeys, tokenServices } from '../../../test/fakes';
import { RETIRED_KEY_GRACE_MS } from './domain/signing-key-policy';
import { CLI_CLIENT_ID } from './ports/client.repository';
import { SigningKeyService } from './signing-key.service';
import { ACCESS_TOKEN_TTL_SEC, REFRESH_TOKEN_TTL_MS, TokenService } from './token.service';

const NOW = new Date('2026-12-10T00:00:00Z');
const later = (ms: number) => new Date(NOW.getTime() + ms);
const invalidGrant = { response: { error: 'invalid_grant', error_description: '리프레시 토큰이 유효하지 않습니다.' } };

describe('SigningKeyService', () => {
	it('JWKS는 ES256 공개 키만 낸다. 개인 성분 d가 없다 (T66)', async () => {
		const { keys } = await tokenServices(NOW);
		const { keys: published } = await keys.jwks(NOW);
		expect(published).toHaveLength(1);
		for (const key of published) {
			expect(key).toMatchObject({ kty: 'EC', crv: 'P-256', alg: 'ES256', use: 'sig' });
			expect(key.kid).toEqual(expect.any(String));
			expect(key).not.toHaveProperty('d');
		}
	});

	it('키가 있으면 다시 만들지 않고, 30일이 지나면 새 키로 바꾼다', async () => {
		const { keys, signingKeys } = await tokenServices(NOW);
		const first = await keys.activeKey(later(1000));
		expect(signingKeys.rows).toHaveLength(1);
		const rotated = await keys.activeKey(later(30 * 24 * 60 * 60 * 1000));
		expect(rotated.kid).not.toBe(first.kid);
		expect(signingKeys.rows.map((row) => row.retired_at === null)).toEqual([false, true]);
	});

	it('교체 뒤 이전 토큰은 유예 시간 동안 통과하고, 새 토큰은 새 kid로 서명된다. JWKS에 두 키가 함께 있다 (T67)', async () => {
		const { keys, tokens, user } = await tokenServices(NOW);
		const before = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		const oldKid = decodeProtectedHeader(before.access_token).kid;

		await keys.rotate(later(1000));
		const after = await tokens.issue(user, CLI_CLIENT_ID, later(2000));
		expect(decodeProtectedHeader(after.access_token).kid).not.toBe(oldKid);
		expect((await keys.jwks(later(2000))).keys.map((key) => key.kid)).toContain(oldKid);
		expect((await keys.jwks(later(2000))).keys).toHaveLength(2);
		expect((await tokens.verify(before.access_token, later(3000))).ok).toBe(true);

		// 유예 시간(2시간)이 지나면 이전 키는 JWKS에서 빠진다
		expect((await keys.jwks(later(1000 + RETIRED_KEY_GRACE_MS))).keys).toHaveLength(1);
	});

	it('다른 서버가 락을 잡고 있으면 기다렸다 다시 읽고, 끝내 키가 없으면 던진다', async () => {
		const busy = { runExclusive: vi.fn(() => Promise.resolve(false)) };
		const service = new SigningKeyService(new MemorySigningKeys(), busy);
		await expect(service.activeKey(NOW)).rejects.toThrow('서명 키를 만들지 못했습니다.');
		expect(busy.runExclusive).toHaveBeenCalledTimes(10);
	}, 10_000);

	it('교체할 때가 됐지만 락을 못 잡으면 기존 키로 계속 서명한다', async () => {
		vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
		const repository = new MemorySigningKeys();
		const first = await new SigningKeyService(repository, freeLock).activeKey(NOW);
		const service = new SigningKeyService(repository, { runExclusive: () => Promise.resolve(false) });
		expect((await service.activeKey(later(31 * 24 * 60 * 60 * 1000))).kid).toBe(first.kid);
		vi.restoreAllMocks();
	}, 10_000);

	it('모르는 kid면 한 번 다시 읽고, 그래도 없으면 null', async () => {
		const repository = new MemorySigningKeys();
		const a = new SigningKeyService(repository, freeLock);
		const b = new SigningKeyService(repository, freeLock);
		await b.activeKey(NOW);
		await a.rotate(later(1000));
		const newKid = (await a.activeKey(later(1000))).kid;
		// b는 캐시에 새 키가 없지만 다시 읽어 찾는다
		expect(await b.verificationKey(newKid, later(1500))).not.toBeNull();
		expect(await b.verificationKey('unknown', later(1500))).toBeNull();
		expect(await b.verificationKey(undefined, later(1500))).toBeNull();
	});
});

describe('TokenService', () => {
	it('액세스 토큰은 ES256·aud=vulnwatch 주소·1시간, 리프레시는 DB에 해시만 30일 (T77, T65)', async () => {
		const { tokens, user, refreshTokens } = await tokenServices(NOW);
		const issued = await tokens.issue(user, CLI_CLIENT_ID, NOW);

		expect(issued).toMatchObject({ token_type: 'Bearer', expires_in: 3600 });
		expect(decodeProtectedHeader(issued.access_token)).toMatchObject({ alg: 'ES256', typ: 'at+jwt' });
		const claims = decodeJwt(issued.access_token);
		expect(claims).toMatchObject({ iss: 'http://localhost:3002', aud: 'http://localhost:3002', sub: String(user.id), email: user.email, client_id: CLI_CLIENT_ID });
		expect(claims.exp! - claims.iat!).toBe(ACCESS_TOKEN_TTL_SEC);

		const [row] = refreshTokens.rows;
		expect(row!.token_hash).toBe(sha256Hex(issued.refresh_token));
		expect(JSON.stringify(refreshTokens.rows, (_key, value: unknown) => (typeof value === 'bigint' ? String(value) : value))).not.toContain(issued.refresh_token);
		expect(row!.expires_at.getTime() - NOW.getTime()).toBe(REFRESH_TOKEN_TTL_MS);
		expect(row!.family_id).toBe(claims.sid);
	});

	it('리프레시로 새 액세스·리프레시를 받고, 이전 리프레시는 사용 처리된다(같은 계열) (T78)', async () => {
		const { tokens, user, refreshTokens } = await tokenServices(NOW);
		const r1 = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		const next = await tokens.refresh(r1.refresh_token, CLI_CLIENT_ID, later(1000));

		expect(next.refresh_token).not.toBe(r1.refresh_token);
		expect(next.access_token).not.toBe(r1.access_token);
		const [first, second] = refreshTokens.rows;
		expect(first!.used_at).toEqual(later(1000));
		expect(second!.family_id).toBe(first!.family_id);
		expect(second!.used_at).toBeNull();
	});

	it('이미 쓴 리프레시가 다시 오면 계열 전체를 폐기한다. 그 뒤 R2도 거부된다 (T79)', async () => {
		vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
		const { tokens, user, refreshTokens, grants } = await tokenServices(NOW);
		const r1 = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		const r2 = await tokens.refresh(r1.refresh_token, CLI_CLIENT_ID, later(1000));

		await expect(tokens.refresh(r1.refresh_token, CLI_CLIENT_ID, later(2000))).rejects.toMatchObject(invalidGrant);
		await expect(tokens.refresh(r2.refresh_token, CLI_CLIENT_ID, later(3000))).rejects.toMatchObject(invalidGrant);
		expect(refreshTokens.rows.every((row) => row.revoked_at !== null)).toBe(true);
		// 이미 나간 액세스 토큰도 막힌다
		expect(grants.revoked.has(refreshTokens.rows[0]!.family_id)).toBe(true);
		expect((await tokens.verify(r2.access_token, later(4000))).ok).toBe(false);
		vi.restoreAllMocks();
	});

	it('모르는·다른 클라이언트·만료·사용자 없는 리프레시는 invalid_grant', async () => {
		const { tokens, user, users } = await tokenServices(NOW);
		const issued = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		await expect(tokens.refresh('unknown', CLI_CLIENT_ID, NOW)).rejects.toMatchObject(invalidGrant);
		await expect(tokens.refresh(issued.refresh_token, 'other-client', NOW)).rejects.toMatchObject(invalidGrant);
		await expect(tokens.refresh(issued.refresh_token, CLI_CLIENT_ID, later(REFRESH_TOKEN_TTL_MS))).rejects.toMatchObject(invalidGrant);

		const ghost = await tokens.issue({ id: 999, email: 'ghost@example.com' }, CLI_CLIENT_ID, NOW);
		await expect(tokens.refresh(ghost.refresh_token, CLI_CLIENT_ID, NOW)).rejects.toMatchObject(invalidGrant);
		expect(users.rows).toHaveLength(1);
	});

	it('폐기: 리프레시든 액세스든 계열을 끊고, 모르는 토큰은 조용히 넘어간다 (T83)', async () => {
		const { tokens, user } = await tokenServices(NOW);
		const a = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		await tokens.revoke(a.refresh_token, later(1000));
		await expect(tokens.refresh(a.refresh_token, CLI_CLIENT_ID, later(2000))).rejects.toMatchObject(invalidGrant);
		expect((await tokens.verify(a.access_token, later(2000))).ok).toBe(false);

		const b = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		await tokens.revoke(b.access_token, later(1000));
		await expect(tokens.refresh(b.refresh_token, CLI_CLIENT_ID, later(2000))).rejects.toMatchObject(invalidGrant);

		await expect(tokens.revoke('nothing', NOW)).resolves.toBeUndefined();
	});

	it('정상 토큰은 사용자 정보를 돌려준다', async () => {
		const { tokens, user } = await tokenServices(NOW);
		const { access_token: token } = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		const verified = await tokens.verify(token, later(1000));
		expect(verified).toEqual({ ok: true, actor: { user_id: user.id, email: user.email, client_id: CLI_CLIENT_ID, family_id: decodeJwt(token).sid } });
	});

	it('만료·다른 aud·변조·alg none·모르는 키·다른 typ 토큰은 거부한다 (T85)', async () => {
		const { tokens, user, keys } = await tokenServices(NOW);
		const { access_token: token } = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		const key = await keys.activeKey(NOW);
		const sign = (claims: Record<string, unknown>, header: Record<string, unknown> = {}, privateKey = key.privateKey, audience = 'http://localhost:3002') =>
			new SignJWT({ email: user.email, client_id: CLI_CLIENT_ID, sid: 'f', ...claims })
				.setProtectedHeader({ alg: 'ES256', kid: key.kid, typ: 'at+jwt', ...header })
				.setIssuer('http://localhost:3002')
				.setAudience(audience)
				.setSubject(String(user.id))
				.setIssuedAt(NOW)
				.setExpirationTime(later(3600_000))
				.sign(privateKey);
		const [head, payload, signature] = token.split('.');
		const tampered = `${head}.${Buffer.from(JSON.stringify({ ...decodeJwt(token), sub: '999' })).toString('base64url')}.${signature}`;
		const other = await generateKeyPair('ES256');

		const rejected = [
			// 만료
			[token, later(ACCESS_TOKEN_TTL_SEC * 1000 + 1000)],
			// 같은 키로 서명했지만 aud가 다르다
			[await sign({}, {}, key.privateKey, 'https://other.example'), NOW],
			[tampered, NOW],
			[new UnsecuredJWT({ sub: String(user.id), email: user.email, client_id: CLI_CLIENT_ID, sid: 'f' }).setIssuer('http://localhost:3002').setAudience('http://localhost:3002').encode(), NOW],
			[await sign({}, {}, other.privateKey), NOW],
			[await sign({}, { kid: 'unknown' }), NOW],
			[await sign({}, { typ: 'JWT' }), NOW],
			[await sign({ email: 7 }), NOW],
			[`${head}.${payload}`, NOW],
		] as const;
		for (const [candidate, at] of rejected) expect((await tokens.verify(candidate, at)).ok).toBe(false);
		// 같은 도우미로 만든 정상 토큰은 통과한다(위 거부가 도우미 탓이 아니다)
		expect((await tokens.verify(token, NOW)).ok).toBe(true);
		expect((await tokens.verify(await sign({}), NOW)).ok).toBe(true);
	});

	it('폐기 확인(Valkey)이 실패하면 서명 검증 결과만으로 통과시킨다', async () => {
		vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
		const { tokens, user, grants } = await tokenServices(NOW);
		const { access_token: token } = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		vi.spyOn(grants, 'isFamilyRevoked').mockRejectedValue(new Error('down'));
		expect((await tokens.verify(token, NOW)).ok).toBe(true);
		vi.restoreAllMocks();
	});

	it('issuer는 PUBLIC_URL의 origin이다', async () => {
		const { keys, refreshTokens, grants, users, user } = await tokenServices(NOW);
		const service = new TokenService(keys, refreshTokens, grants, users, configOf({ PUBLIC_URL: 'https://vulnwatch.example.invalid/' }));
		expect(decodeJwt((await service.issue(user, CLI_CLIENT_ID, NOW)).access_token)).toMatchObject({ iss: 'https://vulnwatch.example.invalid', aud: 'https://vulnwatch.example.invalid' });
	});
});

describe('TokenService 만료 리프레시 행 정리', () => {
	const familyOf = (issued: { access_token: string }) => decodeJwt(issued.access_token).sid as string;

	it('첫 로그인 발급이 그 사용자의 만료 행을 지운다 (T3)', async () => {
		const { tokens, user, refreshTokens } = await tokenServices(NOW);
		const r1 = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		const r2 = await tokens.issue(user, CLI_CLIENT_ID, later(REFRESH_TOKEN_TTL_MS));
		expect(refreshTokens.rows).toHaveLength(1);
		expect(refreshTokens.rows[0]!.token_hash).toBe(sha256Hex(r2.refresh_token));
		expect(refreshTokens.rows[0]!.family_id).not.toBe(familyOf(r1));
	});

	it('refresh 발급도 그 사용자의 다른 계열 만료 행(expires_at == now)을 지운다 (T4)', async () => {
		const { tokens, user, refreshTokens } = await tokenServices(NOW);
		const a1 = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		const b1 = await tokens.issue(user, CLI_CLIENT_ID, later(1000));
		const next = await tokens.refresh(b1.refresh_token, CLI_CLIENT_ID, later(REFRESH_TOKEN_TTL_MS));
		expect(next.refresh_token).toEqual(expect.any(String));
		expect(refreshTokens.rows.find((row) => row.token_hash === sha256Hex(a1.refresh_token))).toBeUndefined();
		const b1Row = refreshTokens.rows.find((row) => row.token_hash === sha256Hex(b1.refresh_token));
		expect(b1Row!.used_at).toEqual(later(REFRESH_TOKEN_TTL_MS));
		expect(refreshTokens.rows.find((row) => row.token_hash === sha256Hex(next.refresh_token))!.family_id).toBe(b1Row!.family_id);
		expect(refreshTokens.rows).toHaveLength(2);
	});

	it('만료 전 used·revoked 행과 다른 사용자의 행은 남기고, 다른 클라이언트의 만료 행은 지운다 (T5)', async () => {
		const { tokens, user, refreshTokens } = await tokenServices(NOW);
		const insert = async (key: string, row: { user_id: number; client_id: string; expires_at: Date }) => {
			await refreshTokens.create({ ...row, token_hash: key, family_id: `f-${key}` });
			return refreshTokens.rows.find((candidate) => candidate.token_hash === key)!;
		};
		const alive = later(REFRESH_TOKEN_TTL_MS + 60_000);
		const a = await insert('a', { user_id: user.id, client_id: CLI_CLIENT_ID, expires_at: alive });
		a.used_at = NOW;
		const b = await insert('b', { user_id: user.id, client_id: CLI_CLIENT_ID, expires_at: alive });
		b.revoked_at = NOW;
		await insert('c', { user_id: user.id, client_id: 'other-client', expires_at: NOW });
		await insert('d', { user_id: 999, client_id: CLI_CLIENT_ID, expires_at: NOW });

		await tokens.issue(user, CLI_CLIENT_ID, later(REFRESH_TOKEN_TTL_MS));
		const left = (key: string) => refreshTokens.rows.find((row) => row.token_hash === key);
		expect(left('c')).toBeUndefined();
		expect(left('a')!.used_at).toEqual(NOW);
		expect(left('b')!.revoked_at).toEqual(NOW);
		expect(left('d')).toBeDefined();
		expect(refreshTokens.rows).toHaveLength(4);
	});

	it('삭제는 새 행을 만들기 전에 user.id·now로 한 번 불린다 (T6)', async () => {
		const { tokens, user, refreshTokens } = await tokenServices(NOW);
		const deleteSpy = vi.spyOn(refreshTokens, 'deleteExpiredByUser');
		const createSpy = vi.spyOn(refreshTokens, 'create');
		await tokens.issue(user, CLI_CLIENT_ID, NOW);
		expect(deleteSpy).toHaveBeenCalledTimes(1);
		expect(deleteSpy).toHaveBeenCalledWith(user.id, NOW);
		expect(deleteSpy.mock.invocationCallOrder[0]!).toBeLessThan(createSpy.mock.invocationCallOrder[0]!);
		vi.restoreAllMocks();
	});

	it('삭제가 실패하면 발급이 같은 오류로 실패하고 새 행은 만들지 않는다 (T7)', async () => {
		const { tokens, user, refreshTokens } = await tokenServices(NOW);
		const r1 = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		vi.spyOn(refreshTokens, 'deleteExpiredByUser').mockRejectedValue(new Error('db down'));
		await expect(tokens.issue(user, CLI_CLIENT_ID, later(1000))).rejects.toThrow('db down');
		await expect(tokens.refresh(r1.refresh_token, CLI_CLIENT_ID, later(2000))).rejects.toThrow('db down');
		expect(refreshTokens.rows).toHaveLength(1);
		// refresh는 발급 전에 사용 처리를 한다(지금 순서 그대로)
		expect(refreshTokens.rows[0]!.used_at).toEqual(later(2000));
		vi.restoreAllMocks();
	});

	it('정리할 때 로그를 남기지 않는다 (T8)', async () => {
		const { tokens, user, keys, refreshTokens } = await tokenServices(NOW);
		await tokens.issue(user, CLI_CLIENT_ID, NOW);
		// 리프레시 수명과 키 교체 주기가 둘 다 30일이라 교체(로그)를 먼저 끝낸다
		await keys.activeKey(later(REFRESH_TOKEN_TTL_MS));
		const spies = (['log', 'warn', 'error', 'debug'] as const).map((level) => vi.spyOn(Logger.prototype, level));
		await tokens.issue(user, CLI_CLIENT_ID, later(REFRESH_TOKEN_TTL_MS));
		expect(refreshTokens.rows).toHaveLength(1);
		for (const spy of spies) expect(spy).not.toHaveBeenCalled();
		vi.restoreAllMocks();
	});

	it('행이 지워진 만료 토큰으로 refresh하면 계열 폐기 없이 invalid_grant (T9)', async () => {
		const { tokens, user, grants } = await tokenServices(NOW);
		const r1 = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		const r2 = await tokens.issue(user, CLI_CLIENT_ID, later(REFRESH_TOKEN_TTL_MS));
		await expect(tokens.refresh(r1.refresh_token, CLI_CLIENT_ID, later(REFRESH_TOKEN_TTL_MS + 1000))).rejects.toMatchObject(invalidGrant);
		expect(grants.revoked.has(familyOf(r1))).toBe(false);
		expect((await tokens.verify(r2.access_token, later(REFRESH_TOKEN_TTL_MS + 1000))).ok).toBe(true);
	});

	it('다른 발급이 끼어도 만료 전 재사용은 계열을 폐기한다 (T10)', async () => {
		vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
		const { tokens, user, refreshTokens, grants } = await tokenServices(NOW);
		const r1 = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		await tokens.refresh(r1.refresh_token, CLI_CLIENT_ID, later(1000));
		const fresh = await tokens.issue(user, CLI_CLIENT_ID, later(2000));
		await expect(tokens.refresh(r1.refresh_token, CLI_CLIENT_ID, later(3000))).rejects.toMatchObject(invalidGrant);
		const family = familyOf(r1);
		expect(refreshTokens.rows.filter((row) => row.family_id === family).every((row) => row.revoked_at !== null)).toBe(true);
		expect(grants.revoked.has(family)).toBe(true);
		expect(refreshTokens.rows.filter((row) => row.family_id === familyOf(fresh)).every((row) => row.revoked_at === null)).toBe(true);
		vi.restoreAllMocks();
	});

	it('행이 지워진 만료 리프레시 토큰으로 revoke하면 아무것도 폐기하지 않고 성공한다 (T11)', async () => {
		const { tokens, user, refreshTokens, grants } = await tokenServices(NOW);
		const r1 = await tokens.issue(user, CLI_CLIENT_ID, NOW);
		const r2 = await tokens.issue(user, CLI_CLIENT_ID, later(REFRESH_TOKEN_TTL_MS));
		await expect(tokens.revoke(r1.refresh_token, later(REFRESH_TOKEN_TTL_MS + 1000))).resolves.toBeUndefined();
		expect(grants.revoked.has(familyOf(r1))).toBe(false);
		expect(refreshTokens.rows.find((row) => row.token_hash === sha256Hex(r2.refresh_token))!.revoked_at).toBeNull();
		expect((await tokens.verify(r2.access_token, later(REFRESH_TOKEN_TTL_MS + 2000))).ok).toBe(true);
	});
});
