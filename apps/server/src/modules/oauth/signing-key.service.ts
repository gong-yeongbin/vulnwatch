import { setTimeout as sleep } from 'node:timers/promises';
import { Inject, Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { calculateJwkThumbprint, type CryptoKey, exportJWK, generateKeyPair, importJWK, type JWK } from 'jose';
import { isPublished, needsRotation, RETIRED_KEY_GRACE_MS } from './domain/signing-key-policy';
import { KEY_ROTATION_LOCK, type KeyRotationLock, SIGNING_KEY_REPOSITORY, type SigningKeyRepository } from './ports/signing-key.repository';

export const SIGNING_ALG = 'ES256';
// 다른 서버가 키를 바꿨을 때 이 서버가 알아채는 주기. 교체된 키도 유예 시간 동안 유효해서 늦게 알아채도 괜찮다
const CACHE_MS = 60_000;
// 다른 서버가 키를 만드는 중이면(락을 못 잡으면) 잠시 기다렸다 다시 읽는다
const LOCK_WAIT_MS = 200;
const LOCK_ATTEMPTS = 10;

export type SigningKey = { kid: string; created_at: Date; retired_at: Date | null; publicJwk: JWK; publicKey: CryptoKey; privateKey: CryptoKey };

// 액세스 토큰 ES256 서명 키. 30일마다 새 키를 만들고, 교체된 키는 2시간 동안 JWKS에 남겨 이전 토큰을 검증한다
@Injectable()
export class SigningKeyService implements OnModuleInit {
	private readonly logger = new Logger(SigningKeyService.name);
	private keys: SigningKey[] = [];
	private loadedAt = 0;

	constructor(
		@Inject(SIGNING_KEY_REPOSITORY) private readonly repository: SigningKeyRepository,
		@Inject(KEY_ROTATION_LOCK) private readonly lock: KeyRotationLock,
	) {}

	// 첫 토큰 발급 전에 키를 준비한다(DB가 비어 있으면 여기서 만든다)
	async onModuleInit(): Promise<void> {
		await this.activeKey(new Date());
	}

	// 서명에 쓸 키. 없거나 교체 주기가 지났으면 새로 만든다
	async activeKey(now: Date): Promise<SigningKey> {
		let active = (await this.published(now)).find((key) => key.retired_at === null);
		if (!needsRotation(active, now)) return active!;
		for (let attempt = 0; attempt < LOCK_ATTEMPTS; attempt++) {
			const ran = await this.lock.runExclusive(async () => {
				await this.load(now);
				if (needsRotation(this.activeOf(), now)) await this.create(now);
			});
			if (!ran) await sleep(LOCK_WAIT_MS);
			await this.load(now);
			active = this.activeOf();
			if (!needsRotation(active, now)) return active!;
		}
		// 교체에 실패해도 기존 키가 있으면 그 키로 계속 서명한다
		if (active) {
			this.logger.warn('서명 키 교체에 실패해 기존 키로 서명합니다.');
			return active;
		}
		throw new Error('서명 키를 만들지 못했습니다.');
	}

	// 즉시 교체한다(교체 동작 확인용. 평소에는 activeKey가 주기를 보고 바꾼다)
	async rotate(now: Date): Promise<void> {
		await this.lock.runExclusive(() => this.create(now));
		await this.load(now);
	}

	// JWKS. 공개 성분만 낸다(public_jwk에는 개인 성분 d가 없다)
	async jwks(now: Date): Promise<{ keys: JWK[] }> {
		return { keys: (await this.published(now)).map((key) => key.publicJwk) };
	}

	// 토큰 헤더의 kid로 검증 키를 찾는다. 모르는 kid면 다른 서버가 방금 바꿨을 수 있어 한 번 다시 읽는다
	async verificationKey(kid: string | undefined, now: Date): Promise<CryptoKey | null> {
		if (!kid) return null;
		let key = (await this.published(now)).find((candidate) => candidate.kid === kid);
		if (!key) {
			await this.load(now);
			key = this.keys.find((candidate) => candidate.kid === kid && isPublished(candidate, now));
		}
		return key?.publicKey ?? null;
	}

	private activeOf(): SigningKey | undefined {
		return this.keys.find((key) => key.retired_at === null);
	}

	private async published(now: Date): Promise<SigningKey[]> {
		if (now.getTime() - this.loadedAt >= CACHE_MS || this.loadedAt > now.getTime()) await this.load(now);
		return this.keys.filter((key) => isPublished(key, now));
	}

	private async load(now: Date): Promise<void> {
		const stored = await this.repository.listUsable(new Date(now.getTime() - RETIRED_KEY_GRACE_MS));
		this.keys = await Promise.all(
			stored.map(async (key) => ({
				kid: key.kid,
				created_at: key.created_at,
				retired_at: key.retired_at,
				publicJwk: key.public_jwk,
				publicKey: (await importJWK(key.public_jwk as JWK, SIGNING_ALG)) as CryptoKey,
				privateKey: (await importJWK(key.private_jwk as JWK, SIGNING_ALG)) as CryptoKey,
			})),
		);
		this.loadedAt = now.getTime();
	}

	private async create(now: Date): Promise<void> {
		const pair = await generateKeyPair(SIGNING_ALG, { extractable: true });
		const exported = await exportJWK(pair.publicKey);
		// kid는 공개 키의 JWK thumbprint(RFC 7638). 키마다 다르고 키에서 다시 계산할 수 있다
		const kid = await calculateJwkThumbprint(exported);
		const publicJwk = { ...exported, kid, alg: SIGNING_ALG, use: 'sig' };
		await this.repository.rotate(
			{ kid, public_jwk: publicJwk, private_jwk: await exportJWK(pair.privateKey), created_at: now },
			now,
			new Date(now.getTime() - RETIRED_KEY_GRACE_MS),
		);
		this.logger.log(`서명 키를 새로 만들었습니다(kid ${kid}).`);
	}
}
