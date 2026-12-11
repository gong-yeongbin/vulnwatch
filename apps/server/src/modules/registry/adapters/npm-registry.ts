import { Injectable, Logger } from '@nestjs/common';
import { HttpsClient } from '@/infra/https/https.client';
import { ValkeyService } from '@/infra/valkey/valkey.service';
import { type RegistryInfo, isRecent, parseRegistryDoc, parseWeeklyDownloads } from '../domain/registry-info';
import type { PackageRegistry } from '../ports/package-registry';

export const REGISTRY_URL = 'https://registry.npmjs.org';
export const DOWNLOADS_URL = 'https://api.npmjs.org/downloads/point/last-week';
// 검사 요청 안에서 기다리는 시간. 넘으면 판정 없이 통과시킨다(fail-open)
export const REGISTRY_TIMEOUT_MS = 3000;
export const FOUND_TTL_SEC = 60 * 60;
// 새로 등록된 이름이 빨리 보이게 "없음"은 짧게 둔다
export const MISSING_TTL_SEC = 10 * 60;
export const registryCacheKey = (name: string) => `vulnwatch:registry:${name}`;

type Cached = { status: 'missing' } | { status: 'found'; versions: string[]; latest: string | null; createdAt: string | null; weeklyDownloads: number | null };

// npm registry 조회. 결과는 Valkey에 캐시한다. 장애(5xx·시간 초과·형식 오류)는 unknown이고 캐시하지 않는다.
// 다운로드 수는 생성 30일 이내 패키지만 묻는다(의심 판정에만 쓴다). 다운로드 API는 요청이 몰리면 429로 막아서,
// 모든 패키지에 물으면 실패한 결과가 캐시되지 않고 다음 검사도 다시 묻게 된다
@Injectable()
export class NpmRegistry implements PackageRegistry {
	private readonly logger = new Logger(NpmRegistry.name);

	constructor(
		private readonly https: HttpsClient,
		private readonly valkey: ValkeyService,
	) {}

	async lookup(name: string, now = new Date()): Promise<RegistryInfo> {
		const cached = await this.readCache(name);
		if (cached) return cached;

		const info = await this.fetch(name, now);
		// 새 패키지인데 다운로드 수를 받지 못한 결과는 장애로 보고 캐시하지 않는다(1시간 동안 의심 판정이 빠지지 않게)
		const downloadsFailed = info.status === 'found' && info.weeklyDownloads === null && isRecent(info.createdAt, now);
		if (info.status === 'missing' || (info.status === 'found' && !downloadsFailed)) await this.writeCache(name, info);
		return info;
	}

	private async fetch(name: string, now: Date): Promise<RegistryInfo> {
		const options = { timeoutMs: REGISTRY_TIMEOUT_MS };
		try {
			// scope 이름의 /는 registry 경로에서 %2F로 쓴다
			const doc = await this.https.find(`${REGISTRY_URL}/${name.replace('/', '%2F')}`, options);
			if (!doc) return { status: 'missing' };
			const parsed = parseRegistryDoc(await doc.json());
			const weeklyDownloads = isRecent(parsed.createdAt, now) ? await this.weeklyDownloads(name, options) : null;
			return { status: 'found', ...parsed, weeklyDownloads };
		} catch (error) {
			this.logger.warn(`npm registry 조회 실패(${name}): ${(error as Error).message}`);
			return { status: 'unknown' };
		}
	}

	// 다운로드 API가 실패하면 null(의심 판정을 하지 않는다). 404는 다운로드 기록이 없는 것이라 0이다
	private async weeklyDownloads(name: string, options: { timeoutMs: number }): Promise<number | null> {
		try {
			const response = await this.https.find(`${DOWNLOADS_URL}/${name}`, options);
			return response ? parseWeeklyDownloads(await response.json()) : 0;
		} catch (error) {
			this.logger.warn(`npm 다운로드 수 조회 실패(${name}): ${(error as Error).message}`);
			return null;
		}
	}

	// Valkey 오류는 캐시가 없는 것처럼 지나간다
	private async readCache(name: string): Promise<RegistryInfo | null> {
		try {
			const raw = await this.valkey.get(registryCacheKey(name));
			if (raw === null) return null;
			const cached = JSON.parse(raw) as Cached;
			if (cached.status === 'missing') return cached;
			return { ...cached, createdAt: cached.createdAt === null ? null : new Date(cached.createdAt) };
		} catch (error) {
			this.logger.warn(`registry 캐시 읽기 실패(${name}): ${(error as Error).message}`);
			return null;
		}
	}

	private async writeCache(name: string, info: Exclude<RegistryInfo, { status: 'unknown' }>): Promise<void> {
		const ttl = info.status === 'found' ? FOUND_TTL_SEC : MISSING_TTL_SEC;
		try {
			await this.valkey.set(registryCacheKey(name), JSON.stringify(info), 'EX', ttl);
		} catch (error) {
			this.logger.warn(`registry 캐시 쓰기 실패(${name}): ${(error as Error).message}`);
		}
	}
}
