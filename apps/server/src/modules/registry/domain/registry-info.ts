import { z } from 'zod';

// npm registry에서 본 패키지 하나. found는 버전 목록·latest·생성일·주간 다운로드, missing은 registry 404,
// unknown은 registry 장애·시간 초과(판정하지 않는다. fail-open).
// 주간 다운로드는 생성 SUSPICIOUS_MAX_AGE_DAYS일 이내 패키지만 조회한다(의심 판정에만 쓴다). 오래된 패키지·조회 실패면 null
export type RegistryInfo =
	| { status: 'found'; versions: string[]; latest: string | null; createdAt: Date | null; weeklyDownloads: number | null }
	| { status: 'missing' }
	| { status: 'unknown' };

// 의심 패키지 기준의 생성 기간(작업 23에서 정함). 이보다 오래된 패키지는 다운로드 수를 보지 않는다
export const SUSPICIOUS_MAX_AGE_DAYS = 30;
const DAY_MS = 24 * 60 * 60 * 1000;

// 생성 SUSPICIOUS_MAX_AGE_DAYS일 이내인지. 생성일을 모르면 false(의심 판정을 하지 않는다)
export const isRecent = (createdAt: Date | null, now: Date): boolean => createdAt !== null && now.getTime() - createdAt.getTime() <= SUSPICIOUS_MAX_AGE_DAYS * DAY_MS;

const registryDoc = z.object({
	'dist-tags': z.object({ latest: z.string().optional() }).partial().optional(),
	versions: z.record(z.string(), z.unknown()).optional(),
	time: z.object({ created: z.string().optional() }).catchall(z.unknown()).optional(),
});

const downloadsDoc = z.object({ downloads: z.number().int().nonnegative() });

// registry 문서(https://registry.npmjs.org/<name>)에서 쓸 값만 뽑는다. 형식이 틀리면 예외
export function parseRegistryDoc(input: unknown): { versions: string[]; latest: string | null; createdAt: Date | null } {
	const doc = registryDoc.parse(input);
	const created = doc.time?.created ? new Date(doc.time.created) : null;
	return {
		versions: Object.keys(doc.versions ?? {}),
		latest: doc['dist-tags']?.latest ?? null,
		createdAt: created && !Number.isNaN(created.getTime()) ? created : null,
	};
}

// 다운로드 수(https://api.npmjs.org/downloads/point/last-week/<name>). 형식이 틀리면 예외
export function parseWeeklyDownloads(input: unknown): number {
	return downloadsDoc.parse(input).downloads;
}
