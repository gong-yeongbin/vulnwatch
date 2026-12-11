import { z } from 'zod';
import { isValidNpmName } from '@/common/npm/npm-name';

// OSV 레코드 하나를 DB에 넣을 형태로 바꾼 것. 영향 범위는 npm 패키지 것만 남긴다.
export type AffectedRange = { package: string; introduced: string | null; fixed: string | null; last_affected: string | null; versions: string[] };
export type Vulnerability = {
	id: string;
	summary: string | null;
	details: string | null;
	severity: string | null;
	malicious: boolean;
	published: Date | null;
	modified: Date;
	withdrawn: Date | null;
	ranges: AffectedRange[];
	aliases: string[];
};

const event = z.object({ introduced: z.string().optional(), fixed: z.string().optional(), last_affected: z.string().optional() });
const affected = z.object({
	package: z.object({ name: z.string(), ecosystem: z.string() }),
	ranges: z.array(z.object({ type: z.string(), events: z.array(event) })).optional(),
	versions: z.array(z.string()).optional(),
});
const timestamp = z.string().refine((value) => !Number.isNaN(Date.parse(value)));
const record = z.object({
	id: z.string().min(1),
	modified: timestamp,
	published: timestamp.optional(),
	withdrawn: timestamp.optional(),
	summary: z.string().optional(),
	details: z.string().optional(),
	aliases: z.array(z.string()).optional(),
	affected: z.array(affected).min(1),
	database_specific: z.object({ severity: z.string().optional() }).optional(),
});

// 별칭 중 CVE·GHSA만 둔다. CVE·GHSA 어느 쪽으로도 상세를 찾는다
const ALIAS = /^(CVE|GHSA)-/;

// OSV SEMVER 이벤트를 (introduced, fixed | last_affected) 한 쌍씩 편다. 닫히지 않은 introduced는 끝이 열린 범위다
function toRanges(name: string, events: z.infer<typeof event>[]): AffectedRange[] {
	const ranges: AffectedRange[] = [];
	let introduced: string | null = null;
	for (const e of events) {
		if (e.introduced !== undefined) {
			introduced = e.introduced;
		} else if (introduced !== null && (e.fixed !== undefined || e.last_affected !== undefined)) {
			ranges.push({ package: name, introduced, fixed: e.fixed ?? null, last_affected: e.last_affected ?? null, versions: [] });
			introduced = null;
		}
	}
	if (introduced !== null) ranges.push({ package: name, introduced, fixed: null, last_affected: null, versions: [] });
	return ranges;
}

// 악성 신고도 OSV에 적힌 범위·버전을 그대로 둔다(특정 버전만 감염된 정상 패키지가 많다. chalk@5.6.1 등).
// 범위·버전이 하나도 없는 악성 신고만 패키지 전체로 본다
function toAffected(entry: z.infer<typeof affected>, malicious: boolean): AffectedRange[] {
	const name = entry.package.name;
	const ranges = (entry.ranges ?? []).filter((range) => range.type === 'SEMVER').flatMap((range) => toRanges(name, range.events));
	if (ranges.length > 0) return ranges;
	if (entry.versions?.length) return [{ package: name, introduced: null, fixed: null, last_affected: null, versions: entry.versions }];
	if (malicious) return [{ package: name, introduced: '0', fixed: null, last_affected: null, versions: [] }];
	return [];
}

// 형식이 틀렸거나 npm 영향 범위가 하나도 없으면 null. 이름이 npm 규칙에 맞지 않는 패키지는 버린다
export function toVulnerability(raw: unknown): Vulnerability | null {
	const parsed = record.safeParse(raw);
	if (!parsed.success) return null;
	const r = parsed.data;
	const malicious = r.id.startsWith('MAL-');
	const ranges = r.affected
		.filter((entry) => entry.package.ecosystem === 'npm' && isValidNpmName(entry.package.name))
		.flatMap((entry) => toAffected(entry, malicious));
	if (ranges.length === 0) return null;

	return {
		id: r.id,
		summary: r.summary ?? null,
		details: r.details ?? null,
		severity: r.database_specific?.severity ?? null,
		malicious,
		published: r.published ? new Date(r.published) : null,
		modified: new Date(r.modified),
		withdrawn: r.withdrawn ? new Date(r.withdrawn) : null,
		ranges,
		aliases: [...new Set((r.aliases ?? []).filter((alias) => ALIAS.test(alias)))],
	};
}
