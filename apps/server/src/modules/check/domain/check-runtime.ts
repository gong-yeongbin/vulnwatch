import { Range, satisfies } from 'semver';
import type { Finding, RuntimeSource } from './finding';

// Node.js 코어 취약점 한 건(nodejs/security-wg). known_exploited는 cves 중 하나라도 CISA KEV에 있는지다
export type RuntimeAdvisory = { id: string; cves: string[]; vulnerable: string; patched: string | null; severity: string; known_exploited: boolean };

// 검사할 Node.js 버전 하나. exact면 x.y.z(취약점·지원 종료), 아니면 메이저만(지원 종료만)
export type RuntimeTarget = { version: string; exact: boolean; source: RuntimeSource };

export type RuntimeRequest = { node?: string; project?: { version: string; source: Exclude<RuntimeSource, 'runtime'> } };

const STRICT_SEMVER = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const MAJOR_ONLY = /^(0|[1-9]\d*)$/;

// 정식 x.y.z만(v 접두사·프리릴리스·빌드 메타·공백은 아니다). npm 판정의 느슨한 valid()와 다르다
export const isStrictSemver = (version: string): boolean => STRICT_SEMVER.test(version);

// 프로젝트 지정 버전의 형식: 정확한 x.y.z, 메이저만(숫자), 그 밖(null)
export function projectVersionKind(version: string): 'exact' | 'major' | null {
	if (isStrictSemver(version)) return 'exact';
	return MAJOR_ONLY.test(version) ? 'major' : null;
}

// 형식에 맞는 값만 검사 대상으로 고른다. node와 project가 같은 정확한 버전이면 runtime 하나만 남긴다
export function runtimeTargets(runtime?: RuntimeRequest): RuntimeTarget[] {
	const targets: RuntimeTarget[] = [];
	if (runtime?.node !== undefined && isStrictSemver(runtime.node)) targets.push({ version: runtime.node, exact: true, source: 'runtime' });
	const project = runtime?.project;
	const kind = project ? projectVersionKind(project.version) : null;
	if (project && kind && !(kind === 'exact' && targets.some((t) => t.version === project.version))) {
		targets.push({ version: project.version, exact: kind === 'exact', source: project.source });
	}
	return targets;
}

const SEVERITY: Record<string, string> = { critical: 'CRITICAL', high: 'HIGH', medium: 'MODERATE', low: 'LOW' };

export const majorOf = (target: RuntimeTarget): string => target.version.split('.')[0]!;

// patched 범위에서 요청과 같은 메이저의 하한 버전(^24.22.1 → 24.22.1). 없거나 읽을 수 없으면 null
function fixedFor(patched: string | null, major: string): string | null {
	if (!patched) return null;
	try {
		for (const comparators of new Range(patched).set) {
			for (const comparator of comparators) {
				if (comparator.operator === '>=' && String(comparator.semver.major) === major) return comparator.semver.version;
			}
		}
	} catch {
		return null;
	}
	return null;
}

// 정확한 버전이 vulnerable 범위에 들고 patched 범위에는 들지 않는 항목마다 runtime-vulnerable 한 건(피드의 vulnerable은 24.x처럼 메이저 전체다). id는 첫 CVE, 없으면 NSWG-COR-<번호>
export function checkRuntimeVulnerabilities(target: RuntimeTarget, advisories: RuntimeAdvisory[]): Finding[] {
	if (!target.exact) return [];
	return advisories
		.filter((a) => satisfies(target.version, a.vulnerable) && !(a.patched && satisfies(target.version, a.patched)))
		.map((a) => ({
			verdict: 'runtime-vulnerable' as const,
			package: 'node',
			version: target.version,
			id: a.cves[0] ?? `NSWG-COR-${a.id}`,
			severity: SEVERITY[a.severity] ?? null,
			fixed: fixedFor(a.patched, majorOf(target)),
			known_exploited: a.known_exploited,
			source: target.source,
		}));
}

// 서울 날짜(YYYY-MM-DD). 서울은 서머타임이 없다
const seoulDate = (now: Date): string => new Date(now.getTime() + 9 * 60 * 60 * 1000).toISOString().slice(0, 10);

// 메이저의 지원 종료일(end, 일정에 없으면 null)이 오늘(서울)보다 앞이면 runtime-eol 한 건. end와 같은 날은 아직 지원 중이다
export function checkRuntimeEol(target: RuntimeTarget, end: Date | null, now: Date): Finding[] {
	if (!end || end.toISOString().slice(0, 10) >= seoulDate(now)) return [];
	return [{ verdict: 'runtime-eol', package: 'node', version: target.version, id: null, severity: null, fixed: null, known_exploited: false, source: target.source }];
}
