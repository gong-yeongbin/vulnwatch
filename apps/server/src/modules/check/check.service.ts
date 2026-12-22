import { Inject, Injectable } from '@nestjs/common';
import { isValidNpmName } from '@/common/npm/npm-name';
import { type PackageRequest, checkPackage } from './domain/check-package';
import { type RuntimeRequest, checkRuntimeEol, checkRuntimeVulnerabilities, majorOf, runtimeTargets } from './domain/check-runtime';
import { type Finding, sortFindings } from './domain/finding';
import { ADVISORY_READER, type AdvisoryReader } from './ports/advisory.reader';
import { RUNTIME_ADVISORY_READER, type RuntimeAdvisoryReader } from './ports/runtime-advisory.reader';

@Injectable()
export class CheckService {
	constructor(
		@Inject(ADVISORY_READER) private readonly advisories: AdvisoryReader,
		@Inject(RUNTIME_ADVISORY_READER) private readonly runtimeAdvisories: RuntimeAdvisoryReader,
	) {}

	// 이름 규칙에 맞지 않는 패키지는 버린다. runtime이 있으면 형식에 맞는 Node.js 버전마다 취약점(정확한 버전만)·지원 종료도 본다.
	// 문제 있는 항목만 정렬해서 돌려준다. OSV·CISA KEV·Node.js 보안 데이터(DB)만 본다
	async check(packages: PackageRequest[], runtime?: RuntimeRequest, now = new Date()): Promise<Finding[]> {
		const requests = [...new Map(packages.filter((p) => isValidNpmName(p.name)).map((p) => [`${p.name}@${p.version ?? ''}`, p])).values()];
		const advisories = await this.advisories.findByPackages([...new Set(requests.map((p) => p.name))]);
		const findings = requests.flatMap((p) =>
			checkPackage(
				p,
				advisories.filter((a) => a.package === p.name),
			),
		);
		return sortFindings([...findings, ...(await this.checkRuntime(runtime, now))]);
	}

	private async checkRuntime(runtime: RuntimeRequest | undefined, now: Date): Promise<Finding[]> {
		const targets = runtimeTargets(runtime);
		if (targets.length === 0) return [];
		const advisories = targets.some((t) => t.exact) ? await this.runtimeAdvisories.findAll() : [];
		const results = await Promise.all(
			targets.map(async (target) => [
				...checkRuntimeVulnerabilities(target, advisories),
				...checkRuntimeEol(target, await this.runtimeAdvisories.findReleaseEnd(`v${majorOf(target)}`), now),
			]),
		);
		return results.flat();
	}
}
