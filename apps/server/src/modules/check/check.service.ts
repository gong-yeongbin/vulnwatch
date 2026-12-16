import { Inject, Injectable } from '@nestjs/common';
import { isValidNpmName } from '@/common/npm/npm-name';
import { type PackageRequest, checkPackage } from './domain/check-package';
import { type Finding, sortFindings } from './domain/finding';
import { ADVISORY_READER, type AdvisoryReader } from './ports/advisory.reader';

@Injectable()
export class CheckService {
	constructor(@Inject(ADVISORY_READER) private readonly advisories: AdvisoryReader) {}

	// 이름 규칙에 맞지 않는 패키지는 버린다. 문제 있는 항목만 정렬해서 돌려준다. OSV·CISA KEV 데이터(DB)만 본다
	async check(packages: PackageRequest[]): Promise<Finding[]> {
		const requests = [...new Map(packages.filter((p) => isValidNpmName(p.name)).map((p) => [`${p.name}@${p.version ?? ''}`, p])).values()];
		const advisories = await this.advisories.findByPackages([...new Set(requests.map((p) => p.name))]);
		const findings = requests.flatMap((p) =>
			checkPackage(
				p,
				advisories.filter((a) => a.package === p.name),
			),
		);
		return sortFindings(findings);
	}
}
