import { Inject, Injectable } from '@nestjs/common';
import { isValidNpmName } from '@/common/npm/npm-name';
import type { RegistryInfo } from '@/modules/registry/domain/registry-info';
import { PACKAGE_REGISTRY, type PackageRegistry } from '@/modules/registry/ports/package-registry';
import { type PackageRequest, checkPackage } from './domain/check-package';
import { type Finding, sortFindings } from './domain/finding';
import { ADVISORY_READER, type AdvisoryReader } from './ports/advisory.reader';

// 한 요청에서 registry에 동시에 보내는 조회 수
export const REGISTRY_CONCURRENCY = 10;

@Injectable()
export class CheckService {
	constructor(
		@Inject(ADVISORY_READER) private readonly advisories: AdvisoryReader,
		@Inject(PACKAGE_REGISTRY) private readonly registry: PackageRegistry,
	) {}

	// 이름 규칙에 맞지 않는 패키지는 버린다. 문제 있는 항목만 정렬해서 돌려준다
	async check(packages: PackageRequest[], now = new Date()): Promise<Finding[]> {
		const requests = [...new Map(packages.filter((p) => isValidNpmName(p.name)).map((p) => [`${p.name}@${p.version ?? ''}`, p])).values()];
		const names = [...new Set(requests.map((p) => p.name))];
		const [registry, advisories] = await Promise.all([this.lookupAll(names), this.advisories.findByPackages(names)]);

		const findings = requests.flatMap((p) =>
			checkPackage(
				p,
				registry.get(p.name)!,
				advisories.filter((a) => a.package === p.name),
				now,
			),
		);
		return sortFindings(findings);
	}

	private async lookupAll(names: string[]): Promise<Map<string, RegistryInfo>> {
		const result = new Map<string, RegistryInfo>();
		const queue = [...names];
		const worker = async () => {
			for (let name = queue.shift(); name !== undefined; name = queue.shift()) result.set(name, await this.registry.lookup(name));
		};
		await Promise.all(Array.from({ length: Math.min(REGISTRY_CONCURRENCY, names.length) }, worker));
		return result;
	}
}
