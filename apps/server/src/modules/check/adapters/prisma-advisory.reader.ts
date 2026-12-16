import { Injectable } from '@nestjs/common';
import { PrismaService } from '@/infra/prisma/prisma.service';
import type { Advisory } from '../domain/check-package';
import type { AdvisoryReader } from '../ports/advisory.reader';

@Injectable()
export class PrismaAdvisoryReader implements AdvisoryReader {
	constructor(private readonly prisma: PrismaService) {}

	async findByPackages(names: string[]): Promise<Advisory[]> {
		if (names.length === 0) return [];
		const rows = await this.prisma.affected_ranges.findMany({
			where: { package: { in: names }, vulnerability: { withdrawn: null } },
			select: {
				package: true,
				introduced: true,
				fixed: true,
				last_affected: true,
				versions: true,
				vulnerability: { select: { id: true, severity: true, malicious: true, aliases: { select: { alias: true } } } },
			},
		});

		// id·별칭(CVE)을 한 번에 KEV에서 찾는다. KEV는 FK 없는 별도 테이블이다
		const namesOf = (v: (typeof rows)[number]['vulnerability']) => [v.id, ...v.aliases.map((a) => a.alias)];
		const candidates = [...new Set(rows.flatMap((row) => namesOf(row.vulnerability)))];
		const exploited = new Set(
			candidates.length === 0 ? [] : (await this.prisma.known_exploited_cves.findMany({ where: { cve: { in: candidates } }, select: { cve: true } })).map((row) => row.cve),
		);

		return rows.map(({ vulnerability: v, ...range }) => ({
			id: v.id,
			package: range.package,
			malicious: v.malicious,
			known_exploited: namesOf(v).some((name) => exploited.has(name)),
			severity: v.severity,
			range: { introduced: range.introduced, fixed: range.fixed, last_affected: range.last_affected, versions: range.versions },
		}));
	}
}
