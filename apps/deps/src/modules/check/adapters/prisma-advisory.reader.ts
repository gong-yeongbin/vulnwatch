import { Injectable } from '@nestjs/common';
import { PrismaService } from '@/infra/prisma/prisma.service';
import type { Advisory } from '../domain/check-package';
import type { AdvisoryReader } from '../ports/advisory.reader';

const isCve = (value: string) => value.startsWith('CVE-');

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

		// 취약점 id별 CVE(id 자신이 CVE일 수도 있다)
		const cvesOf = new Map(rows.map(({ vulnerability: v }) => [v.id, [v.id, ...v.aliases.map((a) => a.alias)].filter(isCve)]));
		const cves = [...new Set([...cvesOf.values()].flat())];
		const scores = cves.length === 0 ? [] : await this.prisma.epss.findMany({ where: { cve: { in: cves } }, select: { cve: true, score: true } });
		const scoreOf = new Map(scores.map((s) => [s.cve, s.score]));
		const epssOf = (id: string) => {
			const found = (cvesOf.get(id) ?? []).flatMap((cve) => scoreOf.get(cve) ?? []);
			return found.length > 0 ? Math.max(...found) : null;
		};

		return rows.map(({ vulnerability: v, ...range }) => ({
			id: v.id,
			package: range.package,
			malicious: v.malicious,
			severity: v.severity,
			epss: epssOf(v.id),
			range: { introduced: range.introduced, fixed: range.fixed, last_affected: range.last_affected, versions: range.versions },
		}));
	}
}
