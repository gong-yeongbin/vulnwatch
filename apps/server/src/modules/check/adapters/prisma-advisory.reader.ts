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
				vulnerability: { select: { id: true, severity: true, malicious: true } },
			},
		});

		return rows.map(({ vulnerability: v, ...range }) => ({
			id: v.id,
			package: range.package,
			malicious: v.malicious,
			severity: v.severity,
			range: { introduced: range.introduced, fixed: range.fixed, last_affected: range.last_affected, versions: range.versions },
		}));
	}
}
