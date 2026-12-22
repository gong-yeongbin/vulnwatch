import { Injectable } from '@nestjs/common';
import { PrismaService } from '@/infra/prisma/prisma.service';
import type { RuntimeAdvisory } from '../domain/check-runtime';
import type { RuntimeAdvisoryReader } from '../ports/runtime-advisory.reader';

@Injectable()
export class PrismaRuntimeAdvisoryReader implements RuntimeAdvisoryReader {
	constructor(private readonly prisma: PrismaService) {}

	async findAll(): Promise<RuntimeAdvisory[]> {
		const rows = await this.prisma.node_core_vulnerabilities.findMany({ orderBy: { id: 'asc' } });
		// CVE를 한 번에 KEV에서 찾는다. KEV는 FK 없는 별도 테이블이다
		const candidates = [...new Set(rows.flatMap((row) => row.cves))];
		const exploited = new Set(
			candidates.length === 0 ? [] : (await this.prisma.known_exploited_cves.findMany({ where: { cve: { in: candidates } }, select: { cve: true } })).map((row) => row.cve),
		);
		return rows.map((row) => ({ ...row, known_exploited: row.cves.some((cve) => exploited.has(cve)) }));
	}

	async findReleaseEnd(major: string): Promise<Date | null> {
		return (await this.prisma.node_release_schedule.findUnique({ where: { major } }))?.end_date ?? null;
	}
}
