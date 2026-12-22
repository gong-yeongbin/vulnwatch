import { Injectable } from '@nestjs/common';
import { PrismaService } from '@/infra/prisma/prisma.service';
import type { NodeCoreVulnerability } from '../domain/node-core-feed';
import type { NodeRelease } from '../domain/node-schedule';
import type { NodeRuntimeRepository } from '../ports/node-runtime.repository';

@Injectable()
export class PrismaNodeRuntimeRepository implements NodeRuntimeRepository {
	constructor(private readonly prisma: PrismaService) {}

	async counts(): Promise<{ vulnerabilities: number; releases: number }> {
		const [vulnerabilities, releases] = await Promise.all([this.prisma.node_core_vulnerabilities.count(), this.prisma.node_release_schedule.count()]);
		return { vulnerabilities, releases };
	}

	async replaceAll(vulnerabilities: NodeCoreVulnerability[], releases: NodeRelease[]): Promise<void> {
		await this.prisma.$transaction([
			this.prisma.node_core_vulnerabilities.deleteMany(),
			this.prisma.node_release_schedule.deleteMany(),
			this.prisma.node_core_vulnerabilities.createMany({ data: vulnerabilities }),
			this.prisma.node_release_schedule.createMany({ data: releases.map((release) => ({ major: release.major, end_date: release.end })) }),
		]);
	}
}
