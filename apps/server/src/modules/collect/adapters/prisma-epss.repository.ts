import { Injectable } from '@nestjs/common';
import { PrismaService } from '@/infra/prisma/prisma.service';
import type { EpssFile } from '../domain/epss-csv';
import type { EpssRepository } from '../ports/epss.repository';

// 하루치가 40만 행이 넘어 나눠 넣는다
const BATCH = 5000;
const TRANSACTION = { maxWait: 60_000, timeout: 10 * 60 * 1000 };

@Injectable()
export class PrismaEpssRepository implements EpssRepository {
	constructor(private readonly prisma: PrismaService) {}

	count(): Promise<number> {
		return this.prisma.epss.count();
	}

	async replaceAll(file: EpssFile): Promise<void> {
		await this.prisma.$transaction(async (tx) => {
			await tx.epss.deleteMany();
			for (let i = 0; i < file.rows.length; i += BATCH) {
				await tx.epss.createMany({ data: file.rows.slice(i, i + BATCH).map((row) => ({ ...row, score_date: file.scoreDate })) });
			}
		}, TRANSACTION);
	}
}
