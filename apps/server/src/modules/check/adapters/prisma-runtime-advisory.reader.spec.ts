import { ConfigService } from '@nestjs/config';
import { PrismaService } from '@/infra/prisma/prisma.service';
import { PrismaRuntimeAdvisoryReader } from './prisma-runtime-advisory.reader';

// 실제 vulnwatch_test database에서 본다. 이 파일이 만든 행만 지운다
describe('PrismaRuntimeAdvisoryReader (통합)', () => {
	const prisma = new PrismaService(new ConfigService({ DATABASE_URL: process.env.DATABASE_URL }));
	const reader = new PrismaRuntimeAdvisoryReader(prisma);
	const IDS = ['90001', '90002'];
	const KEV = ['CVE-2099-9002'];
	const MAJORS = ['v99'];
	const day = (value: string) => new Date(`${value}T00:00:00Z`);
	const cleanup = async () => {
		await prisma.node_core_vulnerabilities.deleteMany({ where: { id: { in: IDS } } });
		await prisma.known_exploited_cves.deleteMany({ where: { cve: { in: KEV } } });
		await prisma.node_release_schedule.deleteMany({ where: { major: { in: MAJORS } } });
	};

	beforeAll(async () => {
		await cleanup();
		await prisma.node_core_vulnerabilities.createMany({
			data: [
				{ id: '90001', cves: ['CVE-2099-9001', 'CVE-2099-9002'], vulnerable: '24.x', patched: '^24.22.1', severity: 'high' },
				{ id: '90002', cves: ['CVE-2099-9003'], vulnerable: '22.x', patched: null, severity: 'unknown' },
			],
		});
		await prisma.known_exploited_cves.create({ data: { cve: 'CVE-2099-9002', date_added: day('2026-01-01') } });
		await prisma.node_release_schedule.create({ data: { major: 'v99', end_date: day('2099-04-30') } });
	});

	afterAll(async () => {
		await cleanup();
		await prisma.$disconnect();
	});

	it('취약점 전부와 KEV 여부(첫 CVE가 아니어도), 메이저의 지원 종료일 (T21)', async () => {
		const mine = (await reader.findAll()).filter((a) => IDS.includes(a.id));

		expect(mine).toEqual([
			{ id: '90001', cves: ['CVE-2099-9001', 'CVE-2099-9002'], vulnerable: '24.x', patched: '^24.22.1', severity: 'high', known_exploited: true },
			{ id: '90002', cves: ['CVE-2099-9003'], vulnerable: '22.x', patched: null, severity: 'unknown', known_exploited: false },
		]);
		expect(await reader.findReleaseEnd('v99')).toEqual(day('2099-04-30'));
		expect(await reader.findReleaseEnd('v98')).toBeNull();
	});
});
