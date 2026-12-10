import { ConfigService } from '@nestjs/config';
import { PrismaService } from '@/infra/prisma/prisma.service';
import { PrismaAdvisoryReader } from './prisma-advisory.reader';

// 실제 vulnwatch database에서 본다(`pnpm docker:up && pnpm db:deploy` 선행). 이 파일이 만든 행만 지운다
describe('PrismaAdvisoryReader (통합)', () => {
	const prisma = new PrismaService(new ConfigService({ DATABASE_URL: process.env.DATABASE_URL }));
	const reader = new PrismaAdvisoryReader(prisma);
	const IDS = ['GHSA-test-read-0001', 'GHSA-test-read-0002', 'GHSA-test-read-0003', 'MAL-test-read-1', 'CVE-2099-0003'];
	const CVES = ['CVE-2099-0001', 'CVE-2099-0002', 'CVE-2099-0003'];
	const modified = new Date('2026-12-01T00:00:00Z');
	const cleanup = async () => {
		await prisma.vulnerabilities.deleteMany({ where: { id: { in: IDS } } });
		await prisma.epss.deleteMany({ where: { cve: { in: CVES } } });
	};

	beforeAll(async () => {
		await cleanup();
		await prisma.vulnerabilities.create({
			data: {
				id: 'GHSA-test-read-0001',
				severity: 'HIGH',
				modified,
				aliases: { create: [{ alias: 'CVE-2099-0001' }, { alias: 'CVE-2099-0002' }, { alias: 'GHSA-other' }] },
				affected_ranges: {
					create: [
						{ package: 'deps-test-reader', introduced: '0', fixed: '1.0.0' },
						{ package: 'deps-test-reader', versions: ['2.0.0'] },
					],
				},
			},
		});
		// 철회된 취약점은 빠진다
		await prisma.vulnerabilities.create({
			data: { id: 'GHSA-test-read-0002', modified, withdrawn: modified, affected_ranges: { create: [{ package: 'deps-test-reader', introduced: '0' }] } },
		});
		await prisma.vulnerabilities.create({ data: { id: 'MAL-test-read-1', malicious: true, modified, affected_ranges: { create: [{ package: 'deps-test-evil', introduced: '0' }] } } });
		// id 자체가 CVE인 레코드
		await prisma.vulnerabilities.create({ data: { id: 'CVE-2099-0003', modified, affected_ranges: { create: [{ package: 'deps-test-evil', introduced: '0' }] } } });
		await prisma.epss.createMany({
			data: [
				{ cve: 'CVE-2099-0001', score: 0.2, percentile: 0.5, score_date: modified },
				{ cve: 'CVE-2099-0002', score: 0.7, percentile: 0.9, score_date: modified },
				{ cve: 'CVE-2099-0003', score: 0.3, percentile: 0.6, score_date: modified },
			],
		});
	});

	afterAll(async () => {
		await cleanup();
		await prisma.$disconnect();
	});

	it('이름으로 영향 범위 행을 찾고, CVE 별칭의 EPSS 중 가장 높은 점수를 붙인다. 철회된 것은 뺀다', async () => {
		const found = await reader.findByPackages(['deps-test-reader', 'deps-test-evil', 'deps-test-none']);
		const sorted = found.sort((a, b) => `${a.id}${a.range.versions.join()}`.localeCompare(`${b.id}${b.range.versions.join()}`));

		expect(sorted).toEqual([
			{ id: 'CVE-2099-0003', package: 'deps-test-evil', malicious: false, severity: null, epss: 0.3, range: { introduced: '0', fixed: null, last_affected: null, versions: [] } },
			{ id: 'GHSA-test-read-0001', package: 'deps-test-reader', malicious: false, severity: 'HIGH', epss: 0.7, range: { introduced: '0', fixed: '1.0.0', last_affected: null, versions: [] } },
			{ id: 'GHSA-test-read-0001', package: 'deps-test-reader', malicious: false, severity: 'HIGH', epss: 0.7, range: { introduced: null, fixed: null, last_affected: null, versions: ['2.0.0'] } },
			{ id: 'MAL-test-read-1', package: 'deps-test-evil', malicious: true, severity: null, epss: null, range: { introduced: '0', fixed: null, last_affected: null, versions: [] } },
		]);
	});

	it('이름이 없으면 조회하지 않고 빈 목록', async () => {
		expect(await reader.findByPackages([])).toEqual([]);
		expect(await reader.findByPackages(['deps-test-none'])).toEqual([]);
	});
});
