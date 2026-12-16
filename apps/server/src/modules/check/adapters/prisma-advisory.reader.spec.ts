import { ConfigService } from '@nestjs/config';
import { PrismaService } from '@/infra/prisma/prisma.service';
import { PrismaAdvisoryReader } from './prisma-advisory.reader';

// 실제 vulnwatch database에서 본다(`pnpm docker:up && pnpm db:deploy` 선행). 이 파일이 만든 행만 지운다
describe('PrismaAdvisoryReader (통합)', () => {
	const prisma = new PrismaService(new ConfigService({ DATABASE_URL: process.env.DATABASE_URL }));
	const reader = new PrismaAdvisoryReader(prisma);
	const IDS = ['GHSA-test-read-0001', 'GHSA-test-read-0002', 'GHSA-test-read-0003', 'MAL-test-read-1', 'CVE-2099-0003'];
	const modified = new Date('2026-12-01T00:00:00Z');
	const KEV = ['CVE-2099-0002', 'CVE-2099-0003'];
	// 이 파일이 넣은 KEV 행만 지운다(수집 통합 테스트·e2e는 테이블 전체를 비운다)
	const cleanup = async () => {
		await prisma.vulnerabilities.deleteMany({ where: { id: { in: IDS } } });
		await prisma.known_exploited_cves.deleteMany({ where: { cve: { in: KEV } } });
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
		// GHSA-test-read-0001의 별칭 하나와 id 자체가 CVE인 레코드가 KEV에 있다
		await prisma.known_exploited_cves.createMany({ data: KEV.map((cve) => ({ cve, date_added: modified })) });
	});

	afterAll(async () => {
		await cleanup();
		await prisma.$disconnect();
	});

	it('이름으로 영향 범위 행을 찾고, 철회된 것은 뺀다. id·별칭 중 하나라도 KEV에 있으면 known_exploited (T18)', async () => {
		const found = await reader.findByPackages(['deps-test-reader', 'deps-test-evil', 'deps-test-none']);
		const sorted = found.sort((a, b) => `${a.id}${a.range.versions.join()}`.localeCompare(`${b.id}${b.range.versions.join()}`));

		expect(sorted).toEqual([
			{ id: 'CVE-2099-0003', package: 'deps-test-evil', malicious: false, known_exploited: true, severity: null, range: { introduced: '0', fixed: null, last_affected: null, versions: [] } },
			{ id: 'GHSA-test-read-0001', package: 'deps-test-reader', malicious: false, known_exploited: true, severity: 'HIGH', range: { introduced: '0', fixed: '1.0.0', last_affected: null, versions: [] } },
			{ id: 'GHSA-test-read-0001', package: 'deps-test-reader', malicious: false, known_exploited: true, severity: 'HIGH', range: { introduced: null, fixed: null, last_affected: null, versions: ['2.0.0'] } },
			{ id: 'MAL-test-read-1', package: 'deps-test-evil', malicious: true, known_exploited: false, severity: null, range: { introduced: '0', fixed: null, last_affected: null, versions: [] } },
		]);
	});

	it('이름이 없으면 조회하지 않고 빈 목록', async () => {
		expect(await reader.findByPackages([])).toEqual([]);
		expect(await reader.findByPackages(['deps-test-none'])).toEqual([]);
	});
});
