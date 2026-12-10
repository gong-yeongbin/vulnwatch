import { gzipSync } from 'node:zlib';
import { Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { arrayBufferOf, osvFixture, readFixture } from '../../../../test/fixtures';
import { HttpsClient } from '@/infra/https/https.client';
import { PrismaService } from '@/infra/prisma/prisma.service';
import { EpssCollectService } from '../epss-collect.service';
import { OsvImportService } from '../osv-import.service';
import { OsvUpdateService } from '../osv-update.service';
import { EPSS_URL, EpssDownloadSource } from './epss-download.source';
import { OSV_BASE_URL, OsvStorageSource } from './osv-storage.source';
import { PrismaEpssRepository } from './prisma-epss.repository';
import { OSV_CURSOR, PrismaVulnerabilityRepository } from './prisma-vulnerability.repository';

// 실제 vulnwatch database와 실제 adapter로 수집 전체를 본다. 외부 요청은 msw가 fixture로 응답한다
// (`pnpm docker:up && pnpm db:deploy` 선행). vulnerabilities·epss 테이블을 비우고 쓰므로 이 두 테이블은 이 파일만 건드린다
describe('수집 (통합)', () => {
	const prisma = new PrismaService(new ConfigService({ DATABASE_URL: process.env.DATABASE_URL }));
	const https = new HttpsClient();
	const vulnerabilities = new PrismaVulnerabilityRepository(prisma);
	const osvSource = new OsvStorageSource(https);
	const epssRepository = new PrismaEpssRepository(prisma);

	let dump = 'all.zip';
	let modified = '';
	let failingRecord: string | null = null;
	let missingRecord: string | null = null;
	let epssCsv = '';
	const server = setupServer(
		http.get(`${OSV_BASE_URL}/all.zip`, () => HttpResponse.arrayBuffer(arrayBufferOf(readFixture('osv', dump)))),
		http.get(`${OSV_BASE_URL}/modified_id.csv`, () => HttpResponse.text(modified)),
		http.get(`${OSV_BASE_URL}/:file`, ({ params }) => {
			const id = String(params.file).replace(/\.json$/, '');
			if (id === missingRecord) return new HttpResponse(null, { status: 404 });
			return id === failingRecord ? new HttpResponse(null, { status: 500 }) : HttpResponse.json(osvFixture(id) as object);
		}),
		http.get(EPSS_URL, () => HttpResponse.arrayBuffer(arrayBufferOf(gzipSync(epssCsv)))),
	);

	const snapshot = async () => ({
		vulnerabilities: await prisma.vulnerabilities.findMany({ orderBy: { id: 'asc' } }),
		ranges: await prisma.affected_ranges.count(),
		aliases: await prisma.aliases.findMany({ orderBy: { alias: 'asc' } }),
		cursor: (await prisma.collect_state.findUnique({ where: { name: OSV_CURSOR } }))?.value ?? null,
	});

	beforeAll(async () => {
		server.listen({ onUnhandledRequest: 'error' });
		vi.spyOn(Logger.prototype, 'log').mockImplementation(() => undefined);
		await prisma.vulnerabilities.deleteMany();
		await prisma.collect_state.deleteMany({ where: { name: OSV_CURSOR } });
		await prisma.epss.deleteMany();
	});

	afterAll(async () => {
		server.close();
		vi.restoreAllMocks();
		await prisma.$disconnect();
	});

	describe('OSV', () => {
		const IMPORTED_AT = new Date('2026-12-01T00:00:00Z');

		it('전체 적재: lodash와 MAL- 항목, CVE↔GHSA 별칭이 들어가고 형식 오류는 건너뛴다 (T22)', async () => {
			expect(await new OsvImportService(osvSource, vulnerabilities).importAll(IMPORTED_AT)).toEqual({ imported: 2, skipped: 2 });

			const after = await snapshot();
			expect(after.vulnerabilities.map((v) => [v.id, v.malicious, v.severity])).toEqual([
				['GHSA-p6mc-m468-83gw', false, 'HIGH'],
				['MAL-2023-1', true, null],
			]);
			expect(after.aliases).toEqual([{ vulnerability_id: 'GHSA-p6mc-m468-83gw', alias: 'CVE-2020-8203' }]);
			expect(await prisma.affected_ranges.findFirst({ where: { package: 'lodash' } })).toMatchObject({ introduced: '3.7.0', fixed: '4.17.19' });
			expect(after.cursor).toEqual(IMPORTED_AT);
		});

		it('크게 줄어든 덤프는 반영하지 않는다. 행과 반영 시각이 그대로다 (T23)', async () => {
			const before = await snapshot();
			dump = 'shrunk.zip';

			await expect(new OsvImportService(osvSource, vulnerabilities).importAll()).rejects.toThrow('OSV 덤프를 반영하지 않는다: 기존 2건 → 새 1건');
			expect(await snapshot()).toEqual(before);
		});

		it('변경분: 마지막 반영 이후 항목만 받아 upsert하고 반영 시각을 올린다 (T25)', async () => {
			// 이전 항목(GHSA-before)은 받으면 안 된다. 받으면 fixture가 없어 실패한다
			modified = ['2026-12-03T00:00:00.123456789Z,MAL-2023-1', '2026-12-02T00:00:00Z,MAL-2023-1', '2026-11-30T00:00:00Z,GHSA-before'].join('\n');
			// 개별 조회로 받은 레코드가 기존 행을 덮는지 보기 위해 기존 행을 바꿔 둔다
			await prisma.vulnerabilities.update({ where: { id: 'MAL-2023-1' }, data: { summary: 'stale' } });

			expect(await new OsvUpdateService(osvSource, vulnerabilities).update()).toEqual({ updated: 1, skipped: 0, removed: 0 });

			const after = await snapshot();
			expect(after.vulnerabilities.find((v) => v.id === 'MAL-2023-1')?.summary).toBe('Malicious code in @hyperion-util/cookies (npm)');
			expect(await prisma.affected_ranges.count({ where: { vulnerability_id: 'MAL-2023-1' } })).toBe(1);
			expect(after.cursor).toEqual(new Date('2026-12-03T00:00:00.123Z'));
		});

		it('변경분 중 하나라도 받지 못하면 기존 데이터와 반영 시각을 그대로 둔다 (T26)', async () => {
			const before = await snapshot();
			modified = ['2026-12-05T00:00:00Z,GHSA-p6mc-m468-83gw', '2026-12-04T00:00:00Z,MAL-2023-1'].join('\n');
			failingRecord = 'MAL-2023-1';

			await expect(new OsvUpdateService(osvSource, vulnerabilities).update()).rejects.toThrow('다운로드 실패(500)');
			expect(await snapshot()).toEqual(before);

			failingRecord = null;
			modified = '2026-12-05T00:00:00Z,GHSA-1,extra';
			await expect(new OsvUpdateService(osvSource, vulnerabilities).update()).rejects.toThrow('OSV 수정 목록 형식이 틀렸다');
			expect(await snapshot()).toEqual(before);
		});

		it('OSV가 지운 레코드(404)는 DB에서도 지우고 나머지는 반영한다. 반영 시각이 넘어간다', async () => {
			modified = ['2026-12-06T00:00:00Z,MAL-2023-1', '2026-12-05T00:00:00Z,GHSA-p6mc-m468-83gw'].join('\n');
			missingRecord = 'GHSA-p6mc-m468-83gw';

			expect(await new OsvUpdateService(osvSource, vulnerabilities).update()).toEqual({ updated: 1, skipped: 0, removed: 1 });

			const after = await snapshot();
			expect(after.vulnerabilities.map((v) => v.id)).toEqual(['MAL-2023-1']);
			// 영향 범위·별칭도 같이 지워진다(FK cascade)
			expect(after.aliases).toEqual([]);
			expect(await prisma.affected_ranges.count({ where: { vulnerability_id: 'GHSA-p6mc-m468-83gw' } })).toBe(0);
			expect(after.cursor).toEqual(new Date('2026-12-06T00:00:00Z'));
			missingRecord = null;
		});
	});

	describe('EPSS', () => {
		const csv = (rows: string[], header = 'cve,epss,percentile') => ['#model_version:v2026.06.15,score_date:2026-12-09T12:00:20Z', header, ...rows].join('\n');
		const collect = () => new EpssCollectService(new EpssDownloadSource(https), epssRepository).collect();
		const rows = () => prisma.epss.findMany({ orderBy: { cve: 'asc' } });

		it('새 CSV로 전체를 교체한다. 이전에만 있던 CVE는 없어진다 (T27)', async () => {
			await prisma.epss.createMany({
				data: [
					{ cve: 'CVE-2000-0001', score: 0.3, percentile: 0.3, score_date: new Date('2026-12-08') },
					{ cve: 'CVE-2020-8203', score: 0.1, percentile: 0.1, score_date: new Date('2026-12-08') },
				],
			});
			epssCsv = csv(['CVE-2020-8203,0.5,0.9', 'CVE-2021-0001,0.2,0.4']);

			expect(await collect()).toEqual({ replaced: 2 });
			expect(await rows()).toEqual([
				{ cve: 'CVE-2020-8203', score: 0.5, percentile: 0.9, score_date: new Date('2026-12-09') },
				{ cve: 'CVE-2021-0001', score: 0.2, percentile: 0.4, score_date: new Date('2026-12-09') },
			]);
		});

		it('헤더가 다르거나, 점수가 0~1 밖이거나, 크게 줄어든 CSV는 반영하지 않는다 (T28)', async () => {
			const before = await rows();

			for (const broken of [csv(['CVE-2020-8203,0.5,0.9', 'CVE-2021-0001,0.2,0.4'], 'cve,score,percentile'), csv(['CVE-2020-8203,1.5,0.9', 'CVE-2021-0001,0.2,0.4']), csv(['CVE-2020-8203,0.5,0.9'])]) {
				epssCsv = broken;
				await expect(collect()).rejects.toThrow();
				expect(await rows()).toEqual(before);
			}
		});
	});
});
