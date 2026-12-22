import { Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { arrayBufferOf, kevFixture, nodeIndexFixture, nodeScheduleFixture, osvFixture, readFixture } from '../../../../test/fixtures';
import { HttpsClient } from '@/infra/https/https.client';
import { PrismaAdvisoryReader } from '@/modules/check/adapters/prisma-advisory.reader';
import { PrismaService } from '@/infra/prisma/prisma.service';
import { KevUpdateService } from '../kev-update.service';
import { OsvImportService } from '../osv-import.service';
import { NodeRuntimeUpdateService } from '../node-runtime-update.service';
import { OsvUpdateService } from '../osv-update.service';
import { CisaKevSource, KEV_FEED_URL } from './cisa-kev.source';
import { NODE_SCHEDULE_URL, NODE_VULNERABILITIES_URL, NodejsGithubSource } from './nodejs-github.source';
import { OSV_BASE_URL, OsvStorageSource } from './osv-storage.source';
import { PrismaKnownExploitedRepository } from './prisma-known-exploited.repository';
import { PrismaNodeRuntimeRepository } from './prisma-node-runtime.repository';
import { OSV_CURSOR, PrismaVulnerabilityRepository } from './prisma-vulnerability.repository';

// 실제 vulnwatch database와 실제 adapter로 수집 전체를 본다. 외부 요청은 msw가 fixture로 응답한다
// (`pnpm docker:up && pnpm db:deploy` 선행). vulnerabilities·known_exploited_cves·Node 두 테이블을 비우고 쓴다(e2e도 비우고 쓴다, 파일은 차례로 돈다)
describe('수집 (통합)', () => {
	const prisma = new PrismaService(new ConfigService({ DATABASE_URL: process.env.DATABASE_URL }));
	const https = new HttpsClient();
	const vulnerabilities = new PrismaVulnerabilityRepository(prisma);
	const osvSource = new OsvStorageSource(https);
	const knownExploited = new PrismaKnownExploitedRepository(prisma);
	const kevUpdate = () => new KevUpdateService(new CisaKevSource(https), knownExploited).update();
	const nodeRuntime = new PrismaNodeRuntimeRepository(prisma);
	const nodeUpdate = () => new NodeRuntimeUpdateService(new NodejsGithubSource(https), nodeRuntime).update();

	let dump = 'all.zip';
	let modified = '';
	let failingRecord: string | null = null;
	let missingRecord: string | null = null;
	let kevResponse: () => Response = () => HttpResponse.json(kevFixture() as object);
	let nodeIndexResponse: () => Response = () => HttpResponse.json(nodeIndexFixture() as object);
	let nodeScheduleResponse: () => Response = () => HttpResponse.json(nodeScheduleFixture() as object);
	const server = setupServer(
		http.get(`${OSV_BASE_URL}/all.zip`, () => HttpResponse.arrayBuffer(arrayBufferOf(readFixture('osv', dump)))),
		http.get(`${OSV_BASE_URL}/modified_id.csv`, () => HttpResponse.text(modified)),
		http.get(`${OSV_BASE_URL}/:file`, ({ params }) => {
			const id = String(params.file).replace(/\.json$/, '');
			if (id === missingRecord) return new HttpResponse(null, { status: 404 });
			return id === failingRecord ? new HttpResponse(null, { status: 500 }) : HttpResponse.json(osvFixture(id) as object);
		}),
		http.get(KEV_FEED_URL, () => kevResponse()),
		http.get(NODE_VULNERABILITIES_URL, () => nodeIndexResponse()),
		http.get(NODE_SCHEDULE_URL, () => nodeScheduleResponse()),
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
		await prisma.known_exploited_cves.deleteMany();
		await prisma.node_core_vulnerabilities.deleteMany();
		await prisma.node_release_schedule.deleteMany();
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

	describe('KEV', () => {
		const day = (value: string) => new Date(`${value}T00:00:00Z`);
		const rows = () => prisma.known_exploited_cves.findMany({ orderBy: { cve: 'asc' } });
		type Feed = { vulnerabilities: { cveID: string; dateAdded: string }[] };
		const fixture = () => kevFixture() as Feed;

		beforeEach(() => prisma.known_exploited_cves.deleteMany());
		afterAll(() => (kevResponse = () => HttpResponse.json(kevFixture() as object)));

		it('저장소: 추가·삭제만 반영하고 남은 행은 그대로 둔다 (T7)', async () => {
			await knownExploited.applyChanges([{ cve: 'CVE-2021-0001', dateAdded: day('2021-01-01') }, { cve: 'CVE-2021-0002', dateAdded: day('2021-01-02') }], []);

			await knownExploited.applyChanges([{ cve: 'CVE-2022-0003', dateAdded: day('2022-03-04') }], ['CVE-2021-0001']);

			expect(await rows()).toEqual([
				{ cve: 'CVE-2021-0002', date_added: day('2021-01-02') },
				{ cve: 'CVE-2022-0003', date_added: day('2022-03-04') },
			]);
			expect((await knownExploited.cves()).sort()).toEqual(['CVE-2021-0002', 'CVE-2022-0003']);
		});

		it('저장소: 중간에 실패하면 삭제도 되돌린다 (T8)', async () => {
			await knownExploited.applyChanges([{ cve: 'CVE-2021-0002', dateAdded: day('2021-01-02') }, { cve: 'CVE-2022-0003', dateAdded: day('2022-03-04') }], []);
			const before = await rows();

			await expect(knownExploited.applyChanges([{ cve: 'CVE-2022-0003', dateAdded: day('2022-03-04') }], ['CVE-2021-0002'])).rejects.toThrow();
			expect(await rows()).toEqual(before);
		});

		it('갱신: 첫 적재, 변경분, 받지 못함·JSON 아님·급감이면 그대로 (T12)', async () => {
			kevResponse = () => HttpResponse.json(fixture());
			expect(await kevUpdate()).toEqual({ added: 3, removed: 0, skipped: 0 });
			expect(await rows()).toEqual(
				fixture()
					.vulnerabilities.map((v) => ({ cve: v.cveID, date_added: day(v.dateAdded) }))
					.sort((a, b) => a.cve.localeCompare(b.cve)),
			);

			const [dropped, ...kept] = fixture().vulnerabilities;
			kevResponse = () => HttpResponse.json({ vulnerabilities: [...kept, { cveID: 'CVE-2026-0001', dateAdded: '2026-12-16' }] });
			expect(await kevUpdate()).toEqual({ added: 1, removed: 1, skipped: 0 });
			const after = await rows();
			expect(after.map((r) => r.cve)).toEqual([...kept.map((v) => v.cveID), 'CVE-2026-0001'].sort());
			expect(after.some((r) => r.cve === dropped!.cveID)).toBe(false);

			for (const response of [() => new HttpResponse(null, { status: 500 }), () => HttpResponse.html('<html></html>'), () => HttpResponse.json({ vulnerabilities: kept.slice(0, 1) })]) {
				kevResponse = response;
				await expect(kevUpdate()).rejects.toThrow();
				expect(await rows()).toEqual(after);
			}
		});

		it('OSV 변경분이 취약점을 지우고 다시 넣어도 KEV 표시가 남는다 (T32)', async () => {
			dump = 'all.zip';
			await new OsvImportService(osvSource, vulnerabilities).importAll(new Date('2026-12-07T00:00:00Z'));
			await knownExploited.applyChanges([{ cve: 'CVE-2020-8203', dateAdded: day('2021-01-01') }], []);
			const before = await rows();
			modified = '2026-12-08T00:00:00Z,GHSA-p6mc-m468-83gw';

			expect(await new OsvUpdateService(osvSource, vulnerabilities).update()).toEqual({ updated: 1, skipped: 0, removed: 0 });
			expect(await rows()).toEqual(before);
			const lodash = await new PrismaAdvisoryReader(prisma).findByPackages(['lodash']);
			expect(lodash.length).toBeGreaterThan(0);
			expect(lodash.every((a) => a.known_exploited)).toBe(true);
		});

		it('OSV 전체 적재는 KEV 테이블을 건드리지 않는다 (T33)', async () => {
			await knownExploited.applyChanges([{ cve: 'CVE-2020-8203', dateAdded: day('2021-01-01') }, { cve: 'CVE-2021-44228', dateAdded: day('2021-12-10') }], []);
			const before = await rows();
			dump = 'all.zip';

			await new OsvImportService(osvSource, vulnerabilities).importAll();
			expect(await rows()).toEqual(before);
		});
	});

	describe('Node', () => {
		const day = (value: string) => new Date(`${value}T00:00:00Z`);
		type Index = Record<string, { cve: string[]; vulnerable: string; patched?: string; severity: string }>;
		type Schedule = Record<string, { end: string }>;
		const vulnerabilityRows = () => prisma.node_core_vulnerabilities.findMany({ orderBy: { id: 'asc' } });
		const releaseRows = () => prisma.node_release_schedule.findMany({ orderBy: { major: 'asc' } });
		const tables = async () => ({ vulnerabilities: await vulnerabilityRows(), releases: await releaseRows() });
		const vulnerability = (id: string, vulnerable = '20.x') => ({ id, cves: [`CVE-2026-${id}`], vulnerable, patched: '^20.1.0', severity: 'high' });

		beforeEach(async () => {
			await prisma.node_core_vulnerabilities.deleteMany();
			await prisma.node_release_schedule.deleteMany();
		});
		afterAll(() => {
			nodeIndexResponse = () => HttpResponse.json(nodeIndexFixture() as object);
			nodeScheduleResponse = () => HttpResponse.json(nodeScheduleFixture() as object);
		});

		it('저장소: 두 테이블을 통째로 바꾼다 (T7)', async () => {
			await nodeRuntime.replaceAll([vulnerability('1'), vulnerability('2')], [{ major: 'v18', end: day('2025-04-30') }, { major: 'v20', end: day('2026-04-30') }]);

			await nodeRuntime.replaceAll([vulnerability('2', '22.x'), vulnerability('3')], [{ major: 'v20', end: day('2026-05-01') }, { major: 'v22', end: day('2027-04-30') }]);

			expect(await vulnerabilityRows()).toEqual([vulnerability('2', '22.x'), vulnerability('3')]);
			expect(await releaseRows()).toEqual([
				{ major: 'v20', end_date: day('2026-05-01') },
				{ major: 'v22', end_date: day('2027-04-30') },
			]);
			expect(await nodeRuntime.counts()).toEqual({ vulnerabilities: 2, releases: 2 });
		});

		it('저장소: 중간에 실패하면 두 테이블 모두 그대로다 (T8)', async () => {
			await nodeRuntime.replaceAll([vulnerability('2'), vulnerability('3')], [{ major: 'v20', end: day('2026-04-30') }, { major: 'v22', end: day('2027-04-30') }]);
			const before = await tables();

			await expect(
				nodeRuntime.replaceAll([vulnerability('4')], [{ major: 'v24', end: day('2028-04-30') }, { major: 'v24', end: day('2028-04-30') }]),
			).rejects.toThrow();
			expect(await tables()).toEqual(before);
		});

		it('갱신: 첫 적재, 교체, 받지 못함·JSON 아님·급감이면 그대로 (T11)', async () => {
			const index = nodeIndexFixture() as Index;
			const schedule = nodeScheduleFixture() as Schedule;
			expect(await nodeUpdate()).toEqual({ vulnerabilities: Object.keys(index).length, releases: Object.keys(schedule).length, skipped: 0 });
			const first = await tables();
			expect(first.vulnerabilities).toEqual(
				Object.entries(index)
					.map(([id, v]) => ({ id, cves: v.cve, vulnerable: v.vulnerable, patched: v.patched ?? null, severity: v.severity }))
					.sort((a, b) => a.id.localeCompare(b.id)),
			);
			expect(first.releases).toEqual(
				Object.entries(schedule)
					.map(([major, r]) => ({ major, end_date: day(r.end) }))
					.sort((a, b) => a.major.localeCompare(b.major)),
			);

			const [dropped, ...keptIds] = Object.keys(index);
			const changed = { ...Object.fromEntries(keptIds.map((id) => [id, index[id]])), '9999': { cve: ['CVE-2026-9999'], vulnerable: '24.x', patched: '^24.30.0', severity: 'low' } };
			nodeIndexResponse = () => HttpResponse.json(changed);
			await nodeUpdate();
			const after = await tables();
			expect(after.vulnerabilities.map((v) => v.id)).toEqual([...keptIds, '9999'].sort());
			expect(after.vulnerabilities.some((v) => v.id === dropped)).toBe(false);

			const half = Object.fromEntries(keptIds.slice(0, 3).map((id) => [id, index[id]]));
			const failures: [() => Response, () => Response][] = [
				[() => new HttpResponse(null, { status: 500 }), () => HttpResponse.json(schedule)],
				[() => HttpResponse.json(changed), () => HttpResponse.html('<html></html>')],
				[() => HttpResponse.json(half), () => HttpResponse.json(schedule)],
			];
			for (const [indexResponse, scheduleResponse] of failures) {
				nodeIndexResponse = indexResponse;
				nodeScheduleResponse = scheduleResponse;
				await expect(nodeUpdate()).rejects.toThrow();
				expect(await tables()).toEqual(after);
			}
		});
	});
});
