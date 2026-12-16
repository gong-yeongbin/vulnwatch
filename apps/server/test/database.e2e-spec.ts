import { FastifyAdapter, NestFastifyApplication } from '@nestjs/platform-fastify';
import { Test } from '@nestjs/testing';
import { AppModule } from '@/app.module';
import { PrismaService } from '@/infra/prisma/prisma.service';
import { TEST_DATABASE } from './database';

// 테스트 중 앱이 접속하는 database가 테스트 전용 vulnwatch_test인지 본다(개발 database vulnwatch를 건드리지 않는다).
// vulnwatch_test는 test/global-setup.ts가 만들고 마이그레이션한다.
describe('vulnwatch database', () => {
	let app: NestFastifyApplication;
	let prisma: PrismaService;

	beforeAll(async () => {
		const moduleRef = await Test.createTestingModule({ imports: [AppModule] }).compile();
		app = moduleRef.createNestApplication<NestFastifyApplication>(new FastifyAdapter());
		await app.init();
		prisma = app.get(PrismaService);
	});

	afterAll(async () => {
		await app.close();
	});

	it('vulnwatch_test database에 접속한다(개발 database vulnwatch가 아니다)', async () => {
		const [row] = await prisma.$queryRaw<{ database: string }[]>`SELECT current_database() AS database`;

		expect(row).toEqual({ database: TEST_DATABASE });
		expect(TEST_DATABASE).toBe('vulnwatch_test');
	});

	// KEV는 별도 테이블이다. vulnerabilities에 열을 더하지 않고 FK도 두지 않는다(OSV가 취약점을 지우고 다시 넣어도 남게)
	it('known_exploited_cves는 cve(PK)·date_added 두 열이고 FK가 없다. vulnerabilities에는 새 열이 없다', async () => {
		const columns = (table: string) =>
			prisma.$queryRaw<{ column_name: string; data_type: string }[]>`
				SELECT column_name, data_type FROM information_schema.columns WHERE table_name = ${table} ORDER BY ordinal_position`;
		const constraints = await prisma.$queryRaw<{ constraint_type: string }[]>`
			SELECT constraint_type FROM information_schema.table_constraints WHERE table_name = 'known_exploited_cves' ORDER BY constraint_type`;

		expect(await columns('known_exploited_cves')).toEqual([
			{ column_name: 'cve', data_type: 'text' },
			{ column_name: 'date_added', data_type: 'date' },
		]);
		expect(constraints.map((c) => c.constraint_type).filter((t) => t !== 'CHECK')).toEqual(['PRIMARY KEY']);
		expect((await columns('vulnerabilities')).map((c) => c.column_name)).toEqual(['id', 'summary', 'details', 'severity', 'malicious', 'published', 'modified', 'withdrawn']);
	});

	it('Valkey는 1번 DB를 쓴다(개발 서버 0번과 겹치지 않음)', () => {
		expect(new URL(process.env.REDIS_URL!).pathname).toBe('/1');
	});
});
