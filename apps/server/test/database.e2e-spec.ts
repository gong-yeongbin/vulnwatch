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

	it('Valkey는 1번 DB를 쓴다(개발 서버 0번과 겹치지 않음)', () => {
		expect(new URL(process.env.REDIS_URL!).pathname).toBe('/1');
	});
});
