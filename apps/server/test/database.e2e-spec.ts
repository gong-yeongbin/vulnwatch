import { FastifyAdapter, NestFastifyApplication } from '@nestjs/platform-fastify';
import { Test } from '@nestjs/testing';
import { AppModule } from '@/app.module';
import { PrismaService } from '@/infra/prisma/prisma.service';

// 앱이 접속하는 database가 vulnwatch 전용 database인지 본다.
// 로컬은 compose, CI는 ci.yml 서비스 컨테이너의 POSTGRES_DB가 만든다. 이 테스트가 실패하면 둘 중 하나가 빠진 것이다.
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

	it('vulnwatch database에 접속한다', async () => {
		const [row] = await prisma.$queryRaw<{ database: string }[]>`SELECT current_database() AS database`;

		expect(row).toEqual({ database: 'vulnwatch' });
	});

	it('Valkey는 1번 DB를 쓴다(개발 서버 0번과 겹치지 않음)', () => {
		expect(new URL(process.env.REDIS_URL!).pathname).toBe('/1');
	});
});
