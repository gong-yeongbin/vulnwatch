import { FastifyAdapter, NestFastifyApplication } from '@nestjs/platform-fastify';
import { Test } from '@nestjs/testing';
import { AppModule } from '@/app.module';
import { PrismaService } from '@/infra/prisma/prisma.service';

// 앱이 접속하는 database가 init 스크립트(docker/postgres-init/01-vulnwatch.sql)로 만든 vulnwatch 전용 database인지 본다.
// 로컬은 compose의 init 스크립트, CI는 ci.yml의 psql step이 만든다. 이 테스트가 실패하면 둘 중 하나가 빠진 것이다.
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

	it('vulnwatch role로 vulnwatch database에 접속하고, 그 database의 owner가 vulnwatch다', async () => {
		const [row] = await prisma.$queryRaw<{ database: string; user: string; owner: string }[]>`
			SELECT current_database() AS database, current_user AS "user", pg_get_userbyid(datdba) AS owner
			FROM pg_database WHERE datname = current_database()`;

		expect(row).toEqual({ database: 'vulnwatch', user: 'vulnwatch', owner: 'vulnwatch' });
	});

	it('vulnwatch role은 슈퍼유저가 아니다', async () => {
		const [row] = await prisma.$queryRaw<{ superuser: boolean }[]>`SELECT rolsuper AS superuser FROM pg_roles WHERE rolname = current_user`;

		expect(row).toEqual({ superuser: false });
	});

	it('Valkey는 1번 DB를 쓴다(개발 서버 0번과 겹치지 않음)', () => {
		expect(new URL(process.env.REDIS_URL!).pathname).toBe('/1');
	});
});
