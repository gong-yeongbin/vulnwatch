import { FastifyAdapter, NestFastifyApplication } from '@nestjs/platform-fastify';
import { SchedulerRegistry } from '@nestjs/schedule';
import { Test } from '@nestjs/testing';
import { setupServer } from 'msw/node';
import { AppModule } from '@/app.module';
import { COLLECT_JOB } from '@/modules/collect/collect.scheduler';

// OSV 전체 적재는 일회성 명령(main.import-osv.ts)으로만 돈다. 서버 기동은 외부 데이터를 받지 않고 매일 수집만 등록한다
describe('서버 기동과 수집', () => {
	const requests: string[] = [];
	// 핸들러 없이 밖으로 나가는 요청을 모두 기록한다(bypass라 요청 자체는 실제로 나간다)
	const server = setupServer();
	server.events.on('request:start', ({ request }) => requests.push(request.url));
	let app: NestFastifyApplication;

	beforeAll(async () => {
		server.listen({ onUnhandledRequest: 'bypass' });
		const moduleRef = await Test.createTestingModule({ imports: [AppModule] }).compile();
		app = moduleRef.createNestApplication<NestFastifyApplication>(new FastifyAdapter());
		await app.init();
	});

	afterAll(async () => {
		await app.close();
		server.close();
	});

	it('기동 중 외부 요청(OSV 덤프 등)을 보내지 않는다 (T24)', () => {
		expect(requests).toEqual([]);
	});

	it('매일 수집 cron이 등록돼 있다 (T29)', () => {
		expect(app.get(SchedulerRegistry).getCronJob(COLLECT_JOB).cronTime.source).toBe('0 4 * * *');
	});
});
