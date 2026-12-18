import { Controller, Get } from '@nestjs/common';
import { FastifyAdapter, NestFastifyApplication } from '@nestjs/platform-fastify';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import { AppModule } from '@/app.module';
import { configureApp } from '@/common/configure-app';

// 접근 규칙 데코레이터를 일부러 붙이지 않은 라우트. 전역 가드가 막아야 한다.
@Controller('bare')
class BareController {
	@Get()
	get() {
		return { reached: true };
	}
}

describe('vulnwatch 앱', () => {
	let app: NestFastifyApplication;

	beforeAll(async () => {
		const moduleRef = await Test.createTestingModule({ imports: [AppModule], controllers: [BareController] }).compile();

		app = moduleRef.createNestApplication<NestFastifyApplication>(new FastifyAdapter());
		configureApp(app);
		await app.init();
		// Fastify는 라우트 등록이 비동기라 ready()를 기다리지 않으면 404가 난다.
		await app.getHttpAdapter().getInstance().ready();
		// 127.0.0.1에 한 번 띄워 둔다. 근거는 apps/backend/test/health.e2e-spec.ts 같은 자리 주석.
		await app.listen(0, '127.0.0.1');
	});

	afterAll(async () => {
		await app.close();
	});

	it('GET /health는 200과 status: ok', async () => {
		const response = await request(app.getHttpServer()).get('/health');

		expect(response.status).toBe(200);
		expect(response.body).toEqual({ status: 'ok' });
	});

	it('GET /는 레포로 302 리디렉션', async () => {
		const response = await request(app.getHttpServer()).get('/');

		expect(response.status).toBe(302);
		expect(response.headers.location).toBe('https://github.com/gong-yeongbin/vulnwatch');
	});

	it('접근 규칙 데코레이터가 없는 라우트는 403 forbidden', async () => {
		const response = await request(app.getHttpServer()).get('/bare');

		expect(response.status).toBe(403);
		expect(response.body).toMatchObject({ code: 'forbidden' });
	});

	it('없는 경로는 404 { code, message }', async () => {
		const response = await request(app.getHttpServer()).get('/nope');

		expect(response.status).toBe(404);
		expect(response.body).toEqual({ code: 'not_found', message: '찾을 수 없습니다.' });
	});
});
