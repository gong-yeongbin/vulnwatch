import { Body, Controller, Get, HttpCode, Post, Req } from '@nestjs/common';
import { FastifyAdapter, type NestFastifyApplication } from '@nestjs/platform-fastify';
import { Test } from '@nestjs/testing';
import { IsInt } from 'class-validator';
import { configureApp, createFastifyAdapter } from './configure-app';

class ProbeDto {
	@IsInt()
	count: number;
}

@Controller('probe')
class ProbeController {
	@Post()
	@HttpCode(200)
	post(@Body() body: ProbeDto) {
		return { body };
	}
}

// 전역 설정이 실제 Fastify 앱에서 붙는지 본다. DB·가드 없이 컨트롤러만 띄운다.
describe('configureApp', () => {
	let app: NestFastifyApplication;

	beforeAll(async () => {
		const moduleRef = await Test.createTestingModule({ controllers: [ProbeController] }).compile();
		app = moduleRef.createNestApplication<NestFastifyApplication>(new FastifyAdapter());
		configureApp(app);
		await app.init();
		await app.getHttpAdapter().getInstance().ready();
	});

	afterAll(() => app.close());

	const post = (payload: object) => app.inject({ method: 'POST', url: '/probe', payload });

	it('올바른 본문은 통과한다', async () => {
		const response = await post({ count: 1 });
		expect(response.statusCode).toBe(200);
		expect(response.json()).toEqual({ body: { count: 1 } });
	});

	it('정의되지 않은 필드는 400 validation_failed와 details', async () => {
		const response = await post({ count: 1, extra: 'x' });
		expect(response.statusCode).toBe(400);
		expect(response.json()).toMatchObject({ code: 'validation_failed', details: [{ field: 'extra' }] });
	});

	it('타입이 틀린 필드는 400 validation_failed와 details', async () => {
		const response = await post({ count: 'one' });
		expect(response.statusCode).toBe(400);
		expect(response.json()).toMatchObject({ code: 'validation_failed', details: [{ field: 'count' }] });
	});

	it('없는 경로는 404 { code, message }', async () => {
		const response = await app.inject({ method: 'GET', url: '/nope' });
		expect(response.statusCode).toBe(404);
		expect(response.json()).toEqual({ code: 'not_found', message: '찾을 수 없습니다.' });
	});
});

@Controller('ip')
class IpController {
	@Get()
	ip(@Req() request: { ip: string }) {
		return { ip: request.ip };
	}
}

describe('createFastifyAdapter', () => {
	let app: NestFastifyApplication;

	beforeAll(async () => {
		const moduleRef = await Test.createTestingModule({ controllers: [IpController] }).compile();
		app = moduleRef.createNestApplication<NestFastifyApplication>(createFastifyAdapter());
		await app.init();
		await app.getHttpAdapter().getInstance().ready();
	});

	afterAll(() => app.close());

	it('프록시 한 단(ALB)이 붙인 X-Forwarded-For의 마지막 주소를 클라이언트 IP로 쓴다', async () => {
		const response = await app.inject({ method: 'GET', url: '/ip', headers: { 'x-forwarded-for': '9.9.9.9, 1.1.1.1' } });
		expect(response.json()).toEqual({ ip: '1.1.1.1' });
	});

	it('사설 주소의 ALB를 거친 요청은 그 뒤 클라이언트 주소를, 공인 주소에서 직접 온 요청은 X-Forwarded-For를 무시하고 접속 주소를 쓴다', async () => {
		const viaAlb = await app.inject({ method: 'GET', url: '/ip', remoteAddress: '10.0.1.5', headers: { 'x-forwarded-for': '9.9.9.9, 1.1.1.1' } });
		expect(viaAlb.json()).toEqual({ ip: '1.1.1.1' });
		const direct = await app.inject({ method: 'GET', url: '/ip', remoteAddress: '8.8.8.8', headers: { 'x-forwarded-for': '1.1.1.1' } });
		expect(direct.json()).toEqual({ ip: '8.8.8.8' });
	});
});
