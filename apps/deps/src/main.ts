import { ConfigService } from '@nestjs/config';
import { NestFactory } from '@nestjs/core';
import { NestFastifyApplication } from '@nestjs/platform-fastify';
import { Logger } from 'nestjs-pino';
import { AppModule } from './app.module';
import { configureApp, createFastifyAdapter } from './common/configure-app';

// 로컬 기본 포트. 백엔드(3001, 로컬에선 3010도 씀)와 겹치지 않게 한다. 운영 컨테이너는 PORT로 3001을 받는다.
const PORT_DEFAULT = 3002;

async function bootstrap() {
	// bufferLogs로 부팅 로그를 잡아뒀다가 Pino가 준비된 뒤 한꺼번에 내보낸다.
	const app = await NestFactory.create<NestFastifyApplication>(AppModule, createFastifyAdapter(), { bufferLogs: true });
	app.useLogger(app.get(Logger));
	configureApp(app);

	app.enableShutdownHooks();

	const port = app.get(ConfigService).get<number>('PORT') ?? PORT_DEFAULT;

	// 컨테이너 밖에서 접근하려면 루프백이 아닌 0.0.0.0에 바인딩해야 한다.
	await app.listen({ port, host: '0.0.0.0' });
}
void bootstrap();
