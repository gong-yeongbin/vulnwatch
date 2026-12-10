import { NestFactory } from '@nestjs/core';
import { Logger } from 'nestjs-pino';
import { ImportOsvModule } from './import-osv.module';
import { OsvImportService } from './modules/collect/osv-import.service';

// OSV npm 전체 덤프를 한 번 적재하는 일회성 명령. 서버 기동에는 포함되지 않는다.
// 덤프가 크므로 사용량이 적은 시간에 돌린다. 실패(급감·다운로드 오류)하면 아무것도 쓰지 않고 0이 아닌 코드로 끝난다.
//   pnpm --filter vulnwatch-server build && pnpm --filter vulnwatch-server import-osv
async function main() {
	const app = await NestFactory.createApplicationContext(ImportOsvModule, { bufferLogs: true });
	const logger = app.get(Logger);
	app.useLogger(logger);
	try {
		await app.get(OsvImportService).importAll();
	} catch (error) {
		logger.error(`OSV 전체 적재 실패: ${(error as Error).message}`);
		process.exitCode = 1;
	} finally {
		await app.close();
	}
}
void main();
