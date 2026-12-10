import { FastifyAdapter, type NestFastifyApplication } from '@nestjs/platform-fastify';
import { HttpExceptionFilter } from './http/http-exception.filter';
import { createValidationPipe } from './http/validation';

// 운영은 ALB 뒤에서 돈다. ALB가 붙인 X-Forwarded-For의 마지막 주소(프록시 한 단)를 클라이언트 IP(request.ip)로 쓴다.
// 이게 없으면 모든 요청이 ALB 주소 하나로 보여 IP별 호출 제한이 사용자 전체에 걸린다
export function createFastifyAdapter(): FastifyAdapter {
	return new FastifyAdapter({ trustProxy: 1 });
}

// main.ts와 e2e가 같은 전역 설정으로 뜨도록 한곳에 둔다. 가드는 AuthModule이 APP_GUARD로 등록한다.
export function configureApp(app: NestFastifyApplication): void {
	app.useGlobalPipes(createValidationPipe());
	app.useGlobalFilters(new HttpExceptionFilter());
}
