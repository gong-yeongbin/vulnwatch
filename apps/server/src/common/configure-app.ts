import { FastifyAdapter, type NestFastifyApplication } from '@nestjs/platform-fastify';
import { HttpExceptionFilter } from './http/http-exception.filter';
import { createValidationPipe } from './http/validation';

// 운영은 ALB 뒤에서 돈다. ALB가 붙인 X-Forwarded-For에서 신뢰하는 프록시 주소를 뺀 마지막 주소를 클라이언트 IP(request.ip)로 쓴다.
// 이게 없으면 모든 요청이 ALB 주소 하나로 보여 IP별 호출 제한이 사용자 전체에 걸린다.
// Fastify 5.12부터 프록시 개수(trustProxy: 1)는 직접 접속한 클라이언트가 X-Forwarded-For를 속일 수 있어 막혔다(항상 신뢰하지 않음).
// 그래서 접속한 쪽 주소가 사설 대역(ALB는 VPC 사설 주소)·루프백일 때만 믿는다. 공인 주소에서 직접 온 요청의 X-Forwarded-For는 무시한다
export function createFastifyAdapter(): FastifyAdapter {
	return new FastifyAdapter({ trustProxy: ['loopback', 'uniquelocal'] });
}

// main.ts와 e2e가 같은 전역 설정으로 뜨도록 한곳에 둔다. 가드는 AuthModule이 APP_GUARD로 등록한다.
export function configureApp(app: NestFastifyApplication): void {
	app.useGlobalPipes(createValidationPipe());
	app.useGlobalFilters(new HttpExceptionFilter());
}
