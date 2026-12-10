import { ArgumentsHost, Catch, ExceptionFilter, HttpException, HttpStatus, Logger } from '@nestjs/common';

// Fastify reply 중 필터가 쓰는 부분만. fastify는 직접 의존성이 아니라 타입을 import하지 않는다.
type Reply = { status(code: number): { send(body: unknown): unknown } };

export type ErrorBody = { code: string; message: string; details?: { field: string; message: string }[] };
// OAuth 프로토콜 엔드포인트(/oauth/token 등)는 클라이언트가 읽는 RFC 6749·7591 형식으로 낸다
export type OAuthErrorBody = { error: string; error_description: string };

// 객체 없이 던진 예외(`throw new NotFoundException()`)와 Nest가 스스로 던진 예외의 기본 code
const DEFAULT_ERRORS: Record<number, ErrorBody> = {
	400: { code: 'validation_failed', message: '요청이 올바르지 않습니다.' },
	401: { code: 'unauthenticated', message: '인증이 필요합니다.' },
	403: { code: 'forbidden', message: '권한이 없습니다.' },
	404: { code: 'not_found', message: '찾을 수 없습니다.' },
	409: { code: 'conflict', message: '이미 존재합니다.' },
	413: { code: 'payload_too_large', message: '요청 본문이 너무 큽니다.' },
	429: { code: 'rate_limited', message: '요청이 너무 많습니다.' },
};
const INTERNAL_ERROR: ErrorBody = { code: 'internal_error', message: '서버 오류가 발생했습니다.' };
const BAD_REQUEST: ErrorBody = { code: 'bad_request', message: '요청을 처리할 수 없습니다.' };

function isErrorBody(value: unknown): value is ErrorBody {
	return typeof value === 'object' && value !== null && typeof (value as ErrorBody).code === 'string';
}

// oauthError()가 만든 본문. Nest 내장 예외도 error 필드(예: "Not Found")를 갖지만 statusCode가 같이 있고 error_description이 없다
function isOAuthErrorBody(value: unknown): value is OAuthErrorBody {
	if (typeof value !== 'object' || value === null || 'statusCode' in value) return false;
	const body = value as OAuthErrorBody;
	return typeof body.error === 'string' && typeof body.error_description === 'string';
}

export function toErrorBody(exception: unknown): { status: number; body: ErrorBody | OAuthErrorBody } {
	if (!(exception instanceof HttpException)) {
		// Fastify가 본문을 읽다가 낸 오류(상한 초과 413, 깨진 JSON 400 등)는 statusCode를 들고 온다
		const status = (exception as { statusCode?: unknown } | null)?.statusCode;
		if (typeof status === 'number' && status >= 400 && status < 500) return { status, body: DEFAULT_ERRORS[status] ?? BAD_REQUEST };
		return { status: HttpStatus.INTERNAL_SERVER_ERROR, body: INTERNAL_ERROR };
	}

	const status = exception.getStatus();
	const response = exception.getResponse();
	if (isErrorBody(response) || isOAuthErrorBody(response)) return { status, body: response };
	return { status, body: DEFAULT_ERRORS[status] ?? INTERNAL_ERROR };
}

// 모든 오류를 `{ code, message }`로 낸다. 백엔드(apps/backend)와 같은 형식이다.
@Catch()
export class HttpExceptionFilter implements ExceptionFilter {
	private readonly logger = new Logger(HttpExceptionFilter.name);

	catch(exception: unknown, host: ArgumentsHost): void {
		const { status, body } = toErrorBody(exception);
		// 예상한 4xx는 로그를 남기지 않는다. 5xx만 원인을 남긴다.
		if (status >= 500) this.logger.error(exception);
		void host.switchToHttp().getResponse<Reply>().status(status).send(body);
	}
}
