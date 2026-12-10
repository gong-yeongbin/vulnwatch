import type { Params } from 'nestjs-pino';

type SerializedReq = { url?: string; query?: unknown; [key: string]: unknown };

// 요청 로그에서 쿼리 문자열을 뺀다. /auth/google/callback?code=…·/oauth/authorize?code_challenge=…·/device?user_code=… 처럼
// 인가 코드·사용자 코드가 쿼리에 실려 온다
export function serializeRequest(req: SerializedReq): SerializedReq {
	const rest = { ...req };
	delete rest.query;
	return { ...rest, url: rest.url?.split('?')[0] };
}

// 운영(NODE_ENV=production)은 CloudWatch가 파싱할 한 줄 JSON, 로컬만 사람이 읽을 형태로 바꾼다.
// pino-http는 요청·응답 본문을 남기지 않는다(액세스·리프레시 토큰, 인가 코드, code_verifier는 본문에 있다).
// 헤더 중 비밀이 실리는 것은 가린다
export function loggerOptions(): Params {
	return {
		pinoHttp: {
			level: process.env.LOG_LEVEL ?? 'info',
			transport: process.env.NODE_ENV === 'production' ? undefined : { target: 'pino-pretty', options: { singleLine: true } },
			serializers: { req: serializeRequest },
			redact: {
				// 응답 location은 동의 뒤 redirect_uri?code=…(인가 코드)다
				paths: ['req.headers.authorization', 'req.headers.cookie', 'res.headers["set-cookie"]', 'res.headers.location'],
				censor: '[redacted]',
			},
		},
	};
}
