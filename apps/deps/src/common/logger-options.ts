import type { Params } from 'nestjs-pino';

// 운영(NODE_ENV=production)은 CloudWatch가 파싱할 한 줄 JSON, 로컬만 사람이 읽을 형태로 바꾼다.
export function loggerOptions(): Params {
	return {
		pinoHttp: {
			level: process.env.LOG_LEVEL ?? 'info',
			transport: process.env.NODE_ENV === 'production' ? undefined : { target: 'pino-pretty', options: { singleLine: true } },
			// 토큰·쿠키는 로그에 남기지 않는다. 토큰 본문 필드는 인증을 붙일 때(단계 4) 더한다.
			redact: {
				paths: ['req.headers.authorization', 'req.headers.cookie'],
				censor: '[redacted]',
			},
		},
	};
}
