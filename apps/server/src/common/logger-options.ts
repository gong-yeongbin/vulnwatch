import type { Params } from 'nestjs-pino';

type SerializedReq = { url?: string; query?: unknown; [key: string]: unknown };

// 요청 로그에서 쿼리 문자열을 뺀다. /auth/google/callback?code=…·/device?user_code=… 처럼
// Google 인가 코드·사용자 코드가 쿼리에 실려 온다
export function serializeRequest(req: SerializedReq): SerializedReq {
	const rest = { ...req };
	delete rest.query;
	return { ...rest, url: rest.url?.split('?')[0] };
}

// 요청 로그는 장애(5xx·처리 중 예외)만 남긴다. 정상·4xx 요청은 CloudWatch 비용만 들어 끈다
export function requestLogLevel(_req: unknown, res: { statusCode: number }, error?: Error): 'error' | 'silent' {
	return error || res.statusCode >= 500 ? 'error' : 'silent';
}

// info 로그는 수집 결과만 남긴다(04:00 수집이 돌았는지는 로그로만 본다). Nest 부팅·라우트 등록 같은 나머지 info는 버린다.
// warn·error는 모두 남긴다. nestjs-pino는 Logger의 이름을 첫 인자 객체의 context로 넘긴다
const INFO_CONTEXTS = new Set(['OsvUpdateService', 'KevUpdateService', 'NodeRuntimeUpdateService', 'OsvImportService']);
const INFO_LEVEL = 30;

export function keepLog(args: unknown[], level: number): boolean {
	if (level !== INFO_LEVEL) return true;
	const first = args[0] as { context?: unknown } | null | undefined;
	return typeof first === 'object' && first !== null && INFO_CONTEXTS.has(first.context as string);
}

// 운영(NODE_ENV=production)은 CloudWatch가 파싱할 한 줄 JSON, 로컬만 사람이 읽을 형태로 바꾼다.
// pino-http는 요청·응답 본문을 남기지 않는다(액세스·리프레시 토큰, 기기 코드는 본문에 있다).
// 헤더 중 비밀이 실리는 것은 가린다
export function loggerOptions(): Params {
	return {
		pinoHttp: {
			level: process.env.LOG_LEVEL ?? 'info',
			transport: process.env.NODE_ENV === 'production' ? undefined : { target: 'pino-pretty', options: { singleLine: true } },
			serializers: { req: serializeRequest },
			customLogLevel: requestLogLevel,
			hooks: {
				logMethod(args, method, level) {
					if (keepLog(args, level)) method.apply(this, args);
				},
			},
			redact: {
				// 응답 location은 Google 로그인 주소(state·nonce)다
				paths: ['req.headers.authorization', 'req.headers.cookie', 'res.headers["set-cookie"]', 'res.headers.location'],
				censor: '[redacted]',
			},
		},
	};
}
