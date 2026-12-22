import { once } from 'node:events';
import { createServer, request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Writable } from 'node:stream';
import pino from 'pino';
import { pinoHttp, type Options } from 'pino-http';
import { keepLog, loggerOptions, requestLogLevel, serializeRequest } from './logger-options';

describe('loggerOptions', () => {
	afterEach(() => vi.unstubAllEnvs());

	const options = () => loggerOptions().pinoHttp as Options & { level: string; transport?: { target: string }; redact: { paths: string[] } };

	it('운영에서는 JSON 그대로 내고, 그 밖에서는 사람이 읽는 형태로 바꾼다', () => {
		vi.stubEnv('NODE_ENV', 'production');
		expect(options().transport).toBeUndefined();

		vi.stubEnv('NODE_ENV', 'development');
		expect(options().transport).toMatchObject({ target: 'pino-pretty' });
	});

	it('로그 레벨은 LOG_LEVEL을 따르고 없으면 info다', () => {
		vi.stubEnv('LOG_LEVEL', 'warn');
		expect(options().level).toBe('warn');

		vi.stubEnv('LOG_LEVEL', undefined);
		expect(options().level).toBe('info');
	});

	it('요청 로그의 주소에서 쿼리 문자열을 뺀다', () => {
		expect(serializeRequest({ method: 'GET', url: '/auth/google/callback?code=SECRET&state=S', query: { code: 'SECRET' } })).toEqual({
			method: 'GET',
			url: '/auth/google/callback',
		});
		expect(serializeRequest({ method: 'GET' })).toEqual({ method: 'GET', url: undefined });
	});

	it('요청 로그는 5xx·예외일 때만 error로 남기고 나머지는 끈다', () => {
		expect(requestLogLevel({}, { statusCode: 200 })).toBe('silent');
		expect(requestLogLevel({}, { statusCode: 302 })).toBe('silent');
		expect(requestLogLevel({}, { statusCode: 429 })).toBe('silent');
		expect(requestLogLevel({}, { statusCode: 500 })).toBe('error');
		expect(requestLogLevel({}, { statusCode: 200 }, new Error('boom'))).toBe('error');
	});

	it('info는 수집 서비스 것만 남기고 warn·error는 모두 남긴다', () => {
		expect(keepLog([{ context: 'OsvUpdateService' }, 'OSV 변경분'], 30)).toBe(true);
		expect(keepLog([{ context: 'KevUpdateService' }, 'KEV'], 30)).toBe(true);
		expect(keepLog([{ context: 'NodeRuntimeUpdateService' }, 'Node.js'], 30)).toBe(true);
		expect(keepLog([{ context: 'OsvImportService' }, 'OSV 전체 적재'], 30)).toBe(true);
		expect(keepLog([{ context: 'RoutesResolver' }, 'Mapped'], 30)).toBe(false);
		expect(keepLog([{ context: 'SigningKeyService' }, '서명 키'], 30)).toBe(false);
		expect(keepLog(['context 없는 info'], 30)).toBe(false);
		expect(keepLog([null], 30)).toBe(false);
		expect(keepLog([{ context: 'SigningKeyService' }, '교체 실패'], 40)).toBe(true);
		expect(keepLog(['context 없는 error'], 50)).toBe(true);
	});

	it('pino에 걸면 수집 info와 warn만 나오고 나머지 info는 빠진다', () => {
		const lines: string[] = [];
		const sink = new Writable({
			write(chunk: Buffer, _encoding, done) {
				lines.push(chunk.toString());
				done();
			},
		});
		const logger = pino({ level: 'info', hooks: options().hooks }, sink);
		logger.info({ context: 'NestFactory' }, 'Starting Nest application...');
		logger.info({ context: 'KevUpdateService' }, 'KEV: 1건 추가');
		logger.warn({ context: 'SigningKeyService' }, '교체 실패');

		const log = lines.join('');
		expect(lines).toHaveLength(2);
		expect(log).toContain('KEV: 1건 추가');
		expect(log).toContain('교체 실패');
		expect(log).not.toContain('Starting Nest');
	});

	// 실제 pino-http에 같은 설정을 걸고 요청을 보내, 남은 로그 줄에 비밀 값이 없는지 본다
	it('로그에 액세스·리프레시 토큰, 인가 코드, code_verifier, 쿠키가 남지 않는다 (T88)', async () => {
		vi.stubEnv('LOG_LEVEL', 'debug');
		const lines: string[] = [];
		const sink = new Writable({
			write(chunk: Buffer, _encoding, done) {
				lines.push(chunk.toString());
				done();
			},
		});
		const rest = { ...options() };
		delete rest.transport;
		const middleware = pinoHttp({ ...rest, logger: pino({ level: 'debug', redact: rest.redact, serializers: rest.serializers }, sink) });
		const server = createServer((req, res) => {
			middleware(req, res);
			// 요청 로그는 5xx만 남으므로 /ok만 200, 나머지는 500으로 답해 로그 줄을 만든다
			res.statusCode = req.url === '/ok' ? 200 : 500;
			res.setHeader('set-cookie', 'vulnwatch_session=SESSION-SECRET; HttpOnly');
			res.setHeader('location', 'http://localhost:9/cb?code=REDIRECT-CODE-SECRET');
			req.resume();
			req.on('end', () => res.end('{}'));
		});
		server.listen(0, '127.0.0.1');
		await once(server, 'listening');
		const { port } = server.address() as AddressInfo;

		const send = (path: string, headers: Record<string, string>, body: string) =>
			new Promise<void>((resolve) => {
				const req = httpRequest({ host: '127.0.0.1', port, path, method: 'POST', headers }, (res) => res.resume().on('end', resolve));
				req.end(body);
			});
		await send('/api/check', { authorization: 'Bearer ACCESS-TOKEN-SECRET', cookie: 'vulnwatch_session=COOKIE-SECRET' }, '{"packages":[]}');
		await send(
			'/oauth/token?code=QUERY-CODE-SECRET',
			{ 'content-type': 'application/x-www-form-urlencoded' },
			'grant_type=refresh_token&refresh_token=REFRESH-SECRET&code=AUTH-CODE-SECRET&code_verifier=VERIFIER-SECRET',
		);
		await send('/ok', {}, '');
		server.close();
		await once(server, 'close');

		const log = lines.join('');
		expect(lines.length).toBe(2);
		expect(log).toContain('/oauth/token');
		expect(log).not.toContain('/ok');
		for (const secret of ['ACCESS-TOKEN-SECRET', 'COOKIE-SECRET', 'SESSION-SECRET', 'REDIRECT-CODE-SECRET', 'QUERY-CODE-SECRET', 'REFRESH-SECRET', 'AUTH-CODE-SECRET', 'VERIFIER-SECRET']) {
			expect(log).not.toContain(secret);
		}
		expect(log).toContain('[redacted]');
	});
});
