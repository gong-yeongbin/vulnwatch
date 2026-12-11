import { Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { delay, http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { npmFixture } from '../../../../test/fixtures';
import { HttpsClient } from '@/infra/https/https.client';
import { ValkeyService } from '@/infra/valkey/valkey.service';
import { DOWNLOADS_URL, FOUND_TTL_SEC, MISSING_TTL_SEC, NpmRegistry, REGISTRY_TIMEOUT_MS, REGISTRY_URL, registryCacheKey } from './npm-registry';

// docker compose의 valkey 위에서 본다(`pnpm docker:up` 선행). 외부 요청은 msw가 응답한다
describe('NpmRegistry (통합)', () => {
	const valkey = new ValkeyService(new ConfigService({ REDIS_URL: process.env.REDIS_URL }));
	const registry = new NpmRegistry(new HttpsClient(), valkey);
	const requests: string[] = [];
	let downloads: () => Response | Promise<Response> = () => HttpResponse.json({ downloads: 50_000_000, package: 'lodash' });
	const server = setupServer(
		http.get(`${REGISTRY_URL}/lodash`, () => HttpResponse.json(npmFixture('lodash') as object)),
		http.get(`${REGISTRY_URL}/@scope%2Fpkg`, () => HttpResponse.json({ 'dist-tags': { latest: '1.0.0' }, versions: { '1.0.0': {} }, time: { created: '2026-12-01T00:00:00Z' } })),
		http.get(`${REGISTRY_URL}/deps-test-missing`, () => new HttpResponse(null, { status: 404 })),
		http.get(`${REGISTRY_URL}/deps-test-broken`, () => new HttpResponse(null, { status: 500 })),
		http.get(`${REGISTRY_URL}/deps-test-slow`, async () => {
			await delay(REGISTRY_TIMEOUT_MS + 500);
			return HttpResponse.json({});
		}),
		http.get(`${REGISTRY_URL}/deps-test-garbage`, () => HttpResponse.json({ versions: 'x' })),
		http.get(`${DOWNLOADS_URL}/*`, () => downloads()),
	);
	const names = ['lodash', '@scope/pkg', 'deps-test-missing', 'deps-test-broken', 'deps-test-slow', 'deps-test-garbage'];
	const clearCache = () => valkey.del(...names.map(registryCacheKey));

	beforeAll(async () => {
		vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
		server.events.on('request:start', ({ request }) => requests.push(request.url));
		server.listen({ onUnhandledRequest: 'error' });
		await valkey.onModuleInit();
	});
	beforeEach(async () => {
		requests.length = 0;
		downloads = () => HttpResponse.json({ downloads: 50_000_000, package: 'lodash' });
		await clearCache();
	});
	afterAll(async () => {
		server.close();
		vi.restoreAllMocks();
		await clearCache();
		await valkey.onModuleDestroy();
	});

	// @scope/pkg는 2026-12-01 생성. NOW 기준 30일 이내(새 패키지), lodash는 2012년 생성
	const NOW = new Date('2026-12-11T00:00:00Z');

	it('버전 목록·latest·생성일을 받고, 오래된 패키지는 다운로드 수를 묻지 않는다(null). 두 번째는 캐시에서 준다 (T37)', async () => {
		const expected = {
			status: 'found',
			versions: ['4.17.19', '4.17.20', '4.17.21'],
			latest: '4.17.21',
			createdAt: new Date('2012-04-23T16:37:11.912Z'),
			weeklyDownloads: null,
		};
		expect(await registry.lookup('lodash', NOW)).toEqual(expected);
		expect(await registry.lookup('lodash', NOW)).toEqual(expected);

		// registry 한 번만(다운로드 API는 부르지 않는다)
		expect(requests).toEqual([`${REGISTRY_URL}/lodash`]);
		expect(registryCacheKey('lodash').startsWith('vulnwatch:')).toBe(true);
		const ttl = await valkey.ttl(registryCacheKey('lodash'));
		expect(ttl).toBeGreaterThan(0);
		expect(ttl).toBeLessThanOrEqual(FOUND_TTL_SEC);
	});

	it('scope 이름은 /를 %2F로 바꿔 조회하고, 새 패키지는 다운로드 수도 받아 캐시한다', async () => {
		expect(await registry.lookup('@scope/pkg', NOW)).toMatchObject({ status: 'found', latest: '1.0.0', weeklyDownloads: 50_000_000 });
		expect(requests).toEqual([`${REGISTRY_URL}/@scope%2Fpkg`, `${DOWNLOADS_URL}/@scope/pkg`]);
		expect(await valkey.exists(registryCacheKey('@scope/pkg'))).toBe(1);
	});

	it('404는 "없음"이고 짧게 캐시한다 (T38)', async () => {
		expect(await registry.lookup('deps-test-missing')).toEqual({ status: 'missing' });
		expect(await registry.lookup('deps-test-missing')).toEqual({ status: 'missing' });
		expect(requests.filter((url) => url.startsWith(REGISTRY_URL))).toHaveLength(1);
		const ttl = await valkey.ttl(registryCacheKey('deps-test-missing'));
		expect(ttl).toBeGreaterThan(0);
		expect(ttl).toBeLessThanOrEqual(MISSING_TTL_SEC);
	});

	it('500·시간 초과·형식 오류는 "알 수 없음"이고 캐시하지 않는다 (T38)', async () => {
		for (const name of ['deps-test-broken', 'deps-test-slow', 'deps-test-garbage']) {
			expect(await registry.lookup(name)).toEqual({ status: 'unknown' });
			expect(await valkey.exists(registryCacheKey(name))).toBe(0);
		}
	}, 10_000);

	it('새 패키지의 다운로드 API가 실패(429 등)하면 다운로드 수만 null이고 캐시하지 않는다. 404면 0', async () => {
		downloads = () => new HttpResponse(null, { status: 429 });
		expect(await registry.lookup('@scope/pkg', NOW)).toMatchObject({ status: 'found', weeklyDownloads: null });
		expect(await valkey.exists(registryCacheKey('@scope/pkg'))).toBe(0);

		downloads = () => new HttpResponse(null, { status: 404 });
		expect(await registry.lookup('@scope/pkg', NOW)).toMatchObject({ status: 'found', weeklyDownloads: 0 });
	});
});

describe('NpmRegistry (Valkey 오류)', () => {
	const server = setupServer(
		http.get(`${REGISTRY_URL}/deps-test-missing`, () => new HttpResponse(null, { status: 404 })),
		http.get(`${DOWNLOADS_URL}/*`, () => new HttpResponse(null, { status: 404 })),
	);
	beforeAll(() => {
		vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
		server.listen({ onUnhandledRequest: 'error' });
	});
	afterAll(() => {
		server.close();
		vi.restoreAllMocks();
	});

	it('캐시를 읽고 쓰지 못해도 registry 결과를 준다', async () => {
		const broken = { get: () => Promise.reject(new Error('down')), set: () => Promise.reject(new Error('down')) } as unknown as ValkeyService;
		expect(await new NpmRegistry(new HttpsClient(), broken).lookup('deps-test-missing')).toEqual({ status: 'missing' });
	});
});
