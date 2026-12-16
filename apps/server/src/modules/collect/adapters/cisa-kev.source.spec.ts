import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { kevFixture } from '../../../../test/fixtures';
import { HttpsClient } from '@/infra/https/https.client';
import { CisaKevSource, KEV_FEED_URL, KEV_MAX_BYTES } from './cisa-kev.source';

// 정확히 size바이트인 유효 JSON({"vulnerabilities":[]} 뒤를 공백으로 채운다)
const paddedJson = (size: number) => {
	const json = '{"vulnerabilities":[]}';
	return json + ' '.repeat(size - json.length);
};

describe('CisaKevSource', () => {
	let respond: () => Response = () => HttpResponse.json(kevFixture() as object);
	const server = setupServer(http.get(KEV_FEED_URL, () => respond()));
	beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
	afterAll(() => server.close());

	const source = new CisaKevSource(new HttpsClient());

	it('CISA 공식 피드 주소를 상수로 쓴다', () => {
		expect(KEV_FEED_URL).toBe('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json');
	});

	it('피드 JSON을 그대로 돌려준다', async () => {
		respond = () => HttpResponse.json(kevFixture() as object);
		expect(await source.fetchFeed()).toEqual(kevFixture());
	});

	it('2xx가 아니면 예외', async () => {
		respond = () => new HttpResponse(null, { status: 500 });
		await expect(source.fetchFeed()).rejects.toThrow('다운로드 실패(500)');
	});

	it('JSON이 아니면 형식 오류 예외', async () => {
		respond = () => HttpResponse.html('<html>blocked</html>');
		await expect(source.fetchFeed()).rejects.toThrow('KEV 피드 형식이 틀렸다');
	});

	it('정확히 크기 상한(10MB)인 본문은 받는다', async () => {
		expect(KEV_MAX_BYTES).toBe(10 * 1024 * 1024);
		respond = () => HttpResponse.text(paddedJson(KEV_MAX_BYTES));
		expect(await source.fetchFeed()).toEqual({ vulnerabilities: [] });
	});

	it('크기 상한을 1바이트라도 넘으면 예외', async () => {
		respond = () => HttpResponse.text(paddedJson(KEV_MAX_BYTES + 1));
		await expect(source.fetchFeed()).rejects.toThrow('크기 상한');
	});

	it('본문이 없으면 형식 오류 예외', async () => {
		respond = () => new HttpResponse(null, { status: 204 });
		await expect(source.fetchFeed()).rejects.toThrow('KEV 피드 형식이 틀렸다');
	});
});
