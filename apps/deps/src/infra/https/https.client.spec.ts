import { delay, http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { HttpsClient } from './https.client';

describe('HttpsClient', () => {
	const requests: string[] = [];
	const server = setupServer(
		http.all('*', ({ request }) => {
			requests.push(request.url);
			if (request.url.endsWith('/missing')) return new HttpResponse(null, { status: 404 });
			if (request.url.endsWith('/broken')) return new HttpResponse(null, { status: 500 });
			if (request.url.endsWith('/to-http')) return HttpResponse.redirect('http://example.com/plain', 302);
			if (request.url.endsWith('/to-https')) return HttpResponse.redirect('https://example.com/data', 302);
			if (request.url.endsWith('/loop')) return HttpResponse.redirect('https://example.com/loop', 302);
			return HttpResponse.text('ok');
		}),
	);

	beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
	afterEach(() => (requests.length = 0));
	afterAll(() => server.close());

	const client = new HttpsClient();

	it('https 주소만 요청한다', async () => {
		await expect((await client.get('https://example.com/data')).text()).resolves.toBe('ok');
		expect(requests).toEqual(['https://example.com/data']);
	});

	it('http·file 주소는 요청을 보내지 않고 거부한다', async () => {
		await expect(client.get('http://example.com/data')).rejects.toThrow('https 주소만 받는다');
		await expect(client.get('file:///etc/passwd')).rejects.toThrow('https 주소만 받는다');
		expect(requests).toEqual([]);
	});

	it('응답이 2xx가 아니면 실패한다', async () => {
		await expect(client.get('https://example.com/missing')).rejects.toThrow('다운로드 실패(404)');
	});

	it('find는 404면 null, 그 밖의 실패는 예외, 성공이면 응답을 준다', async () => {
		expect(await client.find('https://example.com/missing')).toBeNull();
		await expect(client.find('https://example.com/broken')).rejects.toThrow('다운로드 실패(500)');
		await expect((await client.find('https://example.com/data'))?.text()).resolves.toBe('ok');
		await expect(client.find('http://example.com/data')).rejects.toThrow('https 주소만 받는다');
	});

	it('https 리다이렉트는 따라간다', async () => {
		await expect((await client.get('https://example.com/to-https')).text()).resolves.toBe('ok');
		expect(requests).toEqual(['https://example.com/to-https', 'https://example.com/data']);
	});

	it('http로 가는 리다이렉트는 요청을 보내지 않고 거부한다', async () => {
		await expect(client.get('https://example.com/to-http')).rejects.toThrow('https 주소만 받는다');
		expect(requests).toEqual(['https://example.com/to-http']);
	});

	it('리다이렉트가 5번을 넘으면 실패한다', async () => {
		await expect(client.get('https://example.com/loop')).rejects.toThrow('리다이렉트가 너무 많다');
		expect(requests).toHaveLength(6);
	});

	it('timeoutMs 안에 응답이 오지 않으면 실패한다', async () => {
		server.use(
			http.get('https://example.com/slow', async () => {
				await delay(300);
				return HttpResponse.text('late');
			}),
		);
		await expect(client.find('https://example.com/slow', { timeoutMs: 50 })).rejects.toThrow();
	});
});
