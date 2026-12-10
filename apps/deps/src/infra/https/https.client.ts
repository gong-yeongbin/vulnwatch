import { Injectable } from '@nestjs/common';

// 다운로드 하나가 이보다 오래 걸리면 끊는다. OSV npm 전체 덤프(수백 MB)도 이 안에 받는다.
const TIMEOUT_MS = 10 * 60 * 1000;
const MAX_REDIRECTS = 5;

// 외부 데이터(OSV·EPSS)를 받는 HTTP 클라이언트. https만 받는다.
// 리다이렉트도 직접 따라가며 https인지 먼저 확인한다(평문 http 요청을 보내지 않는다).
@Injectable()
export class HttpsClient {
	// 2xx가 아니면 예외
	async get(url: string): Promise<Response> {
		const response = await this.request(url);
		if (!response.ok) throw new Error(`다운로드 실패(${response.status}): ${response.url || url}`);
		return response;
	}

	// 404면 null, 그 밖의 2xx가 아닌 응답은 예외
	async find(url: string): Promise<Response | null> {
		const response = await this.request(url);
		if (response.status === 404) return null;
		if (!response.ok) throw new Error(`다운로드 실패(${response.status}): ${response.url || url}`);
		return response;
	}

	private async request(url: string): Promise<Response> {
		const signal = AbortSignal.timeout(TIMEOUT_MS);
		let current = url;
		for (let redirects = 0; ; redirects++) {
			assertHttps(current);
			const response = await fetch(current, { signal, redirect: 'manual' });
			const location = response.headers.get('location');
			if (response.status < 300 || response.status >= 400 || !location) return response;
			if (redirects === MAX_REDIRECTS) throw new Error(`리다이렉트가 너무 많다: ${url}`);
			current = new URL(location, current).toString();
		}
	}
}

function assertHttps(url: string): void {
	if (new URL(url).protocol !== 'https:') throw new Error(`https 주소만 받는다: ${url}`);
}
