import { gzipSync } from 'node:zlib';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { arrayBufferOf } from '../../../../test/fixtures';
import { HttpsClient } from '@/infra/https/https.client';
import { EPSS_URL, EpssDownloadSource } from './epss-download.source';

describe('EpssDownloadSource', () => {
	const text = '#model_version:v2026.06.15,score_date:2026-12-09T12:00:20Z\ncve,epss,percentile\nCVE-1999-0001,0.04753,0.92205\n';
	const server = setupServer(http.get(EPSS_URL, () => HttpResponse.arrayBuffer(arrayBufferOf(gzipSync(text)))));
	beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
	afterAll(() => server.close());

	it('gzip CSV를 받아 압축을 푼 텍스트를 준다', async () => {
		expect(await new EpssDownloadSource(new HttpsClient()).download()).toBe(text);
	});
});
