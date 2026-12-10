import { gunzipSync } from 'node:zlib';
import { Injectable } from '@nestjs/common';
import { HttpsClient } from '@/infra/https/https.client';
import type { EpssSource } from '../ports/epss.source';

// FIRST EPSS의 하루치 전체 점수(gzip CSV, 약 3MB)
export const EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';

@Injectable()
export class EpssDownloadSource implements EpssSource {
	constructor(private readonly https: HttpsClient) {}

	async download(): Promise<string> {
		const response = await this.https.get(EPSS_URL);
		return gunzipSync(Buffer.from(await response.arrayBuffer())).toString('utf8');
	}
}
