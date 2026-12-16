import { Injectable } from '@nestjs/common';
import { HttpsClient } from '@/infra/https/https.client';
import type { KevSource } from '../ports/kev.source';

// CISA Known Exploited Vulnerabilities 카탈로그(JSON). 형식은 https://www.cisa.gov/known-exploited-vulnerabilities-catalog
export const KEV_FEED_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
// 피드는 2MB 남짓이다. 이보다 크면 비정상 응답으로 보고 읽지 않는다(공용 HttpsClient에는 크기 제한이 없다)
export const KEV_MAX_BYTES = 10 * 1024 * 1024;

async function readLimited(response: Response, limit: number): Promise<string> {
	const chunks: Uint8Array[] = [];
	let size = 0;
	if (response.body) {
		const reader = response.body.getReader() as ReadableStreamDefaultReader<Uint8Array>;
		for (let read = await reader.read(); !read.done; read = await reader.read()) {
			size += read.value.byteLength;
			if (size > limit) {
				// 남은 본문은 받지 않는다. 취소가 끝나길 기다리지 않는다(스트림에 따라 끝나지 않는다)
				reader.cancel().catch(() => undefined);
				throw new Error(`KEV 피드가 크기 상한(${limit}바이트)을 넘었다`);
			}
			chunks.push(read.value);
		}
	}
	return Buffer.concat(chunks).toString('utf8');
}

@Injectable()
export class CisaKevSource implements KevSource {
	constructor(private readonly https: HttpsClient) {}

	async fetchFeed(): Promise<unknown> {
		const text = await readLimited(await this.https.get(KEV_FEED_URL), KEV_MAX_BYTES);
		try {
			return JSON.parse(text);
		} catch {
			throw new Error('KEV 피드 형식이 틀렸다: JSON이 아니다');
		}
	}
}
