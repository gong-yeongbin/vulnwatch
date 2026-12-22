import { Injectable } from '@nestjs/common';
import { HttpsClient } from '@/infra/https/https.client';
import type { NodeRuntimeSource } from '../ports/node-runtime.source';

// Node.js 코어 취약점 목록(nodejs/security-wg, MIT)과 메이저별 일정(nodejs/Release). 둘 다 GitHub 기본 브랜치의 원본 파일이다
export const NODE_VULNERABILITIES_URL = 'https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json';
export const NODE_SCHEDULE_URL = 'https://raw.githubusercontent.com/nodejs/Release/main/schedule.json';

@Injectable()
export class NodejsGithubSource implements NodeRuntimeSource {
	constructor(private readonly https: HttpsClient) {}

	fetchVulnerabilities(): Promise<unknown> {
		return this.fetchJson(NODE_VULNERABILITIES_URL, 'Node.js 취약점 목록');
	}

	fetchSchedule(): Promise<unknown> {
		return this.fetchJson(NODE_SCHEDULE_URL, 'Node.js 릴리스 일정');
	}

	private async fetchJson(url: string, name: string): Promise<unknown> {
		const text = await (await this.https.get(url)).text();
		try {
			return JSON.parse(text);
		} catch {
			throw new Error(`${name} 형식이 틀렸다: JSON이 아니다`);
		}
	}
}
