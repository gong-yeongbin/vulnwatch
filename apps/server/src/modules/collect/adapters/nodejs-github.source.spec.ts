import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { nodeIndexFixture, nodeScheduleFixture } from '../../../../test/fixtures';
import { HttpsClient } from '@/infra/https/https.client';
import { NODE_SCHEDULE_URL, NODE_VULNERABILITIES_URL, NodejsGithubSource } from './nodejs-github.source';

describe('NodejsGithubSource', () => {
	let vulnerabilities: () => Response = () => HttpResponse.json(nodeIndexFixture() as object);
	let schedule: () => Response = () => HttpResponse.json(nodeScheduleFixture() as object);
	const server = setupServer(
		http.get(NODE_VULNERABILITIES_URL, () => vulnerabilities()),
		http.get(NODE_SCHEDULE_URL, () => schedule()),
	);
	beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
	afterEach(() => {
		vulnerabilities = () => HttpResponse.json(nodeIndexFixture() as object);
		schedule = () => HttpResponse.json(nodeScheduleFixture() as object);
	});
	afterAll(() => server.close());

	const source = new NodejsGithubSource(new HttpsClient());

	it('security-wg 코어 목록과 Release 일정의 https 주소를 상수로 쓴다', () => {
		expect(NODE_VULNERABILITIES_URL).toBe('https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json');
		expect(NODE_SCHEDULE_URL).toBe('https://raw.githubusercontent.com/nodejs/Release/main/schedule.json');
	});

	it('두 JSON을 그대로 돌려준다', async () => {
		expect(await source.fetchVulnerabilities()).toEqual(nodeIndexFixture());
		expect(await source.fetchSchedule()).toEqual(nodeScheduleFixture());
	});

	it('2xx가 아니면 예외', async () => {
		vulnerabilities = () => new HttpResponse(null, { status: 500 });
		schedule = () => new HttpResponse(null, { status: 500 });
		await expect(source.fetchVulnerabilities()).rejects.toThrow('다운로드 실패(500)');
		await expect(source.fetchSchedule()).rejects.toThrow('다운로드 실패(500)');
	});

	it('JSON이 아니면 형식 오류 예외', async () => {
		vulnerabilities = () => HttpResponse.html('<html>blocked</html>');
		schedule = () => HttpResponse.html('<html>blocked</html>');
		await expect(source.fetchVulnerabilities()).rejects.toThrow('Node.js 취약점 목록 형식이 틀렸다: JSON이 아니다');
		await expect(source.fetchSchedule()).rejects.toThrow('Node.js 릴리스 일정 형식이 틀렸다: JSON이 아니다');
	});
});
