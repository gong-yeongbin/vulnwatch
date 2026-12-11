import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { runHookCommand, SERVER } from '../../test/hook-harness';

type Sent = { name: string; version?: string };
const RESULTS: Record<string, object> = {
	'vulnwatch-test-malicious': { verdict: 'malicious', package: 'vulnwatch-test-malicious', version: null, id: 'MAL-TEST-0001', severity: null, fixed: null },
	lodash: { verdict: 'vulnerable', package: 'lodash', version: '4.17.20', id: 'GHSA-35jh-r3h4-6jhm', severity: 'HIGH', fixed: '4.17.21' },
};

describe('PreToolUse 훅 (T101, T102)', () => {
	let root: string;
	let project: string;
	const bodies: unknown[] = [];
	const server = setupServer(
		http.post(`${SERVER}/api/check`, async ({ request }) => {
			const body = (await request.json()) as { packages: Sent[] };
			bodies.push(body);
			return HttpResponse.json({ results: body.packages.flatMap((p) => (RESULTS[p.name] ? [RESULTS[p.name]] : [])) });
		}),
	);
	const pre = (command: string, tool_name = 'Bash') =>
		runHookCommand('pre-tool-use', { hook_event_name: 'PreToolUse', cwd: project, tool_name, tool_input: { command } }, { home: join(root, 'home'), cache: join(root, 'cache') });

	beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
	beforeEach(async () => {
		root = await mkdtemp(join(tmpdir(), 'vulnwatch-cli-pre-'));
		project = join(root, 'project');
		await mkdir(project);
		bodies.length = 0;
	});
	afterEach(() => rm(root, { recursive: true, force: true }));
	afterAll(() => server.close());

	it('확인된 악성은 매번 차단하고, 서버에는 이름(·버전)만 보낸다 (T101)', async () => {
		for (let i = 0; i < 2; i++) {
			const { code, json } = await pre('npm i vulnwatch-test-malicious');
			expect(code).toBe(0);
			expect(json).toEqual([
				{
					hookSpecificOutput: {
						hookEventName: 'PreToolUse',
						permissionDecision: 'deny',
						permissionDecisionReason: 'malicious vulnwatch-test-malicious@? MAL-TEST-0001',
					},
				},
			]);
		}
		expect(bodies).toEqual([{ packages: [{ name: 'vulnwatch-test-malicious' }] }, { packages: [{ name: 'vulnwatch-test-malicious' }] }]);
	});

	it('취약·결과 없음은 아무것도 내지 않는다(설치 뒤 PostToolUse가 알린다) (T102)', async () => {
		expect((await pre('npm i some-unknown-pkg')).out).toEqual([]);
		bodies.length = 0;
		const vulnerable = await pre('npm i lodash@4.17.20');
		expect(vulnerable.out).toEqual([]);
		expect(bodies).toEqual([{ packages: [{ name: 'lodash', version: '4.17.20' }] }]);
	});

	it('설치가 아닌 Bash·다른 도구는 서버 호출 없이 출력 없음, 장애는 건너뜀 한 줄로 통과 (T102)', async () => {
		expect((await pre('ls')).out).toEqual([]);
		expect((await pre('npm i lodash', 'Read')).out).toEqual([]);
		expect(bodies).toEqual([]);

		server.use(http.post(`${SERVER}/api/check`, () => new HttpResponse(null, { status: 503 })));
		const { code, json } = await pre('npm i lodash');
		expect(code).toBe(0);
		expect(json).toEqual([{ systemMessage: '검사를 건너뛰었습니다' }]);
		server.resetHandlers();
	});
});
