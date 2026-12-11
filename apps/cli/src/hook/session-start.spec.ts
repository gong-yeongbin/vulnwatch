import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { MemoryStore } from '../../test/memory-store';
import { DEVICE_CODE, LOGIN_LINK, lockText, readCacheFile, runHookCommand, SERVER } from '../../test/hook-harness';
import { MAX_LOCK_BYTES } from '../io/safe-read';

type Sent = { name: string; version?: string };
const vuln = (id: string) => ({ verdict: 'vulnerable', package: 'lodash', version: '4.17.20', id, severity: 'HIGH', fixed: '4.17.21' });
const LINE_1 = 'vulnerable lodash@4.17.20 GHSA-35jh-r3h4-6jhm HIGH fixed=4.17.21';
const LINE_2 = 'vulnerable lodash@4.17.20 GHSA-test-0002 HIGH fixed=4.17.21';

describe('SessionStart 훅 (T100, T156)', () => {
	let root: string;
	let project: string;
	let cache: string;
	let ids = ['GHSA-35jh-r3h4-6jhm'];
	const sent: Sent[][] = [];
	const server = setupServer(
		http.post(`${SERVER}/api/check`, async ({ request }) => {
			const { packages } = (await request.json()) as { packages: Sent[] };
			sent.push(packages);
			const hit = packages.some((p) => p.name === 'lodash' && p.version === '4.17.20');
			return HttpResponse.json({ results: hit ? ids.map(vuln) : [] });
		}),
		http.post(`${SERVER}/oauth/token`, () => HttpResponse.json({ error: 'invalid_grant' }, { status: 400 })),
		http.post(`${SERVER}/oauth/device/code`, () => HttpResponse.json(DEVICE_CODE)),
	);
	const start = (store?: MemoryStore, env?: Record<string, string>) =>
		runHookCommand('session-start', { hook_event_name: 'SessionStart', source: 'startup', cwd: project }, { home: join(root, 'home'), cache, store, env });
	const writeLock = (packages: Record<string, string>) => writeFile(join(project, 'package-lock.json'), lockText(packages));

	beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
	beforeEach(async () => {
		root = await mkdtemp(join(tmpdir(), 'vulnwatch-cli-session-'));
		project = join(root, 'project');
		cache = join(root, 'cache');
		await mkdir(project);
		await writeLock({ lodash: '4.17.20', a: '1.0.0' });
		await writeFile(join(project, 'package.json'), JSON.stringify({ dependencies: { lodash: '^4.17.0' }, devDependencies: { a: '^1.0.0' } }));
		ids = ['GHSA-35jh-r3h4-6jhm'];
		sent.length = 0;
	});
	afterEach(async () => {
		server.resetHandlers();
		await rm(root, { recursive: true, force: true });
	});
	afterAll(() => server.close());

	it('새 결과만 낸다: 첫 실행, 반복, 새 ID, 버전 바뀜과 되돌림, lock 없음·깨짐', async () => {
		// (1) 캐시 없이
		const first = await start();
		expect(first.code).toBe(0);
		expect(first.json).toEqual([{ systemMessage: LINE_1, hookSpecificOutput: { hookEventName: 'SessionStart', additionalContext: LINE_1 } }]);
		expect(sent.flat()).toEqual([
			{ name: 'lodash', version: '4.17.20' },
			{ name: 'a', version: '1.0.0' },
		]);
		expect(new Set((await readCacheFile(cache))?.checked)).toEqual(new Set(['lodash@4.17.20', 'a@1.0.0', 'lodash@^4.17.0', 'a@^1.0.0']));

		// (2) 같은 입력: 다시 보내지만 출력 없음
		sent.length = 0;
		expect((await start()).out).toEqual([]);
		expect(sent.flat()).toHaveLength(2);

		// (3) 새 ID만
		ids = ['GHSA-35jh-r3h4-6jhm', 'GHSA-test-0002'];
		expect((await start()).json.map((j) => j.systemMessage)).toEqual([LINE_2]);

		// (4) 4.17.21로 바뀌면 (b)에서 지워지고, 되돌리면 두 줄이 다시 나온다
		await writeLock({ lodash: '4.17.21', a: '1.0.0' });
		expect((await start()).out).toEqual([]);
		expect((await readCacheFile(cache))?.reported).toEqual([]);
		await writeLock({ lodash: '4.17.20', a: '1.0.0' });
		expect((await start()).json.map((j) => j.systemMessage)).toEqual([`${LINE_1}\n${LINE_2}`]);
		const after4 = await readCacheFile(cache);

		// (5) lock 없음: 출력·요청 없음
		sent.length = 0;
		await rm(join(project, 'package-lock.json'));
		expect((await start()).out).toEqual([]);
		// (6) 깨진 lock·크기 초과: 건너뜀 한 줄, 요청 없음
		await writeFile(join(project, 'package-lock.json'), '{');
		expect((await start()).json).toEqual([{ systemMessage: '검사를 건너뛰었습니다' }]);
		await writeFile(join(project, 'package-lock.json'), Buffer.alloc(MAX_LOCK_BYTES + 1, 0x20));
		expect((await start()).json).toEqual([{ systemMessage: '검사를 건너뛰었습니다' }]);
		expect(sent).toEqual([]);
		expect(await readCacheFile(cache)).toEqual(after4);
	});

	it('서버 장애면 건너뜀 한 줄이고 캐시를 만들지 않는다', async () => {
		server.use(http.post(`${SERVER}/api/check`, () => new HttpResponse(null, { status: 500 })));
		expect((await start()).json).toEqual([{ systemMessage: '검사를 건너뛰었습니다' }]);
		expect(await readCacheFile(cache)).toBeNull();
	});

	it('미로그인·리프레시 거부면 로그인 링크 안내만, 서버 검사 요청 없음 (T156)', async () => {
		const expired = new MemoryStore();
		expired.entries.set(SERVER, { access_token: 'old', refresh_token: 'r', expires_at: 0, email: null });
		for (const store of [new MemoryStore(), expired]) {
			const { code, json } = await start(store);
			expect(code).toBe(0);
			expect(json).toHaveLength(1);
			expect(Object.keys(json[0]!)).toEqual(['systemMessage']);
			expect(json[0]!.systemMessage).toContain(LOGIN_LINK);
			expect(json[0]!.systemMessage).not.toMatch(/만료|임박/);
		}
		expect(sent).toEqual([]);
	});

	it('서버 주소가 잘못되면 stderr에 이유, stdout에 건너뜀 한 줄 (T98)', async () => {
		const { code, json, err } = await start(undefined, { VULNWATCH_URL: 'http://vulnwatch.example' });
		expect(code).toBe(0);
		expect(json).toEqual([{ systemMessage: '검사를 건너뛰었습니다' }]);
		expect(err[0]).toContain('https');
		expect(sent).toEqual([]);
	});
});
