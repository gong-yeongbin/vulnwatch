import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { MemoryStore } from '../../test/memory-store';
import { DEVICE_CODE, HARNESS_NODE, HOOK_LOGIN, lockText, loggedIn, NOW, readCacheFile, runHookCommand, SERVER } from '../../test/hook-harness';
import { cachePath, loadCache, saveCache } from '../cache';
import { MAX_LOCK_BYTES } from '../io/safe-read';
import { findingsMessage } from './output';
import { SCAN_COOLDOWN_MS, SCAN_INTERVAL_MS } from './session-start';

type Sent = { name: string; version?: string };
const vuln = (id: string) => ({ verdict: 'vulnerable', package: 'lodash', version: '4.17.20', id, severity: 'HIGH', fixed: '4.17.21', known_exploited: false });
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
	const start = (store?: MemoryStore, env?: Record<string, string>, now?: number) =>
		runHookCommand('session-start', { hook_event_name: 'SessionStart', source: 'startup', cwd: project }, { home: join(root, 'home'), cache, store, env, now });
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

	// 취약 경고의 기본은 once라, 캐시 내용을 프롬프트마다 보려고 always로 부른다
	const prompt = () => runHookCommand('user-prompt-submit', { cwd: project, prompt: 'hi', session_id: 's1' }, { home: join(root, 'home'), cache, env: { VULNWATCH_WARN_VULNERABLE: 'always' } });
	const shown = async () => (await prompt()).json.map((j) => j.hookSpecificOutput?.additionalContext);
	// 마지막 전체 검사 시각을 고친다(하네스의 now는 NOW 고정이라 캐시 쪽을 옮긴다). 기본은 간격보다 오래전
	const setScannedAt = async (scannedAt: number) => {
		const path = await cachePath(project, { XDG_CACHE_HOME: cache }, join(root, 'home'));
		const current = await loadCache(path);
		await saveCache(path, { ...current!, scannedAt });
	};
	const age = (ms = SCAN_INTERVAL_MS) => setScannedAt(NOW - ms);

	it('결과는 내지 않고 캐시에 새로 쓴다(프롬프트가 보인다): 첫 실행, 반복, 새 ID, 버전 바뀜과 되돌림, lock 없음·깨짐', async () => {
		// (1) 캐시 없이
		const first = await start();
		expect(first).toMatchObject({ code: 0, out: [] });
		expect(sent.flat()).toEqual([
			{ name: 'lodash', version: '4.17.20' },
			{ name: 'a', version: '1.0.0' },
		]);
		expect(new Set((await readCacheFile(cache))?.checked)).toEqual(new Set(['lodash@4.17.20', 'a@1.0.0', 'lodash@^4.17.0', 'a@^1.0.0']));
		const prompted = await prompt();
		expect(prompted.json).toEqual([{ systemMessage: findingsMessage([vuln('GHSA-35jh-r3h4-6jhm') as never]), hookSpecificOutput: { hookEventName: 'UserPromptSubmit', additionalContext: LINE_1 } }]);

		// (2) 같은 입력: 간격이 지났으면 다시 보내고 같은 결과(겹치지 않음)
		sent.length = 0;
		await age();
		expect((await start()).out).toEqual([]);
		expect(sent.flat()).toHaveLength(2);
		expect(await shown()).toEqual([LINE_1]);

		// (3) 새 ID가 더해진다
		ids = ['GHSA-35jh-r3h4-6jhm', 'GHSA-test-0002'];
		await age();
		await start();
		expect(await shown()).toEqual([`${LINE_1}\n${LINE_2}`]);

		// (4) 4.17.21로 바뀌면 결과가 없어지고, 되돌리면 다시 나온다
		await writeLock({ lodash: '4.17.21', a: '1.0.0' });
		await start();
		expect((await readCacheFile(cache))?.findings).toEqual([]);
		expect((await prompt()).out).toEqual([]);
		await writeLock({ lodash: '4.17.20', a: '1.0.0' });
		await start();
		expect(await shown()).toEqual([`${LINE_1}\n${LINE_2}`]);
		const after4 = await readCacheFile(cache);

		// (5) lock 없음: 출력·요청 없음
		sent.length = 0;
		await rm(join(project, 'package-lock.json'));
		expect((await start()).out).toEqual([]);
		// (6) 깨진 lock·크기 초과: 건너뜀 한 줄, 요청 없음, 캐시 그대로
		await writeFile(join(project, 'package-lock.json'), '{');
		expect((await start()).json).toEqual([{ systemMessage: '\nScan skipped' }]);
		await writeFile(join(project, 'package-lock.json'), Buffer.alloc(MAX_LOCK_BYTES + 1, 0x20));
		expect((await start()).json).toEqual([{ systemMessage: '\nScan skipped' }]);
		expect(sent).toEqual([]);
		expect(await readCacheFile(cache)).toEqual(after4);
	});

	it('최근(6시간 안)에 전체를 검사했고 lock이 그대로면 서버에 묻지 않는다. 지났거나 lock에 새 항목이 있으면 다시 검사한다', async () => {
		await start();
		expect(sent.flat()).toHaveLength(2);
		expect((await readCacheFile(cache))?.scannedAt).toBe(NOW);

		// 같은 lock, 방금 검사: 요청 없음, 경고는 캐시에서
		sent.length = 0;
		expect((await start()).out).toEqual([]);
		expect(sent).toEqual([]);
		expect(await shown()).toEqual([LINE_1]);
		// 간격 경계는 15:00 KST에서 본다(06:00 KST 기준과 겹치지 않게) (T9)
		const afternoon = NOW + SCAN_INTERVAL_MS;
		const store = () => {
			const memory = loggedIn();
			memory.entries.get(SERVER)!.expires_at = afternoon + 3600_000;
			return memory;
		};
		await setScannedAt(afternoon - SCAN_INTERVAL_MS + 1);
		await start(store(), undefined, afternoon);
		expect(sent).toEqual([]);

		// 간격이 지남, 시각이 미래(시계가 되돌려짐): 다시 검사
		for (const ms of [SCAN_INTERVAL_MS, -1000]) {
			await setScannedAt(afternoon - ms);
			sent.length = 0;
			await start(store(), undefined, afternoon);
			expect(sent.flat()).toHaveLength(2);
		}

		// lock에 새 항목: 최근이어도 전체를 다시 검사한다
		sent.length = 0;
		await setScannedAt(NOW);
		await writeLock({ lodash: '4.17.20', a: '1.0.0', b: '2.0.0' });
		await start();
		expect(sent.flat()).toHaveLength(3);
	});

	// a(직접 의존) → lodash(간접 의존). b도 lodash를 쓰되 package.json에 없는 간접 의존이다
	const viaLock = (direct: string[]) =>
		JSON.stringify({
			lockfileVersion: 3,
			packages: {
				'': { dependencies: Object.fromEntries(direct.map((name) => [name, '1.0.0'])) },
				'node_modules/a': { version: '1.0.0', dependencies: { lodash: '4.17.20' } },
				'node_modules/b': { version: '1.0.0', dependencies: { lodash: '4.17.20' } },
				'node_modules/lodash': { version: '4.17.20' },
			},
		});

	it('간접 의존의 결과에는 경유하는 직접 의존(via)을 달아 캐시에 쓰고, 프롬프트가 보인다. lock이 바뀌면 FileChanged가 via를 고친다', async () => {
		await writeFile(join(project, 'package-lock.json'), viaLock(['a']));
		await start();
		expect((await readCacheFile(cache))?.findings).toEqual([{ ...vuln('GHSA-35jh-r3h4-6jhm'), via: ['a'] }]);
		const [message] = (await prompt()).json;
		expect(message!.systemMessage).toContain('🔸 [Vulnerable] lodash@4.17.20 · via a');
		expect(message!.hookSpecificOutput?.additionalContext).toBe(`${LINE_1} via=a`);

		// 직접 의존이 바뀌면(b도 직접 의존) 새로 검사하지 않아도 via를 고친다
		sent.length = 0;
		await writeFile(join(project, 'package-lock.json'), viaLock(['a', 'b']));
		await runHookCommand('file-changed', { cwd: project, file_path: join(project, 'package-lock.json'), event: 'change' }, { home: join(root, 'home'), cache });
		expect(sent).toEqual([]);
		expect((await readCacheFile(cache))?.findings).toEqual([{ ...vuln('GHSA-35jh-r3h4-6jhm'), via: ['a', 'b'] }]);

		// lodash를 직접 의존으로 쓰면 via가 없다
		await writeFile(join(project, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': { dependencies: { lodash: '4.17.20' } }, 'node_modules/lodash': { version: '4.17.20' } } }));
		await runHookCommand('file-changed', { cwd: project, file_path: join(project, 'package-lock.json'), event: 'change' }, { home: join(root, 'home'), cache });
		expect((await readCacheFile(cache))?.findings).toEqual([vuln('GHSA-35jh-r3h4-6jhm')]);
	});

	it('서버 장애면 건너뜀 한 줄이고 캐시를 만들지 않는다', async () => {
		server.use(http.post(`${SERVER}/api/check`, () => new HttpResponse(null, { status: 500 })));
		expect((await start()).json).toEqual([{ systemMessage: '\nScan skipped' }]);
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
			expect(json[0]!.systemMessage).toContain(HOOK_LOGIN);
			expect(json[0]!.systemMessage).not.toMatch(/expire|soon/i);
		}
		expect(sent).toEqual([]);
	});

	it('서버 주소가 잘못되면 stderr에 이유, stdout에 건너뜀 한 줄 (T98)', async () => {
		const { code, json, err } = await start(undefined, { VULNWATCH_URL: 'http://vulnwatch.example' });
		expect(code).toBe(0);
		expect(json).toEqual([{ systemMessage: '\nScan skipped' }]);
		expect(err[0]).toContain('https');
		expect(sent).toEqual([]);
	});

	describe('공격이 확인된 취약점(known_exploited)', () => {
		const result = (name: string, verdict: string, severity: string | null, known_exploited: boolean) => ({ verdict, package: name, version: '1.0.0', id: `ID-${name}`, severity, fixed: null, known_exploited });
		const promptWith = (env: Record<string, string> = {}, text = 'hi') => runHookCommand('user-prompt-submit', { cwd: project, prompt: text, session_id: 's1' }, { home: join(root, 'home'), cache, env });
		const lines = async (env?: Record<string, string>) => (await promptWith(env)).json.map((j) => j.hookSpecificOutput?.additionalContext);
		const M = 'malicious m@1.0.0 ID-m';
		const K = 'vulnerable k@1.0.0 ID-k HIGH known_exploited';
		const N = 'vulnerable n@1.0.0 ID-n HIGH';

		it('KEV 취약은 설정 없이 프롬프트마다, 그 밖은 기존 반복 설정 그대로 (T45)', async () => {
			let nExploited = false;
			let mExploited = false;
			server.use(http.post(`${SERVER}/api/check`, () => HttpResponse.json({ results: [result('m', 'malicious', null, mExploited), result('k', 'vulnerable', 'HIGH', true), result('n', 'vulnerable', 'HIGH', nExploited)] })));
			await writeLock({ k: '1.0.0', n: '1.0.0', m: '1.0.0' });
			const fresh = async () => {
				await rm(cache, { recursive: true, force: true });
				await start();
			};

			// (1) 기본: 첫 번째 셋 다, 그 뒤 악성과 KEV만
			await fresh();
			expect(await lines()).toEqual([`${M}\n${K}\n${N}`]);
			expect(await lines()).toEqual([`${M}\n${K}`]);
			expect(await lines()).toEqual([`${M}\n${K}`]);
			// (3) shown에 KEV 키는 없고 n의 키는 있다
			const path = await cachePath(project, { XDG_CACHE_HOME: cache }, join(root, 'home'));
			expect([...(await loadCache(path))!.shown]).toEqual([JSON.stringify(['vulnerable', 'n', '1.0.0', 'ID-n'])]);
			// (4)(5) n이 KEV가 되고 전체 검사(쿨다운 밖)를 하면 바로 다음 프롬프트부터 매번
			nExploited = true;
			await setScannedAt(NOW - SCAN_COOLDOWN_MS);
			expect((await promptWith({}, '/vulnwatch:scan')).json[0]!.continue).toBe(false);
			const NK = `${N} known_exploited`;
			expect(await lines()).toEqual([`${M}\n${K}\n${NK}`]);
			expect(await lines()).toEqual([`${M}\n${K}\n${NK}`]);

			// (2) 둘 다 once: 첫 번째 셋 다, 그 뒤 KEV만
			nExploited = false;
			await fresh();
			const bothOnce = { VULNWATCH_WARN_MALICIOUS: 'once', VULNWATCH_WARN_VULNERABLE: 'once' };
			expect(await lines(bothOnce)).toEqual([`${M}\n${K}\n${N}`]);
			expect(await lines(bothOnce)).toEqual([K]);
			expect(await lines(bothOnce)).toEqual([K]);
			// 모르는 값이어도 KEV는 매번(취약은 기본 once라 n은 이미 보였다)
			expect(await lines({ VULNWATCH_WARN_VULNERABLE: 'ALWAYS' })).toEqual([`${M}\n${K}`]);

			// (6) 악성의 known_exploited는 보지 않는다: once면 한 번만
			mExploited = true;
			await fresh();
			const malOnce = { VULNWATCH_WARN_MALICIOUS: 'once' };
			expect(await lines(malOnce)).toEqual([`${M}\n${K}\n${N}`]);
			expect(await lines(malOnce)).toEqual([K]);
		});

		it('캐시 순서와 상관없이 프롬프트·/vulnwatch:scan(캐시 재사용) 모두 악성 → KEV 취약 → 나머지 취약 (T27)', async () => {
			await writeLock({ low: '1.0.0', ke: '1.0.0', mal: '1.0.0', crit: '1.0.0' });
			const findings = [result('low', 'vulnerable', 'LOW', false), result('ke', 'vulnerable', 'MODERATE', true), result('mal', 'malicious', null, false), result('crit', 'vulnerable', 'CRITICAL', false)];
			const path = await cachePath(project, { XDG_CACHE_HOME: cache }, join(root, 'home'));
			await saveCache(path, { checked: new Set(['low@1.0.0', 'ke@1.0.0', 'mal@1.0.0', 'crit@1.0.0']), findings: findings as never, shown: new Set(), scannedAt: NOW, runtime: { node: HARNESS_NODE, project: null } });

			expect(await lines()).toEqual([['malicious mal@1.0.0 ID-mal', 'vulnerable ke@1.0.0 ID-ke MODERATE known_exploited', 'vulnerable crit@1.0.0 ID-crit CRITICAL', 'vulnerable low@1.0.0 ID-low LOW'].join('\n')]);
			const stop = (await promptWith({}, '/vulnwatch:scan')).json[0]!.stopReason!;
			expect(stop).toContain('reusing the results');
			expect(stop.split('\n').filter((line) => line.includes('] ')).map((line) => ['\u001b[1;31m', '\u001b[1;33m', '\u001b[0m'].reduce((text, code) => text.replaceAll(code, ''), line))).toEqual([
				'  🚨 [Malicious] mal@1.0.0',
				'  ❗ [Vulnerable] ke@1.0.0',
				'  🔸 [Vulnerable] crit@1.0.0',
				'  🔸 [Vulnerable] low@1.0.0',
			]);
			expect(sent).toEqual([]);
		});

		it('간접 의존의 KEV 결과는 캐시에 via와 known_exploited가 함께 남는다 (T38)', async () => {
			server.use(http.post(`${SERVER}/api/check`, () => HttpResponse.json({ results: [{ ...vuln('GHSA-35jh-r3h4-6jhm'), known_exploited: true }] })));
			await writeFile(join(project, 'package-lock.json'), viaLock(['a']));
			await start();
			expect((await readCacheFile(cache))?.findings).toEqual([{ ...vuln('GHSA-35jh-r3h4-6jhm'), known_exploited: true, via: ['a'] }]);
		});
	});

	describe('/vulnwatch:scan', () => {
		const scan = (store?: MemoryStore, prompt = '/vulnwatch:scan') =>
			runHookCommand('user-prompt-submit', { cwd: project, prompt, session_id: 's1' }, { home: join(root, 'home'), cache, store });

		it('lock 전체를 검사해 결과 전부를 막은 프롬프트의 이유로 내고(맨 앞 줄바꿈 없이), 캐시 결과를 새로 쓴다', async () => {
			const { code, json } = await scan();
			expect(code).toBe(0);
			expect(json).toEqual([{ continue: false, stopReason: findingsMessage([vuln('GHSA-35jh-r3h4-6jhm') as never]) }]);
			expect(sent.flat()).toHaveLength(2);
			expect(await shown()).toEqual([LINE_1]);
			expect((await scan(undefined, '  /vulnwatch:scan 아무거나')).json[0]!.continue).toBe(false);
		});

		it('scan이 보인 결과는 보인 것으로 남겨 다음 프롬프트에 같은 취약 경고를 다시 내지 않는다(기본 once, 재사용한 결과도). always면 그대로 낸다', async () => {
			const next = () => runHookCommand('user-prompt-submit', { cwd: project, prompt: 'hi', session_id: 's1' }, { home: join(root, 'home'), cache });
			await scan();
			expect((await next()).json).toEqual([]);
			expect(await shown()).toEqual([LINE_1]);

			// 5분 안이라 캐시 결과를 다시 보인 scan도 보인 것으로 남긴다
			const path = await cachePath(project, { XDG_CACHE_HOME: cache }, join(root, 'home'));
			await saveCache(path, { ...(await loadCache(path))!, shown: new Set() });
			expect((await scan()).json[0]!.stopReason).toContain('reusing the results');
			expect((await next()).json).toEqual([]);
		});

		it('결과에 경유하는 직접 의존(via)을 달아 낸다', async () => {
			await writeFile(join(project, 'package-lock.json'), viaLock(['a']));
			const { json } = await scan();
			expect(json[0]!.stopReason).toContain('🔸 [Vulnerable] lodash@4.17.20 · via a');
			expect((await readCacheFile(cache))?.findings).toEqual([{ ...vuln('GHSA-35jh-r3h4-6jhm'), via: ['a'] }]);
		});

		it('5분 안에 검사했고 lock이 그대로면 서버에 묻지 않고 캐시 결과를 보인다. 지났거나 lock에 새 항목이 있으면 다시 검사한다', async () => {
			const first = findingsMessage([vuln('GHSA-35jh-r3h4-6jhm') as never]).slice(1);
			await scan();
			expect(sent.flat()).toHaveLength(2);

			// 방금 검사: 요청 없음, 같은 결과에 안내 한 줄
			sent.length = 0;
			expect((await scan()).json).toEqual([{ continue: false, stopReason: `\n${first}\n(scanned just now, reusing the results)` }]);
			await age(2 * 60_000);
			expect((await scan()).json[0]!.stopReason).toContain('(scanned 2 min ago, reusing the results)');
			expect(sent).toEqual([]);

			// 쿨다운이 지남, 시각이 미래: 다시 검사(시각을 갱신한다)
			for (const ms of [SCAN_COOLDOWN_MS, -1000]) {
				await age(ms);
				sent.length = 0;
				expect((await scan()).json).toEqual([{ continue: false, stopReason: `\n${first}` }]);
				expect(sent.flat()).toHaveLength(2);
			}
			expect((await readCacheFile(cache))?.scannedAt).toBe(NOW);

			// lock에 새 항목: 쿨다운 안이어도 다시 검사
			sent.length = 0;
			await writeLock({ lodash: '4.17.20', a: '1.0.0', b: '2.0.0' });
			await scan();
			expect(sent.flat()).toHaveLength(3);
		});

		it('쿨다운으로 보인 캐시에 문제가 없으면 없다고 안내와 함께 낸다', async () => {
			await writeLock({ a: '1.0.0' });
			await scan();
			expect((await scan()).json).toEqual([{ continue: false, stopReason: '\n✅ vulnwatch: no issues found\n(scanned just now, reusing the results)' }]);
		});

		it('문제가 없으면 없다고, lock이 없으면 없다고, 깨졌으면 건너뜀을 낸다', async () => {
			await writeLock({ a: '1.0.0' });
			expect((await scan()).json).toEqual([{ continue: false, stopReason: '\n✅ vulnwatch: no issues found' }]);
			await writeFile(join(project, 'package-lock.json'), '{');
			expect((await scan()).json).toEqual([{ continue: false, stopReason: '\nScan skipped' }]);
			await rm(join(project, 'package-lock.json'));
			expect((await scan()).json).toEqual([{ continue: false, stopReason: '\nvulnwatch: no lock file in this folder' }]);
		});

		it('로그인 전이면 링크를, 서버 장애면 건너뜀을 내고 캐시를 고치지 않는다', async () => {
			expect((await scan(new MemoryStore())).json).toEqual([{ continue: false, stopReason: `\n${HOOK_LOGIN}` }]);
			server.use(http.post(`${SERVER}/oauth/device/code`, () => new HttpResponse(null, { status: 500 })));
			expect((await scan(new MemoryStore())).json[0]!.stopReason).toContain('Could not reach the server');
			server.use(http.post(`${SERVER}/api/check`, () => new HttpResponse(null, { status: 500 })));
			expect((await scan()).json).toEqual([{ continue: false, stopReason: '\nScan skipped' }]);
			expect(await readCacheFile(cache)).toBeNull();
		});
	});

	describe('/vulnwatch:fix (Claude가 스킬로 처리한다. 훅은 멈추지 않는다)', () => {
		const fix = (prompt: string, store?: MemoryStore) => runHookCommand('user-prompt-submit', { cwd: project, prompt, session_id: 's1' }, { home: join(root, 'home'), cache, store });

		it.each(['/vulnwatch:fix', '/vulnwatch:fix lodash'])('%s: 로그인한 상태면 일반 프롬프트처럼 지나간다(검사 기록이 없으면 자동 재검사, 경고만) (T38)', async (prompt) => {
			const { code, json } = await fix(prompt);
			expect(code).toBe(0);
			expect(json).toEqual([
				{
					systemMessage: findingsMessage([vuln('GHSA-35jh-r3h4-6jhm') as never]),
					hookSpecificOutput: { hookEventName: 'UserPromptSubmit', additionalContext: LINE_1 },
				},
			]);
			expect(sent).toHaveLength(1);
		});

		it('로그인 전이면 세션의 첫 입력만 막고 링크를 보인다. 그다음은 지나간다', async () => {
			server.use(http.post(`${SERVER}/oauth/token`, () => HttpResponse.json({ error: 'authorization_pending' }, { status: 400 })));
			const store = new MemoryStore();
			expect((await fix('/vulnwatch:fix', store)).json).toEqual([{ decision: 'block', reason: HOOK_LOGIN }]);
			expect((await fix('/vulnwatch:fix', store)).json).toEqual([]);
		});
	});
});
