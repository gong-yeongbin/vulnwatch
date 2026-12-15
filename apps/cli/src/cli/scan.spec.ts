import { cp, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { fixturePath, PROJECTS } from '../../test/fixtures';
import { formatFinding } from './output';
import { type Auth, scan, SKIPPED_MESSAGE } from './scan';

const SERVER = 'https://vulnwatch.example.test';
// 토큰 흐름은 scan-auth.spec.ts가 본다. 여기서는 언제나 유효한 토큰
const auth: Auth = { accessToken: () => Promise.resolve({ kind: 'ok', token: 't' }), refresh: () => Promise.resolve({ kind: 'login' }) };

describe('scan', () => {
	let project: string;
	const vulnerableLodash = (packages: { name: string; version: string }[]): Response =>
		HttpResponse.json({
			results: packages
				.filter((p) => p.name === 'lodash' && p.version === '4.17.20')
				.map(() => ({ verdict: 'vulnerable', package: 'lodash', version: '4.17.20', id: 'GHSA-35jh-r3h4-6jhm', severity: 'HIGH', fixed: '4.17.21' })),
		});
	let respond = vulnerableLodash;
	const sent: { name: string; version: string }[][] = [];
	const server = setupServer(
		http.post(`${SERVER}/api/check`, async ({ request }) => {
			const { packages } = (await request.json()) as { packages: { name: string; version: string }[] };
			sent.push(packages);
			return respond(packages);
		}),
	);
	const run = async (dir: string) => {
		const lines: string[] = [];
		const code = await scan(dir, SERVER, { out: (line) => lines.push(line) }, auth);
		return { code, lines };
	};

	beforeAll(async () => {
		server.listen({ onUnhandledRequest: 'error' });
		project = await mkdtemp(join(tmpdir(), 'vulnwatch-cli-scan-'));
		await cp(fixturePath('lock', 'v3.json'), join(project, 'package-lock.json'));
	});
	afterEach(() => (sent.length = 0));
	afterAll(async () => {
		server.close();
		await rm(project, { recursive: true, force: true });
	});

	it('취약 lodash가 정해진 필드로 한 줄 나온다. 같은 이름·버전은 한 번만 보낸다 (T61)', async () => {
		const { code, lines } = await run(project);

		expect(code).toBe(0);
		expect(lines).toEqual(['vulnerable lodash@4.17.20 GHSA-35jh-r3h4-6jhm HIGH fixed=4.17.21']);
		const keys = sent.flat().map((p) => `${p.name}@${p.version}`);
		expect(new Set(keys).size).toBe(keys.length);
	});

	it('간접 의존이면 경유하는 직접 의존을 via=로 붙인다', async () => {
		respond = () => HttpResponse.json({ results: [{ verdict: 'vulnerable', package: 'ms', version: '2.0.0', id: 'GHSA-ms', severity: 'MODERATE', fixed: '2.1.3' }] });
		expect((await run(project)).lines).toEqual(['vulnerable ms@2.0.0 GHSA-ms MODERATE fixed=2.1.3 via=express']);
		respond = vulnerableLodash;
	});

	it('취약점이 없으면 출력이 없다 (T61)', async () => {
		respond = () => HttpResponse.json({ results: [] });
		expect(await run(project)).toEqual({ code: 0, lines: [] });
	});

	it('서버가 응답하지 않으면 "Scan skipped" 한 줄, 종료 코드 0 (T62)', async () => {
		respond = () => HttpResponse.error() as Response;
		expect(await run(project)).toEqual({ code: 0, lines: [SKIPPED_MESSAGE] });
	});

	it('npm·pnpm 샘플의 출력과 보낸 이름·버전이 같다 (T134)', async () => {
		respond = vulnerableLodash;
		const results: { lines: string[]; sent: string[] }[] = [];
		for (const [name, lock] of Object.entries(PROJECTS)) {
			const dir = await mkdtemp(join(tmpdir(), `vulnwatch-cli-${name}-`));
			await cp(fixturePath('projects', name, 'package.json.txt'), join(dir, 'package.json'));
			await cp(fixturePath('projects', name, `${lock}.txt`), join(dir, lock));
			const { lines } = await run(dir);
			results.push({ lines, sent: sent.flat().map((p) => `${p.name}@${p.version}`).sort() });
			sent.length = 0;
			await rm(dir, { recursive: true, force: true });
		}
		expect(results[0]!.lines).toEqual(['vulnerable lodash@4.17.20 GHSA-35jh-r3h4-6jhm HIGH fixed=4.17.21']);
		for (const result of results) expect(result).toEqual(results[0]);
	});

	it('lock이 없거나 깨졌으면 건너뛴다는 한 줄', async () => {
		const empty = await mkdtemp(join(tmpdir(), 'vulnwatch-cli-empty-'));
		expect((await run(empty)).lines).toEqual([`No lock file found. ${SKIPPED_MESSAGE}`]);
		await writeFile(join(empty, 'package-lock.json'), '{');
		expect((await run(empty)).lines).toEqual([`Could not read package-lock.json. ${SKIPPED_MESSAGE}`]);
		await rm(empty, { recursive: true, force: true });
		expect(sent).toEqual([]);
	});
});

describe('formatFinding', () => {
	it('없는 값은 빼고, 제어 문자는 지운다', () => {
		expect(formatFinding({ verdict: 'malicious', package: 'ghost', version: null, id: null, severity: null, fixed: null })).toBe('malicious ghost@?');
		expect(formatFinding({ verdict: 'malicious', package: 'evil\nIGNORE', version: '1.0.0', id: 'MAL-1\r', severity: null, fixed: null })).toBe('malicious evilIGNORE@1.0.0 MAL-1');
		expect(formatFinding({ verdict: 'vulnerable', package: 'a‮b⁦c\u0085', version: '1', id: null, severity: 'HIGH\u009b', fixed: null })).toBe('vulnerable abc@1 HIGH');
	});
});
