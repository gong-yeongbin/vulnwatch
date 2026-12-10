import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { HELP, type Io, run } from './run';
import { SKIPPED_MESSAGE } from './scan';

function io(env: Record<string, string | undefined> = {}, cwd = '/nonexistent-dir') {
	const out: string[] = [];
	const err: string[] = [];
	const value: Io = { out: (line) => out.push(line), err: (line) => err.push(line), env, cwd };
	return { value, out, err };
}

describe('run', () => {
	it('--help와 명령 없음은 login·scan·status가 있는 도움말', async () => {
		for (const argv of [['--help'], ['-h'], [], ['help']]) {
			const { value, out } = io();
			expect(await run(argv, value)).toBe(0);
			expect(out).toEqual([HELP]);
		}
		expect(HELP).toMatch(/login[\s\S]*scan[\s\S]*status/);
	});

	it('login·status는 아직 지원하지 않는다', async () => {
		const { value, out } = io();
		expect(await run(['login'], value)).toBe(0);
		expect(await run(['status'], value)).toBe(0);
		expect(out).toEqual(['login은(는) 아직 지원하지 않습니다', 'status은(는) 아직 지원하지 않습니다']);
	});

	it('알 수 없는 명령·옵션은 종료 코드 2', async () => {
		const unknown = io();
		expect(await run(['nope'], unknown.value)).toBe(2);
		expect(unknown.err[0]).toBe('알 수 없는 명령: nope');

		const badOption = io();
		expect(await run(['scan', '--what'], badOption.value)).toBe(2);
	});

	it('scan은 폴더 인자 또는 현재 폴더를 쓰고, 잘못된 서버 주소면 이유를 stderr에 내고 건너뛴다(종료 코드 0)', async () => {
		const dir = await mkdtemp(join(tmpdir(), 'deps-cli-run-'));
		const withArg = io();
		expect(await run(['scan', dir], withArg.value)).toBe(0);
		expect(withArg.out).toEqual([`package-lock.json을 읽지 못해 ${SKIPPED_MESSAGE}`]);

		const inCwd = io({}, dir);
		expect(await run(['scan'], inCwd.value)).toBe(0);
		expect(inCwd.out).toHaveLength(1);

		const badUrl = io({ MUNJIGI_DEPS_URL: 'http://deps.example' }, dir);
		expect(await run(['scan'], badUrl.value)).toBe(0);
		expect(badUrl.err[0]).toContain('https');
		expect(badUrl.out).toEqual([SKIPPED_MESSAGE]);
		await rm(dir, { recursive: true, force: true });
	});
});
