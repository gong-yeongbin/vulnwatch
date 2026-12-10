import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Credentials } from './credentials';
import { type Runner, runCommand } from './runner';
import { createTokenStore, KEYCHAIN_SERVICE } from './token-store';

const SERVER = 'https://vulnwatch.example.test';
const LOCAL = 'http://localhost:3002';
const creds = (n: number): Credentials => ({ access_token: `access-${n}`, refresh_token: `refresh-${n}`, expires_at: n, email: 'dev@example.com' });

// security 명령을 흉내 낸다. works=false면 키체인을 쓸 수 없는 환경(잠김·헤드리스)
function fakeKeychain(works = true) {
	const items = new Map<string, string>();
	const calls: { args: string[]; input?: string }[] = [];
	const runner: Runner = (command, args, input) => {
		expect(command).toBe('security');
		calls.push({ args, input });
		if (!works) return Promise.resolve({ code: 1, stdout: '' });
		if (args[0] === '-i') {
			const match = /^add-generic-password -U -s (\S+) -a (\S+) -w (\S+)\n$/.exec(input ?? '');
			if (match) items.set(match[2]!, match[3]!);
			return Promise.resolve({ code: 0, stdout: '' });
		}
		if (args[0] === 'delete-generic-password') {
			items.delete(args[4]!);
			return Promise.resolve({ code: 0, stdout: '' });
		}
		const value = items.get(args[4]!);
		return Promise.resolve(value ? { code: 0, stdout: `${value}\n` } : { code: 44, stdout: '' });
	};
	return { runner, items, calls };
}

describe('토큰 저장소 (T89)', () => {
	let home: string;
	beforeEach(async () => {
		home = await mkdtemp(join(tmpdir(), 'vulnwatch-cli-home-'));
	});
	afterEach(() => rm(home, { recursive: true, force: true }));

	it('키체인을 쓸 수 없는 OS면 ~/.config/vulnwatch/credentials.json(파일 600, 폴더 700)에 서버별로 저장한다', async () => {
		const store = createTokenStore({ platform: 'linux', homedir: home, runner: () => Promise.reject(new Error('부르면 안 된다')) });
		expect(store.filePath).toBe(join(home, '.config', 'vulnwatch', 'credentials.json'));
		expect(await store.load(SERVER)).toBeNull();

		expect(await store.save(SERVER, creds(1))).toBe('file');
		expect(await store.save(LOCAL, creds(2))).toBe('file');
		expect((await stat(store.filePath)).mode & 0o777).toBe(0o600);
		expect((await stat(join(home, '.config', 'vulnwatch'))).mode & 0o777).toBe(0o700);
		expect(await store.load(SERVER)).toEqual({ credentials: creds(1), location: 'file' });
		expect(await store.load(LOCAL)).toEqual({ credentials: creds(2), location: 'file' });
	});

	it('이미 있던 파일의 권한이 넓어도 저장하면 600이 된다. 깨진 파일·형식이 틀린 항목은 없는 것으로 본다', async () => {
		const store = createTokenStore({ platform: 'linux', homedir: home, runner: runCommand });
		await store.save(SERVER, creds(1));
		await writeFile(store.filePath, '{', { mode: 0o644 });
		expect(await store.load(SERVER)).toBeNull();
		await writeFile(store.filePath, '[1]');
		expect(await store.load(SERVER)).toBeNull();
		await writeFile(store.filePath, JSON.stringify({ [SERVER]: { access_token: 'x' } }));
		expect(await store.load(SERVER)).toBeNull();
		await store.save(SERVER, creds(3));
		expect((await stat(store.filePath)).mode & 0o777).toBe(0o600);
	});

	it('macOS면 키체인에 저장한다. 토큰은 명령 인자가 아니라 stdin으로 넘기고, 파일은 만들지 않는다', async () => {
		const keychain = fakeKeychain();
		const store = createTokenStore({ platform: 'darwin', homedir: home, runner: keychain.runner });
		expect(await store.save(SERVER, creds(1))).toBe('keychain');
		expect(await store.load(SERVER)).toEqual({ credentials: creds(1), location: 'keychain' });

		const add = keychain.calls.find((call) => call.args[0] === '-i')!;
		expect(add.input).toContain(`-s ${KEYCHAIN_SERVICE} -a ${SERVER}`);
		expect(add.input).not.toContain('access-1');
		for (const call of keychain.calls) expect(call.args.join(' ')).not.toContain('access-1');
		await expect(stat(store.filePath)).rejects.toThrow();
	});

	it('키체인 저장이 실패하면 600 파일로, 키체인에 저장되면 예전 파일 항목을 지운다', async () => {
		const broken = fakeKeychain(false);
		const fallback = createTokenStore({ platform: 'darwin', homedir: home, runner: broken.runner });
		expect(await fallback.save(SERVER, creds(1))).toBe('file');
		expect((await stat(fallback.filePath)).mode & 0o777).toBe(0o600);
		expect(await fallback.load(SERVER)).toEqual({ credentials: creds(1), location: 'file' });
		// 키체인에 남은 예전 값이 먼저 읽히지 않게 지운다
		expect(broken.calls.some((call) => call.args[0] === 'delete-generic-password')).toBe(true);

		const working = createTokenStore({ platform: 'darwin', homedir: home, runner: fakeKeychain().runner });
		expect(await working.save(SERVER, creds(2))).toBe('keychain');
		expect(JSON.parse(await readFile(working.filePath, 'utf8'))).toEqual({});
		expect(await working.save(LOCAL, creds(3))).toBe('keychain');
	});

	it('키체인 값이 깨졌으면 없는 것으로 본다', async () => {
		const keychain = fakeKeychain();
		keychain.items.set(SERVER, '!!!');
		const store = createTokenStore({ platform: 'darwin', homedir: home, runner: keychain.runner });
		expect(await store.load(SERVER)).toBeNull();
		keychain.items.set(SERVER, Buffer.from('{"a":1}').toString('base64'));
		expect(await store.load(SERVER)).toBeNull();
	});
});

describe('runCommand', () => {
	it('input을 stdin으로 보내고 stdout과 종료 코드를 돌려준다. 없는 명령은 -1', async () => {
		expect(await runCommand(process.execPath, ['-e', 'process.stdin.pipe(process.stdout)'], 'secret')).toEqual({ code: 0, stdout: 'secret' });
		expect(await runCommand(process.execPath, ['-e', 'process.exit(3)'])).toEqual({ code: 3, stdout: '' });
		expect(await runCommand('vulnwatch-no-such-command', [])).toEqual({ code: -1, stdout: '' });
	});
});
