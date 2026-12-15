import { spawn } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { build } from 'esbuild';
import { BUNDLE_BANNER } from './fixtures';
import { lockText } from './hook-harness';

// 실제 프로세스: 연결은 받지만 응답하지 않는 서버에도 9초 안에 끝나고 건너뜀 한 줄만 낸다 (T98 프로세스)
describe('훅 프로세스 fail-open (T98)', () => {
	let dir: string;
	let server: Server;
	let port: number;
	const received: string[] = [];

	beforeAll(async () => {
		dir = await mkdtemp(join(tmpdir(), 'vulnwatch-cli-process-'));
		await build({
			entryPoints: [join(__dirname, '../src/main.ts')],
			bundle: true,
			platform: 'node',
			target: 'node20',
			format: 'esm',
			outfile: join(dir, 'vulnwatch.mjs'),
			banner: { js: BUNDLE_BANNER },
			logLevel: 'silent',
		});
		server = createServer((request) => received.push(request.url ?? '')); // 응답하지 않는다
		await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
		port = (server.address() as AddressInfo).port;
	});
	afterAll(async () => {
		server.closeAllConnections();
		await new Promise((resolve) => server.close(resolve));
		await rm(dir, { recursive: true, force: true });
	});

	it(
		'file-changed는 9초 안에 종료 코드 0, stdout은 건너뜀 한 줄',
		async () => {
			const url = `http://localhost:${port}`;
			const home = join(dir, 'home');
			const project = join(dir, 'project');
			await mkdir(join(home, '.config', 'vulnwatch'), { recursive: true, mode: 0o700 });
			await mkdir(project);
			await writeFile(join(project, 'package-lock.json'), lockText({ lodash: '4.17.20' }));
			const credentials = { [url]: { access_token: 'a', refresh_token: 'r', expires_at: Date.now() + 3600_000, email: null } };
			await writeFile(join(home, '.config', 'vulnwatch', 'credentials.json'), JSON.stringify(credentials), { mode: 0o600 });

			const started = Date.now();
			const child = spawn(process.execPath, [join(dir, 'vulnwatch.mjs'), 'hook', 'file-changed'], {
				env: { HOME: home, XDG_CACHE_HOME: join(dir, 'cache'), VULNWATCH_URL: url },
			});
			let stdout = '';
			child.stdout.on('data', (chunk: Buffer) => (stdout += chunk.toString()));
			child.stdin.end(JSON.stringify({ hook_event_name: 'FileChanged', file_path: join(project, 'package-lock.json'), event: 'change', cwd: project }));
			const code = await new Promise<number | null>((resolve) => child.on('close', resolve));

			expect(Date.now() - started).toBeLessThan(9000);
			expect(code).toBe(0);
			expect(stdout.trim().split('\n').map((line) => JSON.parse(line) as unknown)).toEqual([{ systemMessage: '\nScan skipped' }]);
			expect(received).toEqual(['/api/check']);
		},
		15_000,
	);
});
