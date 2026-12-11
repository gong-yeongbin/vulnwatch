import { spawnSync } from 'node:child_process';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { build } from 'esbuild';
import { BUNDLE_BANNER } from './fixtures';

// package.json build 스크립트와 같은 설정으로 번들해 본다(dist 없이도 pnpm test가 돌게 임시 폴더에)
describe('단일 파일 번들 (T47)', () => {
	let outdir: string;
	beforeAll(async () => {
		outdir = await mkdtemp(join(tmpdir(), 'vulnwatch-cli-bundle-'));
		await build({
			entryPoints: [join(__dirname, '../src/main.ts')],
			bundle: true,
			platform: 'node',
			target: 'node20',
			format: 'esm',
			outfile: join(outdir, 'vulnwatch.js'),
			banner: { js: BUNDLE_BANNER },
			logLevel: 'silent',
		});
	});
	afterAll(() => rm(outdir, { recursive: true, force: true }));

	it('실행 파일 하나이고 서버 의존성(NestJS·Prisma·pg) 참조가 없다', async () => {
		expect(await readdir(outdir)).toEqual(['vulnwatch.js']);
		const code = await readFile(join(outdir, 'vulnwatch.js'), 'utf8');
		expect(code.startsWith('#!/usr/bin/env node')).toBe(true);
		for (const forbidden of ['@nestjs/', '@prisma/client', 'require("pg")', 'from "pg"', "from 'pg'"]) expect(code).not.toContain(forbidden);
	});

	it('node <번들> --help에 login·scan·status가 나온다', () => {
		const result = spawnSync(process.execPath, [join(outdir, 'vulnwatch.js'), '--help'], { encoding: 'utf8' });
		expect(result.status).toBe(0);
		expect(result.stdout).toMatch(/login[\s\S]*scan[\s\S]*status[\s\S]*hook/);
	});
});
