import * as childProcess from 'node:child_process';
import { isLockCommand, parseInstallCommand } from './install';

vi.mock('node:child_process', () => ({ spawn: vi.fn(), spawnSync: vi.fn(), exec: vi.fn(), execSync: vi.fn(), execFile: vi.fn(), execFileSync: vi.fn(), fork: vi.fn() }));

describe('parseInstallCommand', () => {
	afterAll(() => {
		for (const fn of Object.values(childProcess)) if (vi.isMockFunction(fn)) expect(fn).not.toHaveBeenCalled();
	});

	it('npm i a b@1 (T55)', () => {
		expect(parseInstallCommand('npm i a b@1')).toEqual([{ name: 'a' }, { name: 'b', version: '1' }]);
	});

	it('매니저별 설치 명령, 플래그는 이름으로 잡지 않는다 (T56)', () => {
		expect(parseInstallCommand('pnpm add -D a')).toEqual([{ name: 'a' }]);
		expect(parseInstallCommand('npm install --save-dev @s/p@^2')).toEqual([{ name: '@s/p', version: '^2' }]);
		expect(parseInstallCommand('yarn add a@latest')).toEqual([{ name: 'a', version: 'latest' }]);
		expect(parseInstallCommand('bun add a')).toEqual([{ name: 'a' }]);
		expect(parseInstallCommand('npm i -E a')).toEqual([{ name: 'a' }]);
		expect(parseInstallCommand('npm isntall a')).toEqual([{ name: 'a' }]);
		expect(parseInstallCommand('bun install a')).toEqual([{ name: 'a' }]);
		expect(parseInstallCommand('@s/p')).toEqual([]);
	});

	it('값을 받는 플래그의 값은 이름이 아니다', () => {
		expect(parseInstallCommand('pnpm --filter web add react')).toEqual([{ name: 'react' }]);
		expect(parseInstallCommand('npm --prefix ./app install lodash --registry=https://r.example')).toEqual([{ name: 'lodash' }]);
		expect(parseInstallCommand('pnpm -C app add a -w')).toEqual([{ name: 'a' }]);
		// pnpm의 -w(--workspace-root)는 값이 없고, npm의 -w는 워크스페이스 이름을 받는다
		expect(parseInstallCommand('pnpm add -w lodash')).toEqual([{ name: 'lodash' }]);
		expect(parseInstallCommand('pnpm add -D -w react')).toEqual([{ name: 'react' }]);
		expect(parseInstallCommand('pnpm add --workspace a')).toEqual([{ name: 'a' }]);
		expect(parseInstallCommand('npm i -w app lodash')).toEqual([{ name: 'lodash' }]);
		expect(parseInstallCommand('npm i --loglevel silent --omit dev --before 2026-01-01 a')).toEqual([{ name: 'a' }]);
		expect(parseInstallCommand('yarn --cwd app add a')).toEqual([{ name: 'a' }]);
		expect(parseInstallCommand('bun add --cwd app a')).toEqual([{ name: 'a' }]);
	});

	it('여러 명령이 이어져 있으면 설치 부분만, 따옴표는 한 단어로', () => {
		expect(parseInstallCommand('cd app && npm i a; pnpm add "b@2" | cat\nyarn add c')).toEqual([{ name: 'a' }, { name: 'b', version: '2' }, { name: 'c' }]);
	});

	it('설치가 아닌 명령·이름 없는 설치·치환·잘못된 이름은 버린다 (T57)', () => {
		expect(parseInstallCommand('npm test')).toEqual([]);
		expect(parseInstallCommand('npm install')).toEqual([]);
		expect(parseInstallCommand('pnpm install')).toEqual([]);
		expect(parseInstallCommand('ls && npm i $(rm -rf x)')).toEqual([]);
		expect(parseInstallCommand('npm i `rm -rf x`')).toEqual([]);
		expect(parseInstallCommand("pnpm add 'a;b'")).toEqual([]);
		expect(parseInstallCommand('npm i Lodash ../x github:a/b ./local https://x.example/a.tgz ok')).toEqual([{ name: 'ok' }]);
		expect(parseInstallCommand('')).toEqual([]);
		expect(parseInstallCommand('toString add a; constructor add b; __proto__ add c')).toEqual([]);
	});
});

describe('isLockCommand (T104, 작업 89a)', () => {
	it.each([
		'npm install',
		'npm i lodash',
		'npm add lodash',
		'npm ci',
		'npm update',
		'npm --prefix app i',
		'cd app && npm i c',
		'npm -D install x',
		'pnpm add x',
		'pnpm install',
		'pnpm i',
		'pnpm --filter app add x',
		'pnpm up',
		'yarn',
		'yarn add x',
		'yarn install --frozen-lockfile',
		'yarn --cwd app add x',
		'yarn up x',
		'bun add x',
		'bun a x',
		'bun install',
		'bun i',
		'bun update',
	])('%s는 lock을 바꾸는 명령이다', (command) => {
		expect(isLockCommand(command)).toBe(true);
	});

	it.each(['ls', 'npm run build', 'npm test', 'echo npm', 'npm', 'npm --prefix', 'pnpm run build', 'pnpm', 'yarn test', 'yarn --version', 'yarn -h', 'echo yarn', 'bun run dev', 'bun x', 'bun', 'toString'])('%s는 아니다', (command) => {
		expect(isLockCommand(command)).toBe(false);
	});
});
