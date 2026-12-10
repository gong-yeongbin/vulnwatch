import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { normalizeRemote, projectId } from './project-id';

const gitConfig = (url: string) => `[core]\n\tbare = false\n[remote "upstream"]\n\turl = https://example.com/other.git\n[remote "origin"]\n\turl = ${url}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch "main"]\n\tremote = origin\n`;

describe('projectId', () => {
	let root: string;
	const make = async (path: string, files: Record<string, string> = {}) => {
		await mkdir(join(root, path), { recursive: true });
		for (const [name, content] of Object.entries(files)) {
			await mkdir(join(root, path, name, '..'), { recursive: true });
			await writeFile(join(root, path, name), content);
		}
		return join(root, path);
	};

	beforeAll(async () => {
		root = await mkdtemp(join(tmpdir(), 'vulnwatch-cli-project-'));
	});
	afterAll(() => rm(root, { recursive: true, force: true }));

	it('같은 프로젝트는 같은 값, 다른 프로젝트는 다른 값. 원래 경로·원격 주소가 값에 없다 (T60)', async () => {
		const a = await make('a', { '.git/config': gitConfig('git@github.com:Owner/repo-a.git') });
		const b = await make('b', { '.git/config': gitConfig('git@github.com:Owner/repo-b.git') });

		const first = await projectId(a);
		expect(await projectId(a)).toBe(first);
		expect(await projectId(b)).not.toBe(first);
		expect(first).toMatch(/^[0-9a-f]{64}$/);
		for (const raw of [a, 'github.com', 'owner', 'repo-a']) expect(first).not.toContain(raw);
	});

	it('같은 저장소면 다른 위치에 받아도(https·ssh) 같은 값, 저장소 안 폴더가 다르면 다른 값', async () => {
		const ssh = await make('clone-ssh', { '.git/config': gitConfig('git@github.com:Owner/Mono.git') });
		const https = await make('clone-https', { '.git/config': gitConfig('https://user:token@github.com/owner/mono') });
		await make('clone-ssh/apps/web');

		expect(await projectId(ssh)).toBe(await projectId(https));
		expect(await projectId(join(ssh, 'apps/web'))).not.toBe(await projectId(ssh));
	});

	it('워크트리(.git 파일)는 commondir의 config를 읽는다', async () => {
		const main = await make('main', { '.git/config': gitConfig('git@github.com:Owner/wt.git'), '.git/worktrees/feature/commondir': '../..\n' });
		const worktree = await make('feature', { '.git': `gitdir: ${join(main, '.git/worktrees/feature')}\n` });
		const plainPointer = await make('pointer', { '.git': `gitdir: ${join(main, '.git')}\n` });

		expect(await projectId(worktree)).toBe(await projectId(main));
		expect(await projectId(plainPointer)).toBe(await projectId(main));
	});

	it('git이 없거나 origin이 없으면 절대 경로로 정한다', async () => {
		const plain = await make('plain/project');
		const noOrigin = await make('no-origin', { '.git/config': '[core]\n\tbare = false\n' });
		const noConfig = await make('no-config', { '.git/HEAD': 'ref: refs/heads/main\n' });
		const brokenPointer = await make('broken', { '.git': 'nothing here\n' });

		expect(await projectId(plain)).toMatch(/^[0-9a-f]{64}$/);
		expect(await projectId(plain)).not.toBe(await projectId(noOrigin));
		expect(await projectId(noConfig)).not.toBe(await projectId(noOrigin));
		expect(await projectId(brokenPointer)).not.toBe(await projectId(plain));
	});
});

describe('normalizeRemote', () => {
	it('프로토콜·인증 정보·포트·.git을 떼고 소문자로', () => {
		expect(normalizeRemote('https://user:token@github.com/Owner/repo.git')).toBe('github.com/owner/repo');
		expect(normalizeRemote('git@github.com:Owner/repo.git')).toBe('github.com/owner/repo');
		expect(normalizeRemote('ssh://git@github.com:22/Owner/repo/')).toBe('github.com/owner/repo');
		expect(normalizeRemote('https://gitlab.example.com/group/sub/repo')).toBe('gitlab.example.com/group/sub/repo');
	});
});
