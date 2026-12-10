import { createHash } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';
import { dirname, join, relative, resolve, sep } from 'node:path';

// 프로젝트 식별 해시(작업 31에서 정함). 원문(경로·원격 주소)은 쓰지 않고 이 값만 쓴다. 서버로는 보내지 않는다(훅 캐시 파일 이름에만).
// git 원격(origin)이 있으면 정리한 원격 주소 + git 루트 기준 상대 경로(모노레포 안 여러 프로젝트 구분),
// 없으면 프로젝트 폴더의 절대 경로를 해시한다. 아무것도 실행하지 않고 .git/config를 읽는다
export async function projectId(projectDir: string): Promise<string> {
	const dir = resolve(projectDir);
	const git = await findGit(dir);
	const remote = git ? await originUrl(git.gitDir) : null;
	const source = git && remote ? `git:${normalizeRemote(remote)}\n${relative(git.root, dir).split(sep).join('/')}` : `path:${dir}`;
	return createHash('sha256').update(source).digest('hex');
}

// https://user:token@github.com/Owner/repo.git, git@github.com:Owner/repo.git, ssh://git@github.com/Owner/repo → github.com/owner/repo
export function normalizeRemote(url: string): string {
	let rest = url.trim().replace(/^[a-z+]+:\/\//i, '');
	rest = rest.replace(/^[^@/]+@/, '');
	// scp 형식(host:path)의 :를 /로. 포트(host:22/path)는 뺀다
	rest = rest.replace(/^([^/:]+):(\d+\/)?/, '$1/');
	return rest
		.replace(/\.git\/?$/, '')
		.replace(/\/+$/, '')
		.toLowerCase();
}

type Git = { root: string; gitDir: string };

// 위로 올라가며 .git을 찾는다. 워크트리처럼 .git이 파일이면 가리키는 폴더(그리고 commondir)를 따라간다
async function findGit(start: string): Promise<Git | null> {
	for (let dir = start; ; dir = dirname(dir)) {
		const dotGit = join(dir, '.git');
		const info = await stat(dotGit).catch(() => null);
		if (info?.isDirectory()) return { root: dir, gitDir: dotGit };
		if (info?.isFile()) {
			const pointer = /^gitdir:\s*(.+)$/m.exec(await readFile(dotGit, 'utf8'))?.[1]?.trim();
			if (!pointer) return null;
			const gitDir = resolve(dir, pointer);
			const common = (await readFile(join(gitDir, 'commondir'), 'utf8').catch(() => null))?.trim();
			return { root: dir, gitDir: common ? resolve(gitDir, common) : gitDir };
		}
		if (dirname(dir) === dir) return null;
	}
}

async function originUrl(gitDir: string): Promise<string | null> {
	const config = await readFile(join(gitDir, 'config'), 'utf8').catch(() => null);
	if (!config) return null;
	const section = /\[remote "origin"\]([^[]*)/.exec(config)?.[1];
	return section ? (/^\s*url\s*=\s*(.+)$/m.exec(section)?.[1]?.trim() ?? null) : null;
}
