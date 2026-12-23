import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { LOGIN_REQUIRED_MESSAGE, SKIPPED_MESSAGE } from '../src/cli/scan';
import { targetOf } from '../src/hook/hook';

const ROOT = join(__dirname, '..', '..', '..');
const readJson = <T>(...parts: string[]) => JSON.parse(readFileSync(join(ROOT, ...parts), 'utf8')) as T;

type HookEntry = { matcher: string; hooks: { type: string; command: string; timeout: number }[] };
type HooksJson = { hooks: Record<string, HookEntry[]> };
// Claude Code는 SessionStart matcher를 정규식으로 source 전체에 맞춘다. FileChanged matcher는 |로 나눈 파일 이름 그대로다
const matches = (matcher: string, value: string) => new RegExp(`^(?:${matcher})$`).test(value);

describe('플러그인 매니페스트·hooks.json (T105)', () => {
	const { hooks } = readJson<HooksJson>('apps', 'plugin', 'hooks', 'hooks.json');

	it('세 이벤트가 동봉 번들의 hook 명령을 timeout 10으로 부른다(설치를 막는 PreToolUse는 두지 않는다)', () => {
		expect(Object.keys(hooks).sort()).toEqual(['FileChanged', 'SessionStart', 'UserPromptSubmit']);
		for (const [event, arg] of [
			['SessionStart', 'session-start'],
			['UserPromptSubmit', 'user-prompt-submit'],
			['FileChanged', 'file-changed'],
		] as const) {
			expect(hooks[event]).toHaveLength(1);
			// 플러그인 경로에 공백이 있을 수 있어 따옴표로 감싼다
			expect(hooks[event]![0]!.hooks).toEqual([{ type: 'command', command: `node "\${CLAUDE_PLUGIN_ROOT}/bin/vulnwatch.js" hook ${arg}`, timeout: 10 }]);
		}
	});

	it('matcher: SessionStart는 startup·resume만, UserPromptSubmit은 없음(모든 프롬프트), FileChanged는 package.json·읽을 수 있는 lock 2종·Node.js 버전 파일 2종 (T38)', () => {
		const matcher = (event: string) => hooks[event]![0]!.matcher;
		expect(hooks.UserPromptSubmit![0]!.matcher).toBeUndefined();
		expect(['startup', 'resume', 'clear', 'compact', 'fork'].filter((s) => matches(matcher('SessionStart'), s))).toEqual(['startup', 'resume']);
		expect(matcher('FileChanged').split('|')).toEqual(['package.json', 'package-lock.json', 'pnpm-lock.yaml', '.nvmrc', '.node-version']);
		// matcher에 있는 이름마다 CLI도 대상으로 본다
		for (const name of matcher('FileChanged').split('|')) expect(targetOf('file-changed', { cwd: '/p', prompt: '', session_id: '', file_path: `/p/${name}`, event: 'change' })).not.toBeNull();
	});

	it('apps/plugin/package.json은 build만 하는 private 워크스페이스다', () => {
		const pkg = readJson<{ name: string; private: boolean; scripts: Record<string, string>; devDependencies: Record<string, string> }>('apps', 'plugin', 'package.json');
		expect(pkg.name).toBe('vulnwatch-plugin');
		expect(pkg.private).toBe(true);
		expect(pkg.devDependencies).toEqual({ 'vulnwatch-cli': 'workspace:*' });
		expect(Object.keys(pkg.scripts)).toEqual(['build']);
		expect(pkg.scripts.build).toContain("cpSync('../cli/dist/vulnwatch.js', 'bin/vulnwatch.js')");
	});
});

describe('플러그인 명령 (/vulnwatch:login·/vulnwatch:status·/vulnwatch:scan)', () => {
	// 훅(UserPromptSubmit)이 입력한 줄을 보고 처리·차단한다. 명령 파일은 / 목록에 보이게 하고, 훅이 처리하지 못했을 때의 안내만 담는다
	it.each(['login', 'status', 'scan'])('commands/%s.md는 모델이 스스로 부르지 않고, 셸 명령을 넣지 않는다', (name) => {
		const text = readFileSync(join(ROOT, 'apps', 'plugin', 'commands', `${name}.md`), 'utf8');
		expect(text).toMatch(/^---\ndescription: .+\ndisable-model-invocation: true\n---\n/);
		expect(text).toContain(`/vulnwatch:${name}`);
		expect(text).not.toContain('!`');
	});
});

describe('플러그인 스킬 (/vulnwatch:fix)', () => {
	// 훅이 처리하지 않고 Claude가 본문의 절차를 따른다. 절차 자체는 자동으로 볼 수 없어 형식과 CLI와 맞물린 글자만 본다
	const text = readFileSync(join(ROOT, 'apps', 'plugin', 'skills', 'fix', 'SKILL.md'), 'utf8');
	const [, head, body] = /^---\n([\s\S]*?)\n---\n([\s\S]*)$/.exec(text)!;
	const SCAN = 'node "${CLAUDE_PLUGIN_ROOT}/bin/vulnwatch.js" scan';

	it('사용자가 입력할 때만 실행된다', () => {
		expect(head).toMatch(/^description: \S.*$/m);
		expect(head).toMatch(/^disable-model-invocation: true$/m);
	});

	it('번들 CLI의 scan을 부르고 인자를 받는다. 승인 없이 허용하는 명령은 그 scan뿐이다', () => {
		expect(body).toContain(`\n${SCAN}\n`);
		expect(body).toContain('$ARGUMENTS');
		expect(/^allowed-tools: (.+)$/m.exec(head!)![1]).toBe(`Bash(${SCAN})`);
	});

	it('중단 조건으로 적은 문구가 CLI가 내는 문구와 같다', () => {
		expect(SKIPPED_MESSAGE).toBe('Scan skipped');
		expect(LOGIN_REQUIRED_MESSAGE).toContain('Login required');
		for (const phrase of ['Scan skipped', 'Login required', 'No lock file found']) expect(body).toContain(`\`${phrase}\``);
	});
});

describe('플러그인 구성: MCP 없음', () => {
	it('.mcp.json이 없고 plugin.json에 MCP 언급이 없다. name은 vulnwatch', () => {
		expect(existsSync(join(ROOT, 'apps', 'plugin', '.mcp.json'))).toBe(false);
		const plugin = readJson<{ name: string; description: string }>('apps', 'plugin', '.claude-plugin', 'plugin.json');
		expect(plugin.name).toBe('vulnwatch');
		expect(plugin.description).not.toMatch(/MCP/);
		expect(readFileSync(join(ROOT, 'apps', 'plugin', '.claude-plugin', 'plugin.json'), 'utf8')).not.toMatch(/munjigi|deps/);
	});
});
