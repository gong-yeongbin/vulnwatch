import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = join(__dirname, '..', '..', '..');
const readJson = <T>(...parts: string[]) => JSON.parse(readFileSync(join(ROOT, ...parts), 'utf8')) as T;

type HookEntry = { matcher: string; hooks: { type: string; command: string; timeout: number }[] };
type HooksJson = { hooks: Record<string, HookEntry[]> };
// Claude Code는 matcher를 정규식으로 도구 이름·SessionStart source 전체에 맞춘다
const matches = (matcher: string, value: string) => new RegExp(`^(?:${matcher})$`).test(value);

describe('플러그인 매니페스트·hooks.json (T105)', () => {
	const { hooks } = readJson<HooksJson>('apps', 'plugin', 'hooks', 'hooks.json');

	it('네 이벤트가 동봉 번들의 hook 명령을 timeout 10으로 부른다', () => {
		expect(Object.keys(hooks).sort()).toEqual(['PostToolUse', 'PreToolUse', 'SessionStart', 'UserPromptSubmit']);
		for (const [event, arg] of [
			['SessionStart', 'session-start'],
			['UserPromptSubmit', 'user-prompt-submit'],
			['PreToolUse', 'pre-tool-use'],
			['PostToolUse', 'post-tool-use'],
		] as const) {
			expect(hooks[event]).toHaveLength(1);
			// 플러그인 경로에 공백이 있을 수 있어 따옴표로 감싼다
			expect(hooks[event]![0]!.hooks).toEqual([{ type: 'command', command: `node "\${CLAUDE_PLUGIN_ROOT}/bin/vulnwatch.js" hook ${arg}`, timeout: 10 }]);
		}
	});

	it('matcher: SessionStart는 startup·resume만, UserPromptSubmit은 없음(모든 프롬프트), PreToolUse는 Bash, PostToolUse는 Edit·Write·Bash', () => {
		const matcher = (event: string) => hooks[event]![0]!.matcher;
		expect(hooks.UserPromptSubmit![0]!.matcher).toBeUndefined();
		expect(['startup', 'resume', 'clear', 'compact', 'fork'].filter((s) => matches(matcher('SessionStart'), s))).toEqual(['startup', 'resume']);
		expect(['Bash', 'Edit', 'Write', 'Read'].filter((t) => matches(matcher('PreToolUse'), t))).toEqual(['Bash']);
		expect(['Bash', 'Edit', 'Write', 'Read', 'MultiEdit'].filter((t) => matches(matcher('PostToolUse'), t))).toEqual(['Bash', 'Edit', 'Write']);
	});

	it('marketplace는 ./apps/plugin을 가리키고 entry 이름이 plugin.json name과 같다', () => {
		const plugin = readJson<{ name: string }>('apps', 'plugin', '.claude-plugin', 'plugin.json');
		const market = readJson<{ plugins: { name: string; source: string }[] }>('.claude-plugin', 'marketplace.json');
		expect(market.plugins).toHaveLength(1);
		expect(market.plugins[0]!.source).toBe('./apps/plugin');
		expect(market.plugins[0]!.source).not.toContain('..');
		expect(market.plugins[0]!.name).toBe(plugin.name);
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

describe('플러그인 명령 (/vulnwatch:login·/vulnwatch:status)', () => {
	// 훅(UserPromptSubmit)이 입력한 줄을 보고 처리·차단한다. 명령 파일은 / 목록에 보이게 하고, 훅이 처리하지 못했을 때의 안내만 담는다
	it.each(['login', 'status'])('commands/%s.md는 모델이 스스로 부르지 않고, 셸 명령을 넣지 않는다', (name) => {
		const text = readFileSync(join(ROOT, 'apps', 'plugin', 'commands', `${name}.md`), 'utf8');
		expect(text).toMatch(/^---\ndescription: .+\ndisable-model-invocation: true\n---\n/);
		expect(text).toContain(`/vulnwatch:${name}`);
		expect(text).not.toContain('!`');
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
