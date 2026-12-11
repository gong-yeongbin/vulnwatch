import { type HookEvent, type HookTarget, parseHookInput, runHook, targetOf } from './hook';

const CWD = '/work/app';
const input = (extra: Record<string, unknown> = {}) => JSON.stringify({ hook_event_name: 'X', cwd: CWD, ...extra });

async function hook(event: string | undefined, stdin: string) {
	const err: string[] = [];
	const handled: [HookEvent, HookTarget][] = [];
	const code = await runHook(event, { stdin: () => Promise.resolve(stdin), err: (line) => err.push(line) }, (e, t) => {
		handled.push([e, t]);
		return Promise.resolve();
	});
	return { code, err, handled };
}

describe('vulnwatch hook 입력과 대상 (T155)', () => {
	it.each(['{', '', '[]', 'null', '{"cwd": 1}', '{"cwd": "relative/dir"}'])('깨진 입력 %j은 대상이 아니다', async (stdin) => {
		for (const event of ['session-start', 'pre-tool-use', 'post-tool-use']) {
			expect(await hook(event, stdin)).toEqual({ code: 0, err: [], handled: [] });
		}
	});

	it('stdin을 읽지 못해도 대상이 아니고 종료 코드 0', async () => {
		const code = await runHook('session-start', { stdin: () => Promise.reject(new Error('EPIPE')), err: () => {} }, () => Promise.reject(new Error('불리면 안 된다')));
		expect(code).toBe(0);
	});

	it.each([
		['pre-tool-use', { tool_name: 'Read', tool_input: { file_path: '/x/package.json' } }],
		['pre-tool-use', { tool_name: 'Bash', tool_input: { command: 'ls' } }],
		['pre-tool-use', { tool_name: 'Bash', tool_input: { command: 'npm install' } }],
		['pre-tool-use', { tool_name: 'Bash' }],
		['post-tool-use', { tool_name: 'Edit', tool_input: { file_path: '/x/README.md' } }],
		['post-tool-use', { tool_name: 'Edit', tool_input: { file_path: 'package.json' } }],
		['post-tool-use', { tool_name: 'Read', tool_input: { file_path: '/x/package.json' } }],
	])('%s %j은 대상이 아니다(서버 호출 없이 출력 없음)', async (event, extra) => {
		expect(await hook(event, input(extra))).toEqual({ code: 0, err: [], handled: [] });
	});

	it('대상이면 이벤트와 대상을 넘긴다', async () => {
		expect((await hook('session-start', input())).handled).toEqual([['session-start', { kind: 'session-start', dir: CWD }]]);
		expect((await hook('pre-tool-use', input({ tool_name: 'Bash', tool_input: { command: 'npm i lodash@4.17.20' } }))).handled).toEqual([
			['pre-tool-use', { kind: 'pre-install', dir: CWD, packages: [{ name: 'lodash', version: '4.17.20' }] }],
		]);
		for (const tool_name of ['Edit', 'Write']) {
			expect((await hook('post-tool-use', input({ tool_name, tool_input: { file_path: '/x/pkg/package.json' } }))).handled).toEqual([
				['post-tool-use', { kind: 'package-json', dir: '/x/pkg', file: '/x/pkg/package.json' }],
			]);
		}
	});

	it('알 수 없는 이벤트는 stderr 한 줄, stdout 없음, 종료 코드 0', async () => {
		for (const event of ['nope', undefined]) {
			const result = await hook(event, input());
			expect(result.code).toBe(0);
			expect(result.err).toHaveLength(1);
			expect(result.handled).toEqual([]);
		}
	});

	it('입력의 필요한 필드만 읽고 위험 키는 버린다', () => {
		expect(parseHookInput(input({ tool_name: 'Bash', tool_input: { command: 'ls', __proto__: { x: 1 } }, extra: 1 }))).toEqual({
			cwd: CWD,
			tool_name: 'Bash',
			tool_input: { command: 'ls' },
			prompt: '',
			session_id: '',
		});
		expect(targetOf('post-tool-use', { cwd: CWD, tool_name: 'Write', tool_input: { file_path: 3 }, prompt: '', session_id: '' })).toBeNull();
	});

	it('post-tool-use Bash는 npm 설치·업데이트 명령일 때만 cwd가 대상이다', () => {
		expect(targetOf('post-tool-use', { cwd: CWD, tool_name: 'Bash', tool_input: { command: 'npm ci' }, prompt: '', session_id: '' })).toEqual({ kind: 'post-install', dir: CWD });
		expect(targetOf('post-tool-use', { cwd: CWD, tool_name: 'Bash', tool_input: { command: 'npm test' }, prompt: '', session_id: '' })).toBeNull();
		expect(targetOf('post-tool-use', { cwd: CWD, tool_name: 'Bash', tool_input: {}, prompt: '', session_id: '' })).toBeNull();
	});
});
