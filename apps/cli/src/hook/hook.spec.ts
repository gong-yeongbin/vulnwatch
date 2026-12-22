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
		for (const event of ['session-start', 'file-changed']) {
			expect(await hook(event, stdin)).toEqual({ code: 0, err: [], handled: [] });
		}
	});

	it('stdin을 읽지 못해도 대상이 아니고 종료 코드 0', async () => {
		const code = await runHook('session-start', { stdin: () => Promise.reject(new Error('EPIPE')), err: () => {} }, () => Promise.reject(new Error('불리면 안 된다')));
		expect(code).toBe(0);
	});

	it.each([
		{ file_path: '/x/README.md', event: 'change' },
		{ file_path: '/x/yarn.lock', event: 'change' },
		{ file_path: '/x/bun.lock', event: 'change' },
		{ file_path: 'package.json', event: 'change' },
		{ file_path: '/x/package.json', event: 'unlink' },
		{ file_path: '/x/pnpm-lock.yaml', event: 'unlink' },
		{ file_path: '/x/package.json' },
		{ file_path: 3, event: 'change' },
		{ event: 'change' },
	])('file-changed %j은 대상이 아니다(서버 호출 없이 출력 없음)', async (extra) => {
		expect(await hook('file-changed', input(extra))).toEqual({ code: 0, err: [], handled: [] });
	});

	it('대상이면 이벤트와 대상을 넘긴다. file-changed는 바뀐 파일의 폴더가 기준이다', async () => {
		expect((await hook('session-start', input())).handled).toEqual([['session-start', { kind: 'session-start', dir: CWD }]]);
		for (const event of ['change', 'add']) {
			expect((await hook('file-changed', input({ file_path: '/x/pkg/package.json', event }))).handled).toEqual([
				['file-changed', { kind: 'package-json', dir: '/x/pkg', file: '/x/pkg/package.json' }],
			]);
		}
		for (const name of ['package-lock.json', 'pnpm-lock.yaml']) {
			expect((await hook('file-changed', input({ file_path: `/x/pkg/${name}`, event: 'change' }))).handled).toEqual([['file-changed', { kind: 'lock', dir: '/x/pkg' }]]);
		}
	});

	it('알 수 없는 이벤트(지운 pre-tool-use·post-tool-use 포함)는 stderr 한 줄, stdout 없음, 종료 코드 0', async () => {
		for (const event of ['nope', 'pre-tool-use', 'post-tool-use', undefined]) {
			const result = await hook(event, input());
			expect(result.code).toBe(0);
			expect(result.err).toHaveLength(1);
			expect(result.handled).toEqual([]);
		}
	});

	it('입력의 필요한 필드만 읽는다', () => {
		expect(parseHookInput(input({ file_path: '/x/package.json', event: 'change', tool_name: 'Bash', __proto__: { x: 1 }, extra: 1 }))).toEqual({
			cwd: CWD,
			prompt: '',
			session_id: '',
			file_path: '/x/package.json',
			event: 'change',
		});
		expect(targetOf('file-changed', { cwd: CWD, prompt: '', session_id: '', file_path: null, event: 'change' })).toBeNull();
	});

	describe('Node.js 버전 파일과 기존 대상 (T38, T64)', () => {
		const target = (file_path: string, event = 'change') => targetOf('file-changed', { cwd: CWD, prompt: '', session_id: '', file_path, event });

		it('.nvmrc·.node-version의 change·add는 바뀐 파일 폴더의 runtime-file 대상, unlink와 다른 이름은 null', () => {
			for (const name of ['.nvmrc', '.node-version'])
				for (const event of ['change', 'add']) expect(target(`/p/${name}`, event)).toEqual({ kind: 'runtime-file', dir: '/p' });
			expect(target('/p/sub/.nvmrc')).toEqual({ kind: 'runtime-file', dir: '/p/sub' });
			expect(target('/p/.nvmrc', 'unlink')).toBeNull();
			expect(target('/p/.node-version', 'unlink')).toBeNull();
			expect(target('/p/.nvmrc.bak')).toBeNull();
		});

		it('기존 대상은 그대로', () => {
			expect(target('/p/package.json')).toEqual({ kind: 'package-json', dir: '/p', file: '/p/package.json' });
			expect(target('/p/pnpm-lock.yaml', 'add')).toEqual({ kind: 'lock', dir: '/p' });
			expect(target('/p/package-lock.json', 'unlink')).toBeNull();
			expect(target('/p/yarn.lock')).toBeNull();
		});
	});
});
