import type { HookContext } from '../hook/check';
import type { HookTarget } from '../hook/hook';
import { type Io, run } from './run';
import type { Output } from './scan';

const calls = vi.hoisted(() => ({ hook: [] as HookContext[], scan: [] as Output[] }));

vi.mock('../hook/hook', async (original) => ({
	...(await original<typeof import('../hook/hook')>()),
	handleTarget: (_target: HookTarget, ctx: HookContext) => {
		calls.hook.push(ctx);
		return Promise.resolve();
	},
}));
vi.mock('./scan', async (original) => ({
	...(await original<typeof import('./scan')>()),
	scan: (_dir: string, _server: string, output: Output) => {
		calls.scan.push(output);
		return Promise.resolve(0);
	},
}));

describe('Node 버전 주입 (T31)', () => {
	const io = (stdin: string): Io => ({
		out: () => {},
		err: () => {},
		env: { VULNWATCH_URL: 'https://vulnwatch.example.test' },
		cwd: '/nonexistent-dir',
		store: { load: () => Promise.resolve(null), save: () => Promise.resolve(), clear: () => Promise.resolve() } as never,
		sleep: () => Promise.resolve(),
		now: () => 0,
		stdin: () => Promise.resolve(stdin),
		home: '/nonexistent-home',
		openUrl: () => false,
		nodeVersion: '99.1.2',
	});

	it('(a) 훅 처리기가 받는 HookContext에 Node 버전', async () => {
		await run(['hook', 'session-start'], io(JSON.stringify({ hook_event_name: 'SessionStart', cwd: '/nonexistent-dir', source: 'startup' })));
		expect(calls.hook.map((c) => c.nodeVersion)).toEqual(['99.1.2']);
	});

	it('(b) scan이 받는 Node 버전', async () => {
		await run(['scan', '/nonexistent-dir'], io(''));
		expect(calls.scan.map((o) => o.nodeVersion)).toEqual(['99.1.2']);
	});
});
