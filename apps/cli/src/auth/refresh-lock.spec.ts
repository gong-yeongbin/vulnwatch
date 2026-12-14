import { mkdir, mkdtemp, rm, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { withRefreshLock } from './refresh-lock';

// 이벤트 루프가 바쁜 CI처럼 잠금 대기의 sleep이 요청보다 80ms 늦게 깨어나게 한다
vi.mock('node:timers/promises', async (importOriginal) => ({
	...(await importOriginal<typeof import('node:timers/promises')>()),
	setTimeout: (ms: number) => new Promise<void>((resolve) => globalThis.setTimeout(resolve, ms + 80)),
}));

describe('withRefreshLock 끝 시각', () => {
	let dir: string;
	beforeEach(async () => {
		dir = await mkdtemp(join(tmpdir(), 'vulnwatch-cli-refresh-lock-'));
	});
	afterEach(() => rm(dir, { recursive: true, force: true }));

	it('끝 시각이 지나 깨어나면 그사이 잠금이 풀렸어도 잡지 않고 busy', async () => {
		await mkdir(dir, { recursive: true });
		const path = join(dir, 'refresh.lock');
		await writeFile(path, '');
		const fn = vi.fn(() => Promise.resolve('renewed'));

		const waiting = withRefreshLock(dir, Date.now() + 30, fn);
		// 끝 시각(30ms) 뒤, 늦게 깨어나기(110ms) 전에 잠금이 풀린다. 훅이 건너뜀으로 끝난 뒤 잠금이 사라지는 상황
		await new Promise((resolve) => globalThis.setTimeout(resolve, 60));
		await unlink(path);

		expect(await waiting).toBe('busy');
		expect(fn).not.toHaveBeenCalled();
	});
});
