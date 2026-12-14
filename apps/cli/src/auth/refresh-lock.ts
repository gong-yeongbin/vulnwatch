import { mkdir, open, stat, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

// 이보다 오래된 잠금은 잡은 프로세스가 죽고 남은 것으로 본다(재발급 요청 하나 5초, 훅 전체 8~10초)
export const STALE_LOCK_MS = 15_000;
// scan이 잠금을 기다리는 최대 시간(훅은 남은 8초 예산 안에서 기다린다)
export const LOCK_WAIT_MS = 8_000;
const POLL_MS = 50;

export const lockDir = (home: string): string => join(home, '.config', 'vulnwatch');

// 같은 리프레시 토큰을 두 프로세스가 동시에 쓰면 서버가 재사용으로 보고 계열 전체를 폐기한다.
// 재발급 구간을 O_EXCL 잠금 파일로 감싼다. waitUntil(epoch ms)까지 잡지 못하거나 잠금 파일을 만들 수 없으면 'busy'(fail-open)
export async function withRefreshLock<T>(dir: string, waitUntil: number, fn: () => Promise<T>): Promise<T | 'busy'> {
	const path = join(dir, 'refresh.lock');
	for (;;) {
		const acquired = await acquire(dir, path);
		if (acquired === 'error') return 'busy';
		if (acquired) {
			try {
				return await fn();
			} finally {
				await unlink(path).catch(() => {});
			}
		}
		const modified = (await stat(path).catch(() => null))?.mtimeMs;
		if (modified !== undefined && Date.now() - modified > STALE_LOCK_MS) {
			// 그사이 다른 프로세스가 오래된 잠금을 지우고 새로 잡았으면 수정 시각이 바뀐다. 그 잠금은 지우지 않는다
			if ((await stat(path).catch(() => null))?.mtimeMs === modified) await unlink(path).catch(() => {});
			continue;
		}
		const left = waitUntil - Date.now();
		if (left <= 0) return 'busy';
		await sleep(Math.min(POLL_MS, left));
		// 깨어난 때 끝 시각이 지났으면 다시 잡지 않는다. 훅은 끝 시각에 이미 건너뜀으로 끝났을 수 있어,
		// 그 뒤에 잡으면 아무도 기다리지 않는 재발급이 리프레시 토큰을 소모한다
		if (Date.now() >= waitUntil) return 'busy';
	}
}

// true: 잡았다, false: 다른 프로세스가 쥐고 있다, 'error': 폴더·파일을 만들 수 없다
async function acquire(dir: string, path: string): Promise<boolean | 'error'> {
	try {
		await mkdir(dir, { recursive: true, mode: 0o700 });
		await (await open(path, 'wx', 0o600)).close();
		return true;
	} catch (error) {
		return (error as NodeJS.ErrnoException).code === 'EEXIST' ? false : 'error';
	}
}
