export const COLLECT_LOCK = Symbol('COLLECT_LOCK');

// 서버가 여러 대여도 수집은 한 곳에서만 돌게 한다
export interface CollectLock {
	// 락을 잡으면 task를 실행하고 true, 다른 곳이 잡고 있으면 실행하지 않고 false
	runExclusive(task: () => Promise<void>): Promise<boolean>;
}
