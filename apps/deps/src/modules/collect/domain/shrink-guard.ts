// 새 데이터가 기존의 이 비율보다 적으면(10% 넘게 줄면) 반영하지 않는다. 두 데이터 모두 평소엔 늘기만 한다.
export const MIN_KEEP_RATIO = 0.9;

// 기존 previous개를 새 next개로 바꿔도 되는가. 비어 있으면 거부하고, 첫 적재(previous 0)는 비어 있지만 않으면 받는다.
export function isAcceptableCount(previous: number, next: number): boolean {
	if (next === 0) return false;
	if (previous === 0) return true;
	return next >= previous * MIN_KEEP_RATIO;
}
