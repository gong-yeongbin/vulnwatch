import type { KnownExploited } from './kev-feed';

export type KevDiff = { added: KnownExploited[]; removed: string[] };

// 현재 DB의 CVE와 새 목록의 차이. 새로 생긴 CVE는 추가, 목록에서 빠진 CVE는 삭제.
// 이미 있는 CVE는 dateAdded가 달라도 손대지 않는다(기록용 값이라 표시·판정에 쓰지 않는다)
export function diffKev(current: string[], next: KnownExploited[]): KevDiff {
	const existing = new Set(current);
	const incoming = new Set(next.map((entry) => entry.cve));
	return {
		added: next.filter((entry) => !existing.has(entry.cve)),
		removed: current.filter((cve) => !incoming.has(cve)),
	};
}
