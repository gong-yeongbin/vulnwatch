import type { ModifiedEntry } from '../domain/modified-list';

export const OSV_SOURCE = Symbol('OSV_SOURCE');

// 받아 둔 OSV npm 전체 덤프. records()는 몇 번이든 처음부터 다시 읽는다(검사 한 번, 쓰기 한 번)
export interface OsvDump {
	// 레코드 하나씩. JSON으로 읽지 못한 항목은 undefined다
	records(): AsyncIterable<unknown>;
	dispose(): Promise<void>;
}

export interface OsvSource {
	downloadDump(): Promise<OsvDump>;
	// since 이후(같은 시각 포함) 수정된 항목. 최신순. 목록 형식이 틀리면 예외
	modifiedSince(since: Date): Promise<ModifiedEntry[]>;
	// 레코드가 없으면(404, OSV가 지운 레코드) null. 그 밖의 실패는 예외
	fetchRecord(id: string): Promise<unknown>;
}
