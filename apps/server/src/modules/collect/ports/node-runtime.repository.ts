import type { NodeCoreVulnerability } from '../domain/node-core-feed';
import type { NodeRelease } from '../domain/node-schedule';

export const NODE_RUNTIME_REPOSITORY = Symbol('NODE_RUNTIME_REPOSITORY');

export interface NodeRuntimeRepository {
	// 지금 저장된 취약점 수와 일정(메이저) 수
	counts(): Promise<{ vulnerabilities: number; releases: number }>;
	// 두 테이블을 통째로 바꾼다. 한 트랜잭션이라 중간에 실패하면 아무것도 바뀌지 않는다
	replaceAll(vulnerabilities: NodeCoreVulnerability[], releases: NodeRelease[]): Promise<void>;
}
