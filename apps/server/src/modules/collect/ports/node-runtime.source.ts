export const NODE_RUNTIME_SOURCE = Symbol('NODE_RUNTIME_SOURCE');

export interface NodeRuntimeSource {
	// nodejs/security-wg 코어 취약점 목록 전체(JSON 그대로). 받지 못했거나 JSON이 아니면 예외
	fetchVulnerabilities(): Promise<unknown>;
	// nodejs/Release 메이저별 일정 전체(JSON 그대로). 받지 못했거나 JSON이 아니면 예외
	fetchSchedule(): Promise<unknown>;
}
