export const KEV_SOURCE = Symbol('KEV_SOURCE');

export interface KevSource {
	// CISA KEV 피드 전체(JSON 그대로). 받지 못했거나 JSON이 아니면 예외
	fetchFeed(): Promise<unknown>;
}
