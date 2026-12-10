export const EPSS_SOURCE = Symbol('EPSS_SOURCE');

export interface EpssSource {
	// 오늘의 EPSS CSV(압축을 푼 텍스트)
	download(): Promise<string>;
}
