import type { EpssFile } from '../domain/epss-csv';

export const EPSS_REPOSITORY = Symbol('EPSS_REPOSITORY');

export interface EpssRepository {
	count(): Promise<number>;
	// 전부 지우고 file로 채운다. 중간에 실패하면 아무것도 바뀌지 않는다
	replaceAll(file: EpssFile): Promise<void>;
}
