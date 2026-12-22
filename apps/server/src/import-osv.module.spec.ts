import type { Provider } from '@nestjs/common';
import { ImportOsvModule } from './import-osv.module';
import { KevUpdateService } from './modules/collect/kev-update.service';
import { NodeRuntimeUpdateService } from './modules/collect/node-runtime-update.service';
import { OsvImportService } from './modules/collect/osv-import.service';
import { KEV_SOURCE } from './modules/collect/ports/kev.source';
import { KNOWN_EXPLOITED_REPOSITORY } from './modules/collect/ports/known-exploited.repository';
import { NODE_RUNTIME_REPOSITORY } from './modules/collect/ports/node-runtime.repository';
import { NODE_RUNTIME_SOURCE } from './modules/collect/ports/node-runtime.source';

// 일회성 OSV 전체 적재에는 KEV·Node.js 수집이 없다(서버의 매일 수집만). DB에 접속하지 않고 모듈 메타데이터만 읽는다
describe('ImportOsvModule', () => {
	it('providers에 OSV 적재는 있고 KEV·Node.js 수집은 없다 (T14)', () => {
		const providers = (Reflect.getMetadata('providers', ImportOsvModule) as Provider[]).map((p) => (typeof p === 'function' ? p : p.provide));

		expect(providers).toContain(OsvImportService);
		for (const other of [KevUpdateService, KEV_SOURCE, KNOWN_EXPLOITED_REPOSITORY, NodeRuntimeUpdateService, NODE_RUNTIME_SOURCE, NODE_RUNTIME_REPOSITORY]) expect(providers).not.toContain(other);
	});
});
