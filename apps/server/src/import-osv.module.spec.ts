import type { Provider } from '@nestjs/common';
import { ImportOsvModule } from './import-osv.module';
import { KevUpdateService } from './modules/collect/kev-update.service';
import { OsvImportService } from './modules/collect/osv-import.service';
import { KEV_SOURCE } from './modules/collect/ports/kev.source';
import { KNOWN_EXPLOITED_REPOSITORY } from './modules/collect/ports/known-exploited.repository';

// 일회성 OSV 전체 적재에는 KEV가 없다(KEV는 서버의 매일 수집만). DB에 접속하지 않고 모듈 메타데이터만 읽는다
describe('ImportOsvModule', () => {
	it('providers에 OSV 적재는 있고 KEV 수집은 없다', () => {
		const providers = (Reflect.getMetadata('providers', ImportOsvModule) as Provider[]).map((p) => (typeof p === 'function' ? p : p.provide));

		expect(providers).toContain(OsvImportService);
		for (const kev of [KevUpdateService, KEV_SOURCE, KNOWN_EXPLOITED_REPOSITORY]) expect(providers).not.toContain(kev);
	});
});
