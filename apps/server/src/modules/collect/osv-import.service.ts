import { Inject, Injectable, Logger } from '@nestjs/common';
import { type Vulnerability, toVulnerability } from './domain/osv-record';
import { MIN_KEEP_RATIO, isAcceptableCount } from './domain/shrink-guard';
import { OSV_SOURCE, type OsvDump, type OsvSource } from './ports/osv.source';
import { VULNERABILITY_REPOSITORY, type VulnerabilityRepository } from './ports/vulnerability.repository';

async function* converted(dump: OsvDump): AsyncGenerator<Vulnerability> {
	for await (const raw of dump.records()) {
		const vulnerability = toVulnerability(raw);
		if (vulnerability) yield vulnerability;
	}
}

// OSV npm 전체 덤프 적재. 서버가 아니라 일회성 명령(main.import-osv.ts)이 부른다
@Injectable()
export class OsvImportService {
	private readonly logger = new Logger(OsvImportService.name);

	constructor(
		@Inject(OSV_SOURCE) private readonly source: OsvSource,
		@Inject(VULNERABILITY_REPOSITORY) private readonly vulnerabilities: VulnerabilityRepository,
	) {}

	// now는 덤프를 받기 전 시각이다. 받는 동안 바뀐 레코드는 다음 변경분 수집이 다시 가져간다
	async importAll(now = new Date()): Promise<{ imported: number; skipped: number }> {
		const dump = await this.source.downloadDump();
		try {
			// 먼저 세기만 한다. 급감이면 아무것도 쓰지 않는다
			let imported = 0;
			let skipped = 0;
			for await (const raw of dump.records()) {
				if (toVulnerability(raw)) imported++;
				else skipped++;
			}
			const previous = await this.vulnerabilities.count();
			if (!isAcceptableCount(previous, imported)) {
				throw new Error(`OSV 덤프를 반영하지 않는다: 기존 ${previous}건 → 새 ${imported}건(비었거나 ${MIN_KEEP_RATIO * 100}% 미만)`);
			}

			await this.vulnerabilities.replaceAll(converted(dump), now);
			this.logger.log(`OSV 전체 적재: ${imported}건, 형식 오류로 건너뜀 ${skipped}건`);
			return { imported, skipped };
		} finally {
			await dump.dispose();
		}
	}
}
