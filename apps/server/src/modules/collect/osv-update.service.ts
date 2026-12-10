import { Inject, Injectable, Logger } from '@nestjs/common';
import { type Vulnerability, toVulnerability } from './domain/osv-record';
import { OSV_SOURCE, type OsvSource } from './ports/osv.source';
import { VULNERABILITY_REPOSITORY, type VulnerabilityRepository } from './ports/vulnerability.repository';

// OSV 변경분 수집. 마지막 반영 시각 이후 수정된 레코드만 받아 upsert한다
@Injectable()
export class OsvUpdateService {
	private readonly logger = new Logger(OsvUpdateService.name);

	constructor(
		@Inject(OSV_SOURCE) private readonly source: OsvSource,
		@Inject(VULNERABILITY_REPOSITORY) private readonly vulnerabilities: VulnerabilityRepository,
	) {}

	// 하나라도 받지 못하면 예외. 그때는 아무것도 쓰지 않고 시각도 그대로다.
	// 단, 레코드가 없으면(404) OSV가 지운 것으로 보고 DB에서도 지운다. 계속 404인 id 하나가 수집 전체를 멈추지 않게 하기 위해서다
	async update(): Promise<{ updated: number; skipped: number; removed: number }> {
		const since = await this.vulnerabilities.osvCursor();
		if (!since) throw new Error('OSV 전체 적재(pnpm --filter vulnwatch-server import-osv)를 먼저 실행해야 한다');

		const entries = await this.source.modifiedSince(since);
		if (entries.length === 0) return { updated: 0, skipped: 0, removed: 0 };

		const records: Vulnerability[] = [];
		const removedIds: string[] = [];
		let skipped = 0;
		for (const id of new Set(entries.map((entry) => entry.id))) {
			const raw = await this.source.fetchRecord(id);
			if (raw === null) {
				removedIds.push(id);
				continue;
			}
			const vulnerability = toVulnerability(raw);
			if (vulnerability) records.push(vulnerability);
			else skipped++;
		}

		const newest = entries.reduce((max, entry) => (entry.modified > max ? entry.modified : max), since);
		await this.vulnerabilities.applyChanges(records, removedIds, newest);
		this.logger.log(`OSV 변경분: ${records.length}건 반영, 형식 오류로 건너뜀 ${skipped}건, 없어진 레코드 ${removedIds.length}건 삭제`);
		return { updated: records.length, skipped, removed: removedIds.length };
	}
}
