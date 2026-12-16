import { Inject, Injectable, Logger } from '@nestjs/common';
import { diffKev } from './domain/kev-diff';
import { parseKevFeed } from './domain/kev-feed';
import { MIN_KEEP_RATIO, isAcceptableCount } from './domain/shrink-guard';
import { KEV_SOURCE, type KevSource } from './ports/kev.source';
import { KNOWN_EXPLOITED_REPOSITORY, type KnownExploitedRepository } from './ports/known-exploited.repository';

// CISA KEV 갱신. 피드 전체를 받아 저장된 CVE와 비교하고 변경분(추가·삭제)만 반영한다.
// 받지 못했거나 형식이 틀렸거나 크게 줄었으면 예외이고 아무것도 쓰지 않는다
@Injectable()
export class KevUpdateService {
	private readonly logger = new Logger(KevUpdateService.name);

	constructor(
		@Inject(KEV_SOURCE) private readonly source: KevSource,
		@Inject(KNOWN_EXPLOITED_REPOSITORY) private readonly knownExploited: KnownExploitedRepository,
	) {}

	async update(): Promise<{ added: number; removed: number; skipped: number }> {
		const { entries, skipped } = parseKevFeed(await this.source.fetchFeed());
		const current = await this.knownExploited.cves();
		if (!isAcceptableCount(current.length, entries.length)) {
			throw new Error(`KEV 목록을 반영하지 않는다: 기존 ${current.length}건 → 새 ${entries.length}건(비었거나 ${MIN_KEEP_RATIO * 100}% 미만)`);
		}

		const { added, removed } = diffKev(current, entries);
		await this.knownExploited.applyChanges(added, removed);
		this.logger.log(`KEV: ${added.length}건 추가, ${removed.length}건 삭제, 형식 오류로 건너뜀 ${skipped}건`);
		return { added: added.length, removed: removed.length, skipped };
	}
}
