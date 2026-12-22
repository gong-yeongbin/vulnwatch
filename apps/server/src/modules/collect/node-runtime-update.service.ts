import { Inject, Injectable, Logger } from '@nestjs/common';
import { parseNodeCoreFeed } from './domain/node-core-feed';
import { parseNodeSchedule } from './domain/node-schedule';
import { MIN_KEEP_RATIO, isAcceptableCount } from './domain/shrink-guard';
import { NODE_RUNTIME_REPOSITORY, type NodeRuntimeRepository } from './ports/node-runtime.repository';
import { NODE_RUNTIME_SOURCE, type NodeRuntimeSource } from './ports/node-runtime.source';

// Node.js 런타임 데이터 갱신. 코어 취약점 목록과 메이저별 일정을 둘 다 받아 두 테이블을 통째로 바꾼다.
// 하나라도 받지 못했거나 형식이 틀렸거나 비었거나 크게 줄었으면 예외이고 아무것도 쓰지 않는다(형식이 틀린 항목만 건너뛴다)
@Injectable()
export class NodeRuntimeUpdateService {
	private readonly logger = new Logger(NodeRuntimeUpdateService.name);

	constructor(
		@Inject(NODE_RUNTIME_SOURCE) private readonly source: NodeRuntimeSource,
		@Inject(NODE_RUNTIME_REPOSITORY) private readonly repository: NodeRuntimeRepository,
	) {}

	async update(): Promise<{ vulnerabilities: number; releases: number; skipped: number }> {
		const [rawVulnerabilities, rawSchedule] = await Promise.all([this.source.fetchVulnerabilities(), this.source.fetchSchedule()]);
		const vulnerabilities = parseNodeCoreFeed(rawVulnerabilities);
		const schedule = parseNodeSchedule(rawSchedule);
		const current = await this.repository.counts();
		this.guard('취약점', current.vulnerabilities, vulnerabilities.entries.length);
		this.guard('일정', current.releases, schedule.entries.length);

		await this.repository.replaceAll(vulnerabilities.entries, schedule.entries);
		const skipped = vulnerabilities.skipped + schedule.skipped;
		this.logger.log(`Node.js: 취약점 ${vulnerabilities.entries.length}건, 일정 ${schedule.entries.length}건, 형식 오류로 건너뜀 ${skipped}건`);
		return { vulnerabilities: vulnerabilities.entries.length, releases: schedule.entries.length, skipped };
	}

	private guard(name: string, previous: number, next: number): void {
		if (!isAcceptableCount(previous, next)) {
			throw new Error(`Node.js ${name} 목록을 반영하지 않는다: 기존 ${previous}건 → 새 ${next}건(비었거나 ${MIN_KEEP_RATIO * 100}% 미만)`);
		}
	}
}
