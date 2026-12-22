import { Logger } from '@nestjs/common';
import { NodeRuntimeUpdateService } from './node-runtime-update.service';
import type { NodeRuntimeRepository } from './ports/node-runtime.repository';
import type { NodeRuntimeSource } from './ports/node-runtime.source';

const day = (value: string) => new Date(`${value}T00:00:00Z`);
// 취약점 count건({ "1": …, "2": … })과 메이저 count개({ v1: …, v2: … })
const indexOf = (count: number) => Object.fromEntries(Array.from({ length: count }, (_, i) => [String(i + 1), { cve: [`CVE-2026-${i + 1}`], vulnerable: '20.x', patched: '^20.1.0', severity: 'high', description: 'x' }]));
const scheduleOf = (count: number) => Object.fromEntries(Array.from({ length: count }, (_, i) => [`v${i + 1}`, { start: '2020-01-01', end: '2030-04-30' }]));

function setup(current: { vulnerabilities: number; releases: number }, index: () => Promise<unknown>, schedule: () => Promise<unknown>) {
	const source = { fetchVulnerabilities: vi.fn(index), fetchSchedule: vi.fn(schedule) } satisfies NodeRuntimeSource;
	const repository = { counts: vi.fn(() => Promise.resolve(current)), replaceAll: vi.fn(() => Promise.resolve()) } satisfies NodeRuntimeRepository;
	return { service: new NodeRuntimeUpdateService(source, repository), repository };
}

const ok = (value: unknown) => () => Promise.resolve(value);
const fail = (message: string) => () => Promise.reject(new Error(message));

describe('NodeRuntimeUpdateService', () => {
	let log: ReturnType<typeof vi.spyOn>;
	beforeEach(() => (log = vi.spyOn(Logger.prototype, 'log').mockImplementation(() => undefined)));
	afterEach(() => vi.restoreAllMocks());

	it('두 테이블을 파싱 결과로 바꾸고 건수를 로그로 남긴다 (T9)', async () => {
		const { service, repository } = setup({ vulnerabilities: 10, releases: 10 }, ok(indexOf(11)), ok(scheduleOf(10)));

		expect(await service.update()).toEqual({ vulnerabilities: 11, releases: 10, skipped: 0 });
		expect(repository.replaceAll).toHaveBeenCalledTimes(1);
		const [vulnerabilities, releases] = repository.replaceAll.mock.calls[0] as unknown as Parameters<NodeRuntimeRepository['replaceAll']>;
		expect(vulnerabilities).toHaveLength(11);
		expect(vulnerabilities[0]).toEqual({ id: '1', cves: ['CVE-2026-1'], vulnerable: '20.x', patched: '^20.1.0', severity: 'high' });
		expect(releases).toHaveLength(10);
		expect(releases[0]).toEqual({ major: 'v1', end: day('2030-04-30') });
		expect(log).toHaveBeenCalledWith('Node.js: 취약점 11건, 일정 10건, 형식 오류로 건너뜀 0건');
	});

	it('형식이 틀린 항목은 건너뛰고 남은 수로 급감을 본다', async () => {
		const index = { ...indexOf(9), '10': { cve: 'x', vulnerable: '20.x', severity: 'high' } };
		const { service, repository } = setup({ vulnerabilities: 10, releases: 10 }, ok(index), ok({ ...scheduleOf(10), v99: {} }));

		expect(await service.update()).toEqual({ vulnerabilities: 9, releases: 10, skipped: 2 });
		expect(repository.replaceAll).toHaveBeenCalledTimes(1);
	});

	it.each([
		['(a) 취약점 10 → 8', ok(indexOf(8)), ok(scheduleOf(10)), '취약점 목록을 반영하지 않는다: 기존 10건 → 새 8건'],
		['(b) 일정 10 → 8', ok(indexOf(10)), ok(scheduleOf(8)), '일정 목록을 반영하지 않는다: 기존 10건 → 새 8건'],
		['(c) 취약점 빈 목록', ok({}), ok(scheduleOf(10)), '취약점 목록을 반영하지 않는다: 기존 10건 → 새 0건'],
		['(d) 일정 빈 목록', ok(indexOf(10)), ok({}), '일정 목록을 반영하지 않는다: 기존 10건 → 새 0건'],
		['(g) 취약점 받기 실패', fail('다운로드 실패(500)'), ok(scheduleOf(10)), '다운로드 실패(500)'],
		['(h) 일정 받기 실패', ok(indexOf(10)), fail('다운로드 실패(503)'), '다운로드 실패(503)'],
		['(i) 일정 최상위 형식 오류', ok(indexOf(10)), ok([]), 'Node.js 릴리스 일정 형식이 틀렸다'],
	])('%s면 예외이고 바꾸지 않는다 (T10)', async (_, index, schedule, message) => {
		const { service, repository } = setup({ vulnerabilities: 10, releases: 10 }, index, schedule);

		await expect(service.update()).rejects.toThrow(message);
		expect(repository.replaceAll).not.toHaveBeenCalled();
	});

	it.each([
		['(e) 10 → 9, 10 → 9', { vulnerabilities: 10, releases: 10 }, 9],
		['(f) 첫 적재 0 → 1', { vulnerabilities: 0, releases: 0 }, 1],
	])('%s는 바꾼다 (T10)', async (_, current, next) => {
		const { service, repository } = setup(current, ok(indexOf(next)), ok(scheduleOf(next)));

		await service.update();
		expect(repository.replaceAll).toHaveBeenCalledTimes(1);
	});
});
