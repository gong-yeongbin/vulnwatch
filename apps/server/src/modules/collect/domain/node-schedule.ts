// nodejs/Release schedule.json에서 메이저 키와 지원 종료일(end)만 꺼낸다.
// 형식은 { "v22": { start: '2024-04-24', lts: …, maintenance: …, end: '2027-04-30', codename: 'Jod' }, … }
export type NodeRelease = { major: string; end: Date };

export type NodeSchedule = { entries: NodeRelease[]; skipped: number };

const DATE = /^\d{4}-\d{2}-\d{2}$/;

// YYYY-MM-DD. 달력에 없는 날짜(2022-02-30)는 날짜가 아니다
function parseDate(value: unknown): Date | null {
	if (typeof value !== 'string' || !DATE.test(value)) return null;
	const date = new Date(`${value}T00:00:00Z`);
	if (Number.isNaN(date.getTime()) || date.toISOString().slice(0, 10) !== value) return null;
	return date;
}

// 최상위가 객체가 아니면 예외. end가 없거나 날짜가 아닌 항목만 건너뛴다. 키는 원문 그대로(v22, v0.12). 결과는 원문 순서
export function parseNodeSchedule(raw: unknown): NodeSchedule {
	if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) throw new Error('Node.js 릴리스 일정 형식이 틀렸다: 객체가 아니다');

	const entries: NodeRelease[] = [];
	let skipped = 0;
	for (const [major, item] of Object.entries(raw)) {
		const end = parseDate(typeof item === 'object' && item !== null ? (item as { end?: unknown }).end : undefined);
		if (!end) {
			skipped++;
			continue;
		}
		entries.push({ major, end });
	}
	return { entries, skipped };
}
