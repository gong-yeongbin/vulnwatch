// OSV npm 수정 목록(modified_id.csv)의 한 줄. "<RFC3339 시각>,<id>", 헤더 없음, 최신순
export type ModifiedEntry = { modified: Date; id: string };

const LINE = /^([^,\s]+),([^,\s/]+)$/;

export function parseModifiedLine(line: string): ModifiedEntry {
	const match = LINE.exec(line);
	const modified = match ? new Date(match[1]!) : null;
	if (!match || !modified || Number.isNaN(modified.getTime())) throw new Error(`OSV 수정 목록 형식이 틀렸다: ${line.slice(0, 100)}`);
	return { modified, id: match[2]! };
}
