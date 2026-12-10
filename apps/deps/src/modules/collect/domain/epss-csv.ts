// EPSS 하루치 CSV. 첫 줄 "#model_version:…,score_date:<시각>", 둘째 줄 헤더 "cve,epss,percentile"
export type EpssRow = { cve: string; score: number; percentile: number };
export type EpssFile = { scoreDate: Date; rows: EpssRow[] };

const COMMENT = /^#model_version:[^,]+,score_date:(\S+)$/;
const HEADER = 'cve,epss,percentile';
const CVE = /^CVE-\d{4}-\d{4,}$/;

const isProbability = (value: number) => Number.isFinite(value) && value >= 0 && value <= 1;

// 한 줄이라도 틀리면 전체를 거부한다(부분 반영하지 않는다)
export function parseEpssCsv(text: string): EpssFile {
	const lines = text.split('\n').map((line) => line.replace(/\r$/, ''));
	const scoreDate = new Date(COMMENT.exec(lines[0] ?? '')?.[1] ?? '');
	if (Number.isNaN(scoreDate.getTime())) throw new Error('EPSS 첫 줄(model_version·score_date)이 틀렸다');
	if (lines[1] !== HEADER) throw new Error(`EPSS 헤더가 틀렸다: ${lines[1]?.slice(0, 100)}`);

	const rows = lines
		.slice(2)
		.filter((line) => line !== '')
		.map((line, index) => {
			const [cve = '', score = '', percentile = '', ...rest] = line.split(',');
			const row = { cve, score: Number(score), percentile: Number(percentile) };
			if (rest.length > 0 || !CVE.test(cve) || score === '' || percentile === '' || !isProbability(row.score) || !isProbability(row.percentile)) {
				throw new Error(`EPSS ${index + 3}번째 줄이 틀렸다: ${line.slice(0, 100)}`);
			}
			return row;
		});
	return { scoreDate, rows };
}
