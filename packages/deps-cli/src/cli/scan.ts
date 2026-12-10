import { join } from 'node:path';
import { checkPackages } from '../api/client';
import { readLimited } from '../io/safe-read';
import { parseNpmLock } from '../lock/npm';
import { formatFinding } from './output';

export const SKIPPED_MESSAGE = '검사를 건너뛰었습니다';

export type Output = { out: (line: string) => void };

// 폴더의 package-lock.json을 읽어 서버에 검사를 맡기고 결과를 한 줄씩 낸다.
// 문제가 없으면 아무것도 내지 않는다. 읽지 못하거나 서버가 응답하지 않으면 건너뛴다는 한 줄만 낸다(종료 코드는 언제나 0)
export async function scan(dir: string, serverUrl: string, { out }: Output, timeoutMs?: number): Promise<number> {
	const text = await readLimited(join(dir, 'package-lock.json'));
	const lock = text === null ? null : parseNpmLock(text);
	if (!lock?.ok) {
		out(`package-lock.json을 읽지 못해 ${SKIPPED_MESSAGE}`);
		return 0;
	}

	const unique = [...new Map(lock.packages.map((p) => [`${p.name}@${p.version}`, p])).values()];
	const result = await checkPackages(unique, serverUrl, timeoutMs);
	if (result.status === 'skipped') {
		out(SKIPPED_MESSAGE);
		return 0;
	}
	for (const finding of result.findings) out(formatFinding(finding));
	return 0;
}
