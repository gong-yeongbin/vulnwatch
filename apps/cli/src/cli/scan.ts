import { join } from 'node:path';
import { checkPackages } from '../api/client';
import type { TokenResult } from '../auth/session';
import { readLimited } from '../io/safe-read';
import { parseNpmLock } from '../lock/npm';
import { formatFinding } from './output';

export const SKIPPED_MESSAGE = '검사를 건너뛰었습니다';
export const LOGIN_REQUIRED_MESSAGE = '로그인이 필요해 검사를 건너뛰었습니다. vulnwatch login으로 로그인하세요';

export type Output = { out: (line: string) => void };
export type Auth = { accessToken(): Promise<TokenResult>; refresh(): Promise<TokenResult> };

const skip = (out: Output['out'], result: TokenResult) => {
	out(result.kind === 'login' ? LOGIN_REQUIRED_MESSAGE : SKIPPED_MESSAGE);
	return 0;
};

// 폴더의 package-lock.json을 읽어 서버에 검사를 맡기고 결과를 한 줄씩 낸다.
// 문제가 없으면 아무것도 내지 않는다. 읽지 못하거나 서버가 응답하지 않으면 건너뛴다는 한 줄만 낸다(종료 코드는 언제나 0).
// 토큰은 만료 직전이면 미리 재발급하고(Session), 401이면 재발급 후 한 번만 다시 보낸다. 그래도 401이면 로그인 안내
export async function scan(dir: string, serverUrl: string, { out }: Output, auth: Auth, timeoutMs?: number): Promise<number> {
	const text = await readLimited(join(dir, 'package-lock.json'));
	const lock = text === null ? null : parseNpmLock(text);
	if (!lock?.ok) {
		out(`package-lock.json을 읽지 못해 ${SKIPPED_MESSAGE}`);
		return 0;
	}

	const unique = [...new Map(lock.packages.map((p) => [`${p.name}@${p.version}`, p])).values()];
	const token = await auth.accessToken();
	if (token.kind !== 'ok') return skip(out, token);
	let result = await checkPackages(unique, serverUrl, token.token, timeoutMs);
	if (result.status === 'unauthorized') {
		const renewed = await auth.refresh();
		if (renewed.kind !== 'ok') return skip(out, renewed);
		result = await checkPackages(unique, serverUrl, renewed.token, timeoutMs);
	}
	if (result.status === 'unauthorized') return skip(out, { kind: 'login' });
	if (result.status === 'skipped') {
		out(SKIPPED_MESSAGE);
		return 0;
	}
	for (const finding of result.findings) out(formatFinding(finding));
	return 0;
}
