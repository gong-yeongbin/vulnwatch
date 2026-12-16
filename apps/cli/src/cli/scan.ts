import { checkPackages } from '../api/client';
import type { TokenResult } from '../auth/session';
import { readLockFile } from '../lock';
import { withVia } from '../lock/graph';
import { formatFinding, sortFindings } from './output';

export const SKIPPED_MESSAGE = 'Scan skipped';
export const LOGIN_REQUIRED_MESSAGE = 'Login required; scan skipped. Run vulnwatch login to log in';

export type Output = { out: (line: string) => void };
// linked: 방금 훅 로그인 요청으로 토큰을 받았다(Session만 채운다)
export type Auth = { accessToken(): Promise<TokenResult>; refresh(): Promise<TokenResult>; linked?: boolean };

const skip = (out: Output['out'], result: TokenResult) => {
	out(result.kind === 'login' ? LOGIN_REQUIRED_MESSAGE : SKIPPED_MESSAGE);
	return 0;
};

// 폴더의 lock(npm·pnpm, lock/index.ts가 고른다)을 읽어 서버에 검사를 맡기고 결과를 한 줄씩 낸다.
// 문제가 없으면 아무것도 내지 않는다. 읽지 못하거나 서버가 응답하지 않으면 건너뛴다는 한 줄만 낸다(종료 코드는 언제나 0).
// 토큰은 만료 직전이면 미리 재발급하고(Session), 401이면 재발급 후 한 번만 다시 보낸다. 그래도 401이면 로그인 안내
export async function scan(dir: string, serverUrl: string, { out }: Output, auth: Auth, timeoutMs?: number): Promise<number> {
	const lock = await readLockFile(dir);
	if (lock.status !== 'ok') {
		out(lock.status === 'missing' ? `No lock file found. ${SKIPPED_MESSAGE}` : `Could not read ${lock.file}. ${SKIPPED_MESSAGE}`);
		return 0;
	}

	const token = await auth.accessToken();
	if (token.kind !== 'ok') return skip(out, token);
	let result = await checkPackages(lock.packages, serverUrl, token.token, timeoutMs);
	if (result.status === 'unauthorized') {
		const renewed = await auth.refresh();
		if (renewed.kind !== 'ok') return skip(out, renewed);
		result = await checkPackages(lock.packages, serverUrl, renewed.token, timeoutMs);
	}
	if (result.status === 'unauthorized') return skip(out, { kind: 'login' });
	if (result.status === 'skipped') {
		out(SKIPPED_MESSAGE);
		return 0;
	}
	// 200개씩 나눠 받은 결과를 합친 뒤 서버와 같은 규칙으로 다시 정렬한다(요청마다의 순서를 이어 붙이지 않는다)
	for (const finding of sortFindings(withVia(result.findings, lock.via))) out(formatFinding(finding));
	return 0;
}
