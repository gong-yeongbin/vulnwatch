import { clean } from './output';
import type { TokenStore } from '../auth/token-store';

export const NOT_LOGGED_IN_MESSAGE = '로그인하지 않았습니다. vulnwatch login으로 로그인하세요';

// 로그인 여부·계정·만료 시각만 낸다(notLoggedIn: 로그인 전 안내. 플러그인 명령은 /vulnwatch:login을 안내한다). 토큰 원문은 내지 않는다. 로그인하지 않았으면 1
export async function status(
	serverUrl: string,
	store: TokenStore,
	{ out, now }: { out: (line: string) => void; now: () => number },
	notLoggedIn = NOT_LOGGED_IN_MESSAGE,
): Promise<number> {
	out(`서버: ${serverUrl}`);
	const loaded = await store.load(serverUrl);
	if (!loaded) {
		out(notLoggedIn);
		return 1;
	}
	const { credentials, location } = loaded;
	out(`계정: ${clean(credentials.email ?? '(계정 정보 없음)')}`);
	const expired = credentials.expires_at <= now() ? ' (만료됨. 다음 검사 때 재발급을 시도합니다)' : '';
	out(`액세스 토큰 만료: ${new Date(credentials.expires_at).toISOString()}${expired}`);
	out(`저장 위치: ${location === 'keychain' ? 'macOS 키체인' : store.filePath}`);
	return 0;
}
