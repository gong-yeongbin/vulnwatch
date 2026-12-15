import { clean } from './output';
import type { TokenStore } from '../auth/token-store';

export const NOT_LOGGED_IN_MESSAGE = 'Not logged in. Run vulnwatch login to log in';

// 로그인 여부·계정·만료 시각만 낸다(notLoggedIn: 로그인 전 안내. 플러그인 명령은 /vulnwatch:login을 안내한다). 토큰 원문은 내지 않는다. 로그인하지 않았으면 1
export async function status(
	serverUrl: string,
	store: TokenStore,
	{ out, now }: { out: (line: string) => void; now: () => number },
	notLoggedIn = NOT_LOGGED_IN_MESSAGE,
): Promise<number> {
	const loaded = await store.load(serverUrl);
	if (!loaded) {
		out(notLoggedIn);
		return 1;
	}
	const { credentials, location } = loaded;
	out(`Account: ${clean(credentials.email ?? '(no account info)')}`);
	const expired = credentials.expires_at <= now() ? ' (expired; will refresh on the next scan)' : '';
	out(`Access token expires: ${new Date(credentials.expires_at).toISOString()}${expired}`);
	out(`Stored in: ${location === 'keychain' ? 'macOS Keychain' : store.filePath}`);
	return 0;
}
