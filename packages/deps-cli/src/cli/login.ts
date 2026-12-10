import { clean } from './output';
import { deviceLogin, type LoginDeps } from '../auth/device-login';
import type { TokenStore } from '../auth/token-store';

// 성공하면 0, 거부·만료·서버 오류면 안내를 stderr에 내고 1
export async function login(serverUrl: string, store: TokenStore, deps: LoginDeps & { err: (line: string) => void }): Promise<number> {
	const result = await deviceLogin(serverUrl, deps);
	if (!result.ok) {
		deps.err(result.message);
		return 1;
	}
	const location = await store.save(serverUrl, result.credentials);
	deps.out(`로그인했습니다: ${clean(result.credentials.email ?? '(계정 정보 없음)')}`);
	deps.out(`저장 위치: ${location === 'keychain' ? 'macOS 키체인' : store.filePath}`);
	return 0;
}
