import { chmod, mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { type Credentials, isCredentials } from './credentials';
import type { Runner } from './runner';

export const KEYCHAIN_SERVICE = 'vulnwatch';
export type StoreLocation = 'keychain' | 'file';
export type Loaded = { credentials: Credentials; location: StoreLocation };

export interface TokenStore {
	readonly filePath: string;
	load(server: string): Promise<Loaded | null>;
	save(server: string, credentials: Credentials): Promise<StoreLocation>;
}

// 서버 주소별로 저장한다(로컬 개발 서버와 운영이 섞이지 않게).
// macOS면 키체인(security). 토큰은 base64로 감싸 `security -i`의 stdin으로 넘긴다(인자로 넘기면 ps에 보인다).
// 키체인을 쓸 수 없으면 ~/.config/vulnwatch/credentials.json(폴더 700, 파일 600)
export function createTokenStore({ platform, homedir, runner }: { platform: string; homedir: string; runner: Runner }): TokenStore {
	const dir = join(homedir, '.config', 'vulnwatch');
	const filePath = join(dir, 'credentials.json');
	const keychain = platform === 'darwin';

	async function readFileStore(): Promise<Record<string, unknown>> {
		try {
			const parsed: unknown = JSON.parse(await readFile(filePath, 'utf8'));
			return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : {};
		} catch {
			return {};
		}
	}

	async function writeFileStore(entries: Record<string, unknown>): Promise<void> {
		await mkdir(dir, { recursive: true, mode: 0o700 });
		const tmp = `${filePath}.${process.pid}.tmp`;
		await writeFile(tmp, `${JSON.stringify(entries)}\n`, { mode: 0o600 });
		await chmod(tmp, 0o600);
		await rename(tmp, filePath);
	}

	async function readKeychain(server: string): Promise<Credentials | null> {
		const { code, stdout } = await runner('security', ['find-generic-password', '-s', KEYCHAIN_SERVICE, '-a', server, '-w']);
		if (code !== 0) return null;
		try {
			const parsed: unknown = JSON.parse(Buffer.from(stdout.trim(), 'base64').toString('utf8'));
			return isCredentials(parsed) ? parsed : null;
		} catch {
			return null;
		}
	}

	async function writeKeychain(server: string, credentials: Credentials): Promise<boolean> {
		const secret = Buffer.from(JSON.stringify(credentials)).toString('base64');
		await runner('security', ['-i'], `add-generic-password -U -s ${KEYCHAIN_SERVICE} -a ${server} -w ${secret}\n`);
		// security -i는 명령이 실패해도 0으로 끝날 수 있어 다시 읽어 확인한다
		return (await readKeychain(server))?.access_token === credentials.access_token;
	}

	return {
		filePath,
		async load(server) {
			if (keychain) {
				const credentials = await readKeychain(server);
				if (credentials) return { credentials, location: 'keychain' };
			}
			const entry = (await readFileStore())[server];
			return isCredentials(entry) ? { credentials: entry, location: 'file' } : null;
		},
		async save(server, credentials) {
			const entries = await readFileStore();
			if (keychain && (await writeKeychain(server, credentials))) {
				// 예전에 파일로 저장한 토큰이 남지 않게 지운다
				if (server in entries) {
					delete entries[server];
					await writeFileStore(entries);
				}
				return 'keychain';
			}
			// 키체인에 남은 예전 토큰이 파일보다 먼저 읽히지 않게 지운다
			if (keychain) await runner('security', ['delete-generic-password', '-s', KEYCHAIN_SERVICE, '-a', server]);
			await writeFileStore({ ...entries, [server]: credentials });
			return 'file';
		},
	};
}
