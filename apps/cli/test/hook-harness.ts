import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { type Io, run } from '../src/cli/run';
import type { TokenStore } from '../src/auth/token-store';
import { MemoryStore } from './memory-store';

export const SERVER = 'https://vulnwatch.example.test';
export const NOW = Date.parse('2026-12-10T00:00:00Z');
// 서버 흉내의 기기 코드 발급 응답과, 훅 로그인 안내에 들어갈 링크
export const DEVICE_CODE = {
	device_code: 'dc',
	user_code: 'BCDF-GHJK',
	verification_uri: `${SERVER}/device`,
	verification_uri_complete: `${SERVER}/device?user_code=BCDF-GHJK`,
	expires_in: 300,
	interval: 5,
};
// 훅 안내(systemMessage·첫 프롬프트 차단) 한 줄: 글자에 링크를 건다
export const HOOK_LOGIN = `🔐 \u001b]8;;${DEVICE_CODE.verification_uri_complete}\u001b\\\u001b[1;4;36mvulnwatch needs authentication...\u001b[0m\u001b]8;;\u001b\\`;

// 하네스가 쓰는 Node.js 버전(서버 msw가 받는 runtime.node)
export const HARNESS_NODE = '24.1.0';

// 로그인한 메모리 저장소
export function loggedIn(): MemoryStore {
	const store = new MemoryStore();
	store.entries.set(SERVER, { access_token: 'access', refresh_token: 'refresh', expires_at: NOW + 3600_000, email: null });
	return store;
}

// run(['hook', event])를 stdin JSON(문자열이면 그대로)으로 실행하고 stdout 줄을 JSON으로 돌려준다
// opened: 브라우저로 연 링크. canOpen이 false면 열 수 없는 환경으로 본다
export async function runHookCommand(event: string, input: Record<string, unknown> | string, opts: { home: string; cache: string; store?: TokenStore; env?: Record<string, string>; canOpen?: boolean; nodeVersion?: string; now?: number }) {
	const out: string[] = [];
	const opened: string[] = [];
	const err: string[] = [];
	const io: Io = {
		out: (line) => out.push(line),
		err: (line) => err.push(line),
		env: { VULNWATCH_URL: SERVER, XDG_CACHE_HOME: opts.cache, ...opts.env },
		cwd: '/nonexistent-cwd',
		store: opts.store ?? loggedIn(),
		sleep: () => Promise.resolve(),
		now: () => opts.now ?? NOW,
		stdin: () => Promise.resolve(typeof input === 'string' ? input : JSON.stringify(input)),
		home: opts.home,
		nodeVersion: opts.nodeVersion ?? HARNESS_NODE,
		openUrl: (url) => (opts.canOpen === false ? false : (opened.push(url), true)),
	};
	const code = await run(['hook', event], io);
	return { code, out, err, opened, json: out.map((line) => JSON.parse(line) as HookJson) };
}

export type HookJson = {
	systemMessage?: string;
	decision?: string;
	reason?: string;
	continue?: boolean;
	stopReason?: string;
	hookSpecificOutput?: { hookEventName: string; additionalContext?: string; permissionDecision?: string; permissionDecisionReason?: string };
};

// 캐시 파일 형식. runtime은 마지막으로 함께 검사한 Node.js 버전·프로젝트 기록(없으면 기록 없음)
export type CacheFile = { checked: string[]; findings: unknown[]; scannedAt: number; rescanAt?: number; runtime?: { node: string; project: { version: string; source: string } | null } };

// 캐시 폴더의 파일 하나를 읽는다(없으면 null)
export async function readCacheFile(cache: string): Promise<CacheFile | null> {
	const files = await readdir(join(cache, 'vulnwatch')).catch(() => []);
	const file = files.find((f) => f.endsWith('.json'));
	return file ? (JSON.parse(await readFile(join(cache, 'vulnwatch', file), 'utf8')) as CacheFile) : null;
}

// npm lock v3 텍스트
export function lockText(packages: Record<string, string>): string {
	const entries = Object.fromEntries(Object.entries(packages).map(([name, version]) => [`node_modules/${name}`, { version }]));
	return JSON.stringify({ name: 'app', lockfileVersion: 3, packages: { '': { name: 'app' }, ...entries } });
}
