import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { type Io, run } from '../src/cli/run';
import type { TokenStore } from '../src/auth/token-store';
import { MemoryStore } from './memory-store';

export const SERVER = 'https://vulnwatch.example.test';
export const NOW = Date.parse('2026-12-10T00:00:00Z');
export const CLI_PATH = '/opt/x y/apps/plugin/bin/vulnwatch.js';

// 로그인한 메모리 저장소
export function loggedIn(): MemoryStore {
	const store = new MemoryStore();
	store.entries.set(SERVER, { access_token: 'access', refresh_token: 'refresh', expires_at: NOW + 3600_000, email: null });
	return store;
}

// run(['hook', event])를 stdin JSON(문자열이면 그대로)으로 실행하고 stdout 줄을 JSON으로 돌려준다
export async function runHookCommand(event: string, input: Record<string, unknown> | string, opts: { home: string; cache: string; store?: TokenStore; env?: Record<string, string> }) {
	const out: string[] = [];
	const err: string[] = [];
	const io: Io = {
		out: (line) => out.push(line),
		err: (line) => err.push(line),
		env: { VULNWATCH_URL: SERVER, XDG_CACHE_HOME: opts.cache, ...opts.env },
		cwd: '/nonexistent-cwd',
		store: opts.store ?? loggedIn(),
		sleep: () => Promise.resolve(),
		now: () => NOW,
		stdin: () => Promise.resolve(typeof input === 'string' ? input : JSON.stringify(input)),
		home: opts.home,
		cliPath: CLI_PATH,
	};
	const code = await run(['hook', event], io);
	return { code, out, err, json: out.map((line) => JSON.parse(line) as HookJson) };
}

export type HookJson = {
	systemMessage?: string;
	hookSpecificOutput?: { hookEventName: string; additionalContext?: string; permissionDecision?: string; permissionDecisionReason?: string };
};

// 캐시 폴더의 파일 하나를 읽는다(없으면 null)
export async function readCacheFile(cache: string): Promise<{ checked: string[]; reported: string[] } | null> {
	const files = await readdir(join(cache, 'vulnwatch')).catch(() => []);
	const file = files.find((f) => f.endsWith('.json'));
	return file ? (JSON.parse(await readFile(join(cache, 'vulnwatch', file), 'utf8')) as { checked: string[]; reported: string[] }) : null;
}

// npm lock v3 텍스트
export function lockText(packages: Record<string, string>): string {
	const entries = Object.fromEntries(Object.entries(packages).map(([name, version]) => [`node_modules/${name}`, { version }]));
	return JSON.stringify({ name: 'app', lockfileVersion: 3, packages: { '': { name: 'app' }, ...entries } });
}
