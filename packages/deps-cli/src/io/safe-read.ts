import { readFile, stat } from 'node:fs/promises';

// lock 파일 크기 상한. 큰 모노레포의 package-lock.json도 수십 MB다. 넘으면 읽지 않고 "파싱 불가"로 통과시킨다
export const MAX_LOCK_BYTES = 50 * 1024 * 1024;

// 크기를 먼저 보고 상한 안일 때만 읽는다. 없거나 읽지 못하거나 크면 null
export async function readLimited(path: string, maxBytes = MAX_LOCK_BYTES): Promise<string | null> {
	try {
		const info = await stat(path);
		if (!info.isFile() || info.size > maxBytes) return null;
		return await readFile(path, 'utf8');
	} catch {
		return null;
	}
}

// 프로토타입을 건드릴 수 있는 키
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

// JSON을 읽되 위험 키는 버린다. 깨진 JSON이면 undefined
export function safeJsonParse(text: string): unknown {
	try {
		return JSON.parse(text, (key, value: unknown) => (DANGEROUS_KEYS.has(key) ? undefined : value));
	} catch {
		return undefined;
	}
}
