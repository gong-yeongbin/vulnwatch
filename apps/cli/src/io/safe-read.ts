import { readFile, stat } from 'node:fs/promises';
import { parse as parseYaml } from 'yaml';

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

// YAML을 읽되 아무것도 실행하지 않는다. failsafe 스키마라 모든 값이 문자열·배열·객체로만 나오고
// (1.10 같은 버전이 숫자 1.1로 바뀌지 않는다, !!js/function 같은 태그는 문자열로 남는다), 별칭이 100번을 넘으면
// (billion laughs)·문법 오류·중복 키면 undefined, 위험 키는 버린다. 경고는 내지 않는다(훅 출력을 더럽히지 않게)
export function safeYamlParse(text: string): unknown {
	try {
		return parseYaml(text, (key, value: unknown) => (DANGEROUS_KEYS.has(key as string) ? undefined : value), {
			schema: 'failsafe',
			merge: false,
			maxAliasCount: 100,
			// 'silent'은 문법 오류도 던지지 않아 깨진 YAML을 관대하게 읽는다. 'error'는 경고만 끄고 오류는 던진다
			logLevel: 'error',
		});
	} catch {
		return undefined;
	}
}
