import { safeJsonParse } from '../io/safe-read';
import type { PackageRef } from '../name';
import { isObject, pushRegistry, splitSpec } from './entry';
import type { LockResult } from './npm';

// bun.lock(텍스트, bun 1.2+)에서 이름·버전을 뽑는다. 아무것도 실행하지 않는다. 바이너리 bun.lockb는 지원하지 않는다(lock/index.ts).
// JSON에 끝 쉼표가 붙은 형식이라 끝 쉼표를 지우고 safeJsonParse로 읽는다.
// packages의 값 배열 첫 칸 "이름@버전"을 쓴다(별칭은 실제 이름이 들어 있다). workspace·file·git 등 registry 버전이 아닌 항목은 뺀다
export function parseBunLock(text: string): LockResult {
	const lock = safeJsonParse(stripTrailingCommas(text));
	if (!isObject(lock) || typeof lock.lockfileVersion !== 'number' || !isObject(lock.packages)) return { ok: false };

	const result: Required<PackageRef>[] = [];
	for (const entry of Object.values(lock.packages)) {
		const spec = Array.isArray(entry) && typeof entry[0] === 'string' ? splitSpec(entry[0]) : null;
		if (spec) pushRegistry(result, spec.name, spec.version);
	}
	return { ok: true, packages: result };
}

// 문자열 밖에서 } 나 ] 바로 앞(공백 제외)의 쉼표를 지운다
function stripTrailingCommas(text: string): string {
	const parts: string[] = [];
	let from = 0;
	let inString = false;
	for (let i = 0; i < text.length; i++) {
		const char = text[i];
		if (inString) {
			if (char === '\\') i++;
			else if (char === '"') inString = false;
		} else if (char === '"') {
			inString = true;
		} else if (char === ',') {
			let next = i + 1;
			while (/\s/.test(text[next] ?? '')) next++;
			if (text[next] === '}' || text[next] === ']') {
				parts.push(text.slice(from, i));
				from = i + 1;
			}
		}
	}
	parts.push(text.slice(from));
	return parts.join('');
}
