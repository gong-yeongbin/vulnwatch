import { safeYamlParse } from '../io/safe-read';
import type { PackageRef } from '../name';
import { isObject, pushRegistry, splitSpec } from './entry';
import type { LockResult } from './npm';

// pnpm-lock.yaml(lockfileVersion 6·7·9)에서 이름·버전을 뽑는다. 아무것도 실행하지 않는다(safeYamlParse).
// packages의 키를 읽는다: v9 "name@1.0.0", v6 "/name@1.0.0(peer@2.0.0)". 피어 접미사 "(...)"는 버린다.
// 별칭은 키에 실제 이름이 있다. registry 버전이 아닌 항목(file:·link:·git)과 이름 규칙에 어긋난 항목은 뺀다
export function parsePnpmLock(text: string): LockResult {
	const lock = safeYamlParse(text);
	if (!isObject(lock) || typeof lock.lockfileVersion !== 'string' || !/^[679]\./.test(lock.lockfileVersion)) return { ok: false };
	if (lock.packages === undefined) return { ok: true, packages: [] };
	if (!isObject(lock.packages)) return { ok: false };

	const result: Required<PackageRef>[] = [];
	for (const key of Object.keys(lock.packages)) {
		const paren = key.indexOf('(');
		const spec = splitSpec((paren === -1 ? key : key.slice(0, paren)).replace(/^\//, ''));
		if (spec) pushRegistry(result, spec.name, spec.version);
	}
	return { ok: true, packages: result };
}
