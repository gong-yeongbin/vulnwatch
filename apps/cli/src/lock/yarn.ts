import { safeYamlParse } from '../io/safe-read';
import type { PackageRef } from '../name';
import { isObject, pushRegistry } from './entry';
import type { LockResult } from './npm';

// yarn.lock에서 이름·버전을 뽑는다. 아무것도 실행하지 않는다.
// classic(v1, "# yarn lockfile v1" 머리말)은 자체 형식이라 줄 단위로, berry(v2+, __metadata)는 YAML(safeYamlParse)로 읽는다.
// registry 버전이 아닌 항목(workspace·file·git·patch)과 이름 규칙에 어긋난 항목은 뺀다
export function parseYarnLock(text: string): LockResult {
	if (/^# yarn lockfile v1\r?$/m.test(text.slice(0, 200))) return { ok: true, packages: parseClassic(text) };
	const lock = safeYamlParse(text);
	if (!isObject(lock) || !isObject(lock.__metadata)) return { ok: false };
	return { ok: true, packages: parseBerry(lock) };
}

// "a@^1, a@^1.2":처럼 들여쓰지 않은 줄이 항목 머리(범위 여럿이 한 항목에 묶일 수 있다), 그 아래 `  version "1.2.3"`이 버전이다.
// 이름은 첫 범위에서 읽는다. "별칭@npm:실제이름@범위"는 실제 이름
function parseClassic(text: string): Required<PackageRef>[] {
	const result: Required<PackageRef>[] = [];
	let name: string | null = null;
	for (const line of text.split(/\r?\n/)) {
		if (line === '' || line.startsWith('#')) continue;
		if (!line.startsWith(' ')) {
			name = line.endsWith(':') ? classicName(line.slice(0, -1).split(',')[0]!.trim().replace(/^"|"$/g, '')) : null;
			continue;
		}
		const version = /^ {2}version "?([^"\s]+)"?$/.exec(line);
		if (name !== null && version) {
			pushRegistry(result, name, version[1]!);
			name = null;
		}
	}
	return result;
}

// 레지스트리 범위가 아닌 값(파일·git·URL·"owner/repo")은 버전이 semver여도 레지스트리 패키지가 아니다
const NON_REGISTRY = /[:/]/;

function classicName(spec: string): string | null {
	const at = spec.indexOf('@', 1);
	if (at === -1) return null;
	const range = spec.slice(at + 1);
	if (range.startsWith('npm:')) return classicName(range.slice(4)) ?? range.slice(4);
	return NON_REGISTRY.test(range) ? null : spec.slice(0, at);
}

// 항목의 resolution "이름@npm:1.2.3"(뒤의 "::" 이후는 버린다)에서 읽는다(별칭도 실제 이름이 들어 있다). workspace:·patch:·file: 등은 뺀다
function parseBerry(lock: Record<string, unknown>): Required<PackageRef>[] {
	const result: Required<PackageRef>[] = [];
	for (const [key, entry] of Object.entries(lock)) {
		if (key === '__metadata' || !isObject(entry) || typeof entry.resolution !== 'string') continue;
		const at = entry.resolution.indexOf('@npm:', 1);
		// 기본과 다른 registry면 "a@npm:1.0.0::__archiveUrl=..."처럼 뒤에 붙는다
		if (at !== -1) pushRegistry(result, entry.resolution.slice(0, at), entry.resolution.slice(at + '@npm:'.length).split('::')[0]!);
	}
	return result;
}
