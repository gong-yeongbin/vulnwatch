import { safeJsonParse } from '../io/safe-read';
import { isValidNpmName, type PackageRef } from '../name';

export type PackageJsonResult = { ok: true; packages: PackageRef[] } | { ok: false };

const FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
// 레지스트리 범위가 아닌 값(워크스페이스·로컬 경로·git·URL). 서버로 보내지 않는다
const NON_REGISTRY = /^(?:workspace:|file:|link:|portal:|patch:|git[+:]|github:|gitlab:|bitbucket:|gist:|https?:|[./~])/;

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

// package.json 의존성 네 필드에서 이름·범위를 뽑는다. 아무것도 실행하지 않는다.
// 레지스트리 값이 아닌 것은 버리고, "npm:실제이름@범위" 별칭은 실제 이름으로 바꾼다. 이름 규칙에 어긋난 항목은 뺀다
export function parsePackageJson(text: string): PackageJsonResult {
	const json = safeJsonParse(text);
	if (!isObject(json)) return { ok: false };
	const packages = new Map<string, PackageRef>();
	for (const field of FIELDS) {
		const deps = json[field];
		if (!isObject(deps)) continue;
		for (const [name, value] of Object.entries(deps)) {
			const ref = typeof value === 'string' ? toRef(name, value.trim()) : null;
			if (ref) packages.set(`${ref.name}@${ref.version ?? ''}`, ref);
		}
	}
	return { ok: true, packages: [...packages.values()] };
}

function toRef(name: string, value: string): PackageRef | null {
	if (value.startsWith('npm:')) {
		const spec = value.slice(4);
		const at = spec.lastIndexOf('@');
		const [real, range] = at > 0 ? [spec.slice(0, at), spec.slice(at + 1)] : [spec, ''];
		return toRef(real, range);
	}
	// "owner/repo"는 GitHub 줄임 표기다
	if (!isValidNpmName(name) || NON_REGISTRY.test(value) || value.includes('/')) return null;
	return value === '' ? { name } : { name, version: value };
}
