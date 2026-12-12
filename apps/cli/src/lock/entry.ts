import { isValidNpmName, type PackageRef } from '../name';

export const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

// registry에서 받은 버전(semver). workspace:·file:·link:·git·URL 같은 값은 서버로 보내지 않는다
const SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

// "name@version"·"@scope/name@version"을 마지막 @(맨 앞 스코프 @ 제외)에서 나눈다
export function splitSpec(spec: string): { name: string; version: string } | null {
	const at = spec.lastIndexOf('@');
	return at > 0 ? { name: spec.slice(0, at), version: spec.slice(at + 1) } : null;
}

// 이름 규칙에 맞고 registry 버전이면 "이름@버전", 아니면 null
export function registryKey(name: string, version: string): string | null {
	return isValidNpmName(name) && SEMVER.test(version) ? `${name}@${version}` : null;
}

// 이름 규칙에 맞고 registry 버전일 때만 넣는다
export function pushRegistry(result: Required<PackageRef>[], name: string, version: string): void {
	if (registryKey(name, version) !== null) result.push({ name, version });
}
