import { valid } from 'semver';
import { isValidNpmName } from '@/common/npm/npm-name';

// MCP 도구 입력 검사. 입력 스키마는 느슨하게 두고 상한·형식은 여기서 본다. 위반이면 도구 오류 문구를 돌려준다(Q15)

// 검사 API(POST /api/check)와 같은 상한
export const MAX_PACKAGES = 200;
export const MAX_NAME_LENGTH = 1000;
export const MAX_VERSION_LENGTH = 256;

export type PackageInput = { name: string; version?: string };
export type ToolInput<T> = { ok: true; value: T } | { ok: false; message: string };

const invalid = (message: string): { ok: false; message: string } => ({ ok: false, message });

// 이름 규칙 위반은 오류가 아니다(검사에서 빠진다). 개수·길이만 막는다
export function checkPackagesInput(packages: PackageInput[]): ToolInput<PackageInput[]> {
	if (packages.length > MAX_PACKAGES) return invalid(`패키지는 한 번에 ${MAX_PACKAGES}개까지 검사할 수 있습니다.`);
	if (packages.some((p) => p.name.length > MAX_NAME_LENGTH)) return invalid(`패키지 이름은 ${MAX_NAME_LENGTH}자 이하여야 합니다.`);
	if (packages.some((p) => (p.version?.length ?? 0) > MAX_VERSION_LENGTH)) return invalid(`버전은 ${MAX_VERSION_LENGTH}자 이하여야 합니다.`);
	return { ok: true, value: packages };
}

// 취약점 ID: 영문·숫자·-·_·.·: 1~200자(OSV ID·CVE 형식을 모두 받는다)
const VULNERABILITY_ID = /^[A-Za-z0-9._:-]{1,200}$/;

export function vulnerabilityIdInput(id: string): ToolInput<string> {
	return VULNERABILITY_ID.test(id) ? { ok: true, value: id } : invalid('취약점 ID는 영문·숫자·-·_·.·: 1~200자여야 합니다.');
}

// suggest_fix: npm 이름 규칙에 맞는 이름과 정확한 버전(1.2.3)만 받는다. 범위·태그·빈 값은 오류
export function suggestFixInput(name: string, version: string): ToolInput<{ name: string; version: string }> {
	if (!isValidNpmName(name)) return invalid('npm 패키지 이름 규칙에 맞지 않습니다.');
	const exact = valid(version);
	if (exact === null) return invalid('정확한 버전(예: 1.2.3)을 입력해야 합니다. 범위·태그는 받지 않습니다.');
	return { ok: true, value: { name, version: exact } };
}
