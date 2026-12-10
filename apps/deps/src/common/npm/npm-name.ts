// npm에 새로 올릴 수 있는 패키지 이름 규칙(validate-npm-package-name의 새 패키지 기준).
// 소문자·URL에 안전한 글자만, .·_로 시작하지 않음, 214자 이하. scope가 있으면 @scope/name.
// 수집(OSV 레코드의 패키지)과 검사(요청의 패키지)가 같은 규칙을 쓴다.
const NAME = /^(?:@[a-z0-9-*~][a-z0-9-*._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/;
const MAX_LENGTH = 214;
// npm이 막아 둔 이름
const RESERVED = new Set(['node_modules', 'favicon.ico']);

export function isValidNpmName(name: string): boolean {
	return name.length <= MAX_LENGTH && NAME.test(name) && !RESERVED.has(name);
}
