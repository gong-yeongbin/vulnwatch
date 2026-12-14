// npm에서 설치할 수 있는 패키지 이름 규칙(validate-npm-package-name의 예전 패키지 기준).
// URL에 안전한 글자만, .·_로 시작하지 않음, 214자 이하. scope가 있으면 @scope/name.
// 대문자는 지금 새로 올릴 수 없지만 그 전에 올라간 패키지(Haraka·JSONStream 등)가 설치되고 OSV 신고도 있어 받는다.
// 수집(OSV 레코드의 패키지)과 검사(요청의 패키지)가 같은 규칙을 쓴다.
const NAME = /^(?:@[a-zA-Z0-9-*~][a-zA-Z0-9-*._~]*\/)?[a-zA-Z0-9-~][a-zA-Z0-9-._~]*$/;
const MAX_LENGTH = 214;
// npm이 막아 둔 이름
const RESERVED = new Set(['node_modules', 'favicon.ico']);

export function isValidNpmName(name: string): boolean {
	return name.length <= MAX_LENGTH && NAME.test(name) && !RESERVED.has(name);
}
