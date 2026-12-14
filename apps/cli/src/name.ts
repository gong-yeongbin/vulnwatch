// npm에서 설치할 수 있는 패키지 이름 규칙(예전 패키지의 대문자 이름 포함). 서버(apps/server/src/common/npm/npm-name.ts)와 같은 규칙이다.
// CLI는 서버 코드를 가져오지 않으므로(서버 의존성 없는 단일 번들) 복사해 두고, 같은 입력으로 같은 판정인지 테스트로 맞춘다.
const NAME = /^(?:@[a-zA-Z0-9-*~][a-zA-Z0-9-*._~]*\/)?[a-zA-Z0-9-~][a-zA-Z0-9-._~]*$/;
const MAX_LENGTH = 214;
const RESERVED = new Set(['node_modules', 'favicon.ico']);

export function isValidNpmName(name: string): boolean {
	return name.length <= MAX_LENGTH && NAME.test(name) && !RESERVED.has(name);
}

// 서버로 보내는 것은 이름과 버전뿐이다
export type PackageRef = { name: string; version?: string };
