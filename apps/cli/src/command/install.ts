import { isValidNpmName, type PackageRef } from '../name';

// 셸 명령 문자열에서 설치하려는 패키지를 뽑는다. 아무것도 실행하지 않는다(문자열만 본다).
// npm i|install|add, pnpm add, yarn add, bun add|i|install. 설치가 아니거나 이름이 없으면 빈 결과.
// 명령 치환($(...), `...`)·잘못된 이름은 버린다
const SUBCOMMANDS: Record<string, Set<string>> = {
	npm: new Set(['i', 'install', 'add', 'in', 'ins', 'inst', 'insta', 'instal', 'isnt', 'isnta', 'isntal', 'isntall']),
	pnpm: new Set(['add']),
	yarn: new Set(['add']),
	bun: new Set(['add', 'i', 'install']),
};

// 값을 다음 토큰으로 받는 플래그. 값이 패키지 이름으로 잡히지 않게 건너뛴다(--flag=value는 한 토큰이라 상관없다).
// 매니저마다 다르다. npm의 -w는 워크스페이스 이름을 받지만 pnpm의 -w(--workspace-root)는 값이 없다
const VALUE_FLAGS: Record<string, Set<string>> = {
	npm: new Set(['--prefix', '--registry', '--tag', '-w', '--workspace', '--cache', '--userconfig', '--loglevel', '--omit', '--before']),
	pnpm: new Set(['--filter', '-F', '--dir', '-C', '--registry']),
	yarn: new Set(['--cwd', '--registry']),
	bun: new Set(['--cwd', '--registry']),
};

const SEPARATOR = Symbol('separator');
type Token = string | typeof SEPARATOR;

// lock을 바꿀 수 있는 명령(설치·추가·업데이트). 이름이 있든 없든 참이다(PostToolUse가 설치 뒤 lock을 본다)
const LOCK_COMMANDS: Record<string, Set<string>> = {
	npm: new Set([...SUBCOMMANDS.npm!, 'ci', 'update']),
	pnpm: new Set(['add', 'install', 'i', 'update', 'up', 'upgrade']),
	yarn: new Set(['add', 'install', 'upgrade', 'up']),
	bun: new Set(['add', 'a', 'install', 'i', 'update']),
};
// 하위 명령 없는 yarn은 install이다. 명령 맨 앞의 yarn만 보고(echo yarn 같은 인자는 빼고), 버전·도움말 출력도 뺀다
const YARN_INFO_FLAGS = new Set(['--version', '-v', '--help', '-h']);

export function isLockCommand(command: string): boolean {
	return split(tokenize(command)).some((tokens) => {
		const at = tokens.findIndex((token) => Object.hasOwn(LOCK_COMMANDS, token));
		if (at === -1) return false;
		const manager = tokens[at]!;
		for (let i = at + 1; i < tokens.length; i++) {
			const token = tokens[i]!;
			if (!token.startsWith('-')) return LOCK_COMMANDS[manager]!.has(token);
			if (VALUE_FLAGS[manager]!.has(token)) i++;
		}
		return manager === 'yarn' && at === 0 && !tokens.slice(at + 1).some((token) => YARN_INFO_FLAGS.has(token));
	});
}

export function parseInstallCommand(command: string): PackageRef[] {
	const result: PackageRef[] = [];
	for (const segment of split(tokenize(command))) result.push(...fromSegment(segment));
	return result;
}

function fromSegment(tokens: string[]): PackageRef[] {
	// in은 상속된 키(toString 등)도 참이라 Object.hasOwn을 쓴다
	const managerAt = tokens.findIndex((token) => Object.hasOwn(SUBCOMMANDS, token));
	if (managerAt === -1) return [];
	const manager = tokens[managerAt]!;
	const subcommands = SUBCOMMANDS[manager]!;
	const valueFlags = VALUE_FLAGS[manager]!;

	let subcommandSeen = false;
	const packages: PackageRef[] = [];
	for (let i = managerAt + 1; i < tokens.length; i++) {
		const token = tokens[i]!;
		if (token.startsWith('-')) {
			if (valueFlags.has(token)) i++;
			continue;
		}
		if (!subcommandSeen) {
			if (!subcommands.has(token)) return [];
			subcommandSeen = true;
			continue;
		}
		const ref = toPackageRef(token);
		if (ref) packages.push(ref);
	}
	return packages;
}

// "a", "a@1", "@s/p", "@s/p@^2" → 이름과 버전. git·경로·URL 지정이나 잘못된 이름은 null
function toPackageRef(spec: string): PackageRef | null {
	const at = spec.lastIndexOf('@');
	const [name, version] = at > 0 ? [spec.slice(0, at), spec.slice(at + 1)] : [spec, undefined];
	if (!isValidNpmName(name)) return null;
	return version ? { name, version } : { name };
}

// 따옴표를 고려해 단어로 나눈다. 따옴표 밖의 ; & | 줄바꿈은 명령 구분이다
function tokenize(command: string): Token[] {
	const tokens: Token[] = [];
	let current = '';
	let quote: '"' | "'" | null = null;
	let inToken = false;
	const flush = () => {
		if (inToken) tokens.push(current);
		current = '';
		inToken = false;
	};
	for (const char of command) {
		if (quote) {
			if (char === quote) quote = null;
			else current += char;
		} else if (char === '"' || char === "'") {
			quote = char;
			inToken = true;
		} else if (/\s/.test(char) && char !== '\n') {
			flush();
		} else if (char === ';' || char === '&' || char === '|' || char === '\n') {
			flush();
			tokens.push(SEPARATOR);
		} else {
			current += char;
			inToken = true;
		}
	}
	flush();
	return tokens;
}

function split(tokens: Token[]): string[][] {
	const segments: string[][] = [[]];
	for (const token of tokens) {
		if (token === SEPARATOR) segments.push([]);
		else segments[segments.length - 1]!.push(token);
	}
	return segments;
}
