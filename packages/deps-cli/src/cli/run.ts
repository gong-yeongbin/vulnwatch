import { parseArgs } from 'node:util';
import { resolveServerUrl } from '../api/client';
import { scan, SKIPPED_MESSAGE } from './scan';

export const HELP = `사용법: munjigi <명령>

명령:
  login          로그인한다(아직 지원하지 않습니다)
  scan [폴더]    package-lock.json의 패키지를 검사한다(기본: 현재 폴더)
  status         로그인·연결 상태를 본다(아직 지원하지 않습니다)

환경 변수:
  MUNJIGI_DEPS_URL   검사 서버 주소(기본 https://deps.munjigi.dev)`;

export type Io = { out: (line: string) => void; err: (line: string) => void; env: Record<string, string | undefined>; cwd: string };

// 종료 코드를 돌려준다. scan은 검사 결과·장애·잘못된 서버 주소와 상관없이 0이고, 명령·옵션을 잘못 쓰면 2다
export async function run(argv: string[], io: Io): Promise<number> {
	let parsed: ReturnType<typeof parse>;
	try {
		parsed = parse(argv);
	} catch (error) {
		io.err((error as Error).message);
		io.err(HELP);
		return 2;
	}
	const [command, ...rest] = parsed.positionals;

	if (parsed.values.help || command === undefined || command === 'help') {
		io.out(HELP);
		return 0;
	}
	if (command === 'login' || command === 'status') {
		io.out(`${command}은(는) 아직 지원하지 않습니다`);
		return 0;
	}
	if (command === 'scan') {
		let serverUrl: string;
		try {
			serverUrl = resolveServerUrl(io.env);
		} catch (error) {
			// 서버 주소가 잘못돼도 검사만 건너뛴다(종료 코드 0, fail-open). 훅에서 0이 아닌 종료 코드는 차단이 된다
			io.err((error as Error).message);
			io.out(SKIPPED_MESSAGE);
			return 0;
		}
		return scan(rest[0] ?? io.cwd, serverUrl, io);
	}
	io.err(`알 수 없는 명령: ${command}`);
	io.err(HELP);
	return 2;
}

function parse(argv: string[]) {
	return parseArgs({ args: argv, allowPositionals: true, options: { help: { type: 'boolean', short: 'h' } } });
}
