import { homedir } from 'node:os';
import { setTimeout as sleep } from 'node:timers/promises';
import { runCommand } from './auth/runner';
import { createTokenStore } from './auth/token-store';
import { run } from './cli/run';

void run(process.argv.slice(2), {
	out: (line) => process.stdout.write(`${line}\n`),
	err: (line) => process.stderr.write(`${line}\n`),
	env: process.env,
	cwd: process.cwd(),
	store: createTokenStore({ platform: process.platform, homedir: homedir(), runner: runCommand }),
	sleep: (ms) => sleep(ms),
	now: Date.now,
	stdin: readStdin,
	home: homedir(),
	cliPath: process.argv[1] ?? 'vulnwatch',
}).then((code) => {
	process.exitCode = code;
	// hook은 시간 제한이 지나면 남은 요청을 기다리지 않고 끝낸다(앞서 쓴 출력이 다 나간 뒤)
	if (process.argv[2] === 'hook') process.stdout.write('', () => process.exit(code));
});

async function readStdin(): Promise<string> {
	const chunks: Buffer[] = [];
	for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
	return Buffer.concat(chunks).toString('utf8');
}
