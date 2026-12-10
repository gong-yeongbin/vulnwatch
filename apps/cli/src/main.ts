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
}).then((code) => {
	process.exitCode = code;
});
