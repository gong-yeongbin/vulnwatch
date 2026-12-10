import { spawn } from 'node:child_process';

export type RunResult = { code: number; stdout: string };
// 명령을 셸 없이 실행한다. input은 stdin으로 보낸다(비밀 값을 인자에 싣지 않기 위해서다. 인자는 ps에 보인다)
export type Runner = (command: string, args: string[], input?: string) => Promise<RunResult>;

export const runCommand: Runner = (command, args, input) =>
	new Promise((resolve) => {
		const child = spawn(command, args, { stdio: ['pipe', 'pipe', 'ignore'] });
		let stdout = '';
		child.stdout.setEncoding('utf8');
		child.stdout.on('data', (chunk: string) => (stdout += chunk));
		child.stdin.on('error', () => undefined);
		child.on('error', () => resolve({ code: -1, stdout: '' }));
		child.on('close', (code) => resolve({ code: code ?? -1, stdout }));
		child.stdin.end(input ?? '');
	});
