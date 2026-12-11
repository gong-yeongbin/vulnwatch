import { spawn } from 'node:child_process';

export type BrowserCommand = { command: string; args: string[] };

// 로그인 링크를 기본 브라우저로 열 명령. 서버와 같은 출처(http·https)의 주소만 연다(서버 응답이 file:·다른 앱 주소를 넣어도 열지 않는다).
// SSH로 접속한 세션과 화면이 없는 Linux는 브라우저가 원격 쪽에 뜨거나 아예 없으니 열지 않는다(링크 안내만)
export function browserCommand(url: string, serverUrl: string, platform: NodeJS.Platform, env: Record<string, string | undefined>): BrowserCommand | null {
	let target: URL;
	try {
		target = new URL(url);
	} catch {
		return null;
	}
	if ((target.protocol !== 'https:' && target.protocol !== 'http:') || target.origin !== new URL(serverUrl).origin) return null;
	if (env.SSH_CONNECTION || env.SSH_TTY) return null;
	const href = target.href;
	if (platform === 'darwin') return { command: 'open', args: [href] };
	// cmd start는 &·^를 해석하므로 쓰지 않는다
	if (platform === 'win32') return { command: 'rundll32', args: ['url.dll,FileProtocolHandler', href] };
	if (platform === 'linux' && (env.DISPLAY || env.WAYLAND_DISPLAY)) return { command: 'xdg-open', args: [href] };
	return null;
}

// 셸 없이 띄우고 기다리지 않는다(훅이 먼저 끝나도 브라우저는 열린다). 띄우지 못해도 조용히 넘어간다
export function launch({ command, args }: BrowserCommand): void {
	try {
		const child = spawn(command, args, { stdio: 'ignore', detached: true });
		child.on('error', () => undefined);
		child.unref();
	} catch {
		// 명령이 없거나 띄우지 못하면 링크 안내만 남는다
	}
}
