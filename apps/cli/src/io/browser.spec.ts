import { browserCommand, launch } from './browser';

const SERVER = 'https://vulnwatch.example.test';
const URL_OK = `${SERVER}/device?user_code=BCDF-GHJK`;

describe('browserCommand', () => {
	it('플랫폼별 명령으로 서버와 같은 출처의 링크만 연다', () => {
		expect(browserCommand(URL_OK, SERVER, 'darwin', {})).toEqual({ command: 'open', args: [URL_OK] });
		expect(browserCommand(URL_OK, SERVER, 'win32', {})).toEqual({ command: 'rundll32', args: ['url.dll,FileProtocolHandler', URL_OK] });
		expect(browserCommand(URL_OK, SERVER, 'linux', { DISPLAY: ':0' })).toEqual({ command: 'xdg-open', args: [URL_OK] });
		expect(browserCommand(URL_OK, SERVER, 'linux', { WAYLAND_DISPLAY: 'wayland-0' })?.command).toBe('xdg-open');
		expect(browserCommand('http://localhost:3002/device', 'http://localhost:3002', 'darwin', {})?.command).toBe('open');
	});

	it('다른 출처·http(s)가 아닌 주소·잘못된 주소는 열지 않는다', () => {
		for (const url of ['https://evil.example/device', 'file:///etc/passwd', `${SERVER.replace('https', 'http')}/device`, 'not a url', 'javascript:alert(1)']) {
			expect(browserCommand(url, SERVER, 'darwin', {})).toBeNull();
		}
	});

	it('SSH 세션, 화면 없는 Linux, 그 밖의 플랫폼은 열지 않는다', () => {
		expect(browserCommand(URL_OK, SERVER, 'darwin', { SSH_CONNECTION: '1 2 3 4' })).toBeNull();
		expect(browserCommand(URL_OK, SERVER, 'darwin', { SSH_TTY: '/dev/ttys001' })).toBeNull();
		expect(browserCommand(URL_OK, SERVER, 'linux', {})).toBeNull();
		expect(browserCommand(URL_OK, SERVER, 'freebsd', { DISPLAY: ':0' })).toBeNull();
	});
});

describe('launch', () => {
	it('없는 명령이어도 예외 없이 넘어간다', () => {
		expect(() => launch({ command: 'vulnwatch-no-such-command-x', args: [] })).not.toThrow();
		expect(() => launch({ command: '', args: [] })).not.toThrow();
	});
});
