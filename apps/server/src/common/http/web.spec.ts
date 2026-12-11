import { randomToken, safeEqual, sha256Hex } from '@/common/crypto/token';
import { publicUrlOf } from '@/common/public-url';
import { configOf } from '../../../test/fakes';
import { parseCookies, serializeCookie } from './cookies';
import { escapeHtml, HTML_HEADERS, hiddenInputs, page, writePage } from './html';
import { headerOf, type HttpReply } from './request';

describe('토큰 유틸', () => {
	it('무작위 토큰은 base64url이고 매번 다르다', () => {
		expect(randomToken()).toMatch(/^[A-Za-z0-9_-]{43}$/);
		expect(randomToken(16)).toHaveLength(22);
		expect(randomToken()).not.toBe(randomToken());
	});

	it('SHA-256 hex, 길이가 달라도 던지지 않는 비교', () => {
		expect(sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
		expect(safeEqual('abc', 'abc')).toBe(true);
		expect(safeEqual('abc', 'abd')).toBe(false);
		expect(safeEqual('abc', 'abcd')).toBe(false);
	});
});

describe('쿠키', () => {
	it('Cookie 헤더를 풀고 같은 이름은 첫 값을 쓴다', () => {
		expect(parseCookies('a=1; b=2=3; a=9; bad; =x')).toEqual({ a: '1', b: '2=3' });
		expect(parseCookies(undefined)).toEqual({});
	});

	it('호스트 전용(Domain 없음)·HttpOnly·SameSite=Lax, https에서만 Secure (T72)', () => {
		expect(serializeCookie('s', 'v', { maxAgeSec: 60, path: '/', secure: true })).toBe('s=v; Path=/; Max-Age=60; HttpOnly; SameSite=Lax; Secure');
		expect(serializeCookie('s', 'v', { maxAgeSec: 0, path: '/x', secure: false })).toBe('s=v; Path=/x; Max-Age=0; HttpOnly; SameSite=Lax');
	});
});

describe('HTML', () => {
	it('값을 이스케이프한다', () => {
		expect(escapeHtml(`<script>"'&`)).toBe('&#60;script&#62;&#34;&#39;&#38;');
		expect(hiddenInputs({ 'a"': '<b>' })).toBe('<input type="hidden" name="a&#34;" value="&#60;b&#62;">');
		expect(page('<t>', '<p>x</p>')).toContain('<h1>&#60;t&#62;</h1>');
	});

	it('화면은 보안 헤더와 함께, 리다이렉트는 302로 쓴다', () => {
		const calls: unknown[][] = [];
		const reply: HttpReply = {
			status: (code) => (calls.push(['status', code]), reply),
			header: (name, value) => (calls.push(['header', name, value]), reply),
			headers: (values) => (calls.push(['headers', values]), reply),
			redirect: (url, code) => (calls.push(['redirect', url, code]), reply),
			send: (body) => (calls.push(['send', body]), reply),
		};
		writePage(reply, { kind: 'page', status: 400, html: '<p>x</p>' });
		writePage(reply, { kind: 'redirect', url: '/device' });
		expect(calls).toEqual([
			['status', 400],
			['headers', HTML_HEADERS],
			['send', '<p>x</p>'],
			['header', 'cache-control', 'no-store'],
			['redirect', '/device', 302],
		]);
		expect(HTML_HEADERS['content-security-policy']).toBe("default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'");
	});
});

describe('요청 헤더·공개 주소', () => {
	it('여러 값이면 첫 값', () => {
		expect(headerOf({ ip: '', url: '', headers: { a: ['1', '2'], b: '3' } }, 'a')).toBe('1');
		expect(headerOf({ ip: '', url: '', headers: { b: '3' } }, 'b')).toBe('3');
	});

	it('VULNWATCH_PUBLIC_URL의 origin(경로·끝 슬래시 없음)', () => {
		expect(publicUrlOf(configOf({ VULNWATCH_PUBLIC_URL: 'https://vulnwatch.example.invalid/' }))).toBe('https://vulnwatch.example.invalid');
		expect(publicUrlOf(configOf({ VULNWATCH_PUBLIC_URL: 'http://localhost:3002/x' }))).toBe('http://localhost:3002');
	});
});
