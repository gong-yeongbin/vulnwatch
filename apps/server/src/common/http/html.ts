import type { HttpReply } from './request';

// 서버가 그리는 로그인·기기 승인 화면(JS 없음). 넣는 값은 모두 escapeHtml을 거친다
export function escapeHtml(value: string): string {
	return value.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);
}

// 화면 응답에 붙이는 헤더. 스크립트·외부 리소스를 막고, 다른 사이트가 iframe으로 띄워 승인 버튼을 누르게 하지 못하게 한다.
// 폼은 이 서버(/device·/device/confirm)로만 보낸다(form-action 'self'). 폼 제출 뒤 다른 사이트로 리다이렉트하는 화면은 없다
export const HTML_HEADERS = {
	'content-type': 'text/html; charset=utf-8',
	'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'",
	'x-frame-options': 'DENY',
	'cache-control': 'no-store',
	'referrer-policy': 'no-referrer',
} as const;

// body는 이미 이스케이프한 HTML이다
export function page(title: string, body: string): string {
	return `<!doctype html>
<html lang="ko">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escapeHtml(title)} · vulnwatch</title>
<style>body{font-family:system-ui,sans-serif;max-width:28rem;margin:4rem auto;padding:0 1rem;line-height:1.5}input,button{font-size:1rem;padding:.5rem}dt{font-weight:600}</style></head>
<body><h1>${escapeHtml(title)}</h1>
${body}
</body>
</html>`;
}

// 화면 라우트의 결과. 컨트롤러가 writePage로 응답에 쓴다
export type PageResult = { kind: 'page'; status: number; html: string } | { kind: 'redirect'; url: string };

export function writePage(reply: HttpReply, result: PageResult): void {
	if (result.kind === 'redirect') {
		reply.header('cache-control', 'no-store').redirect(result.url, 302);
		return;
	}
	reply.status(result.status).headers(HTML_HEADERS).send(result.html);
}

// hidden input 목록
export const hiddenInputs = (fields: Record<string, string>): string =>
	Object.entries(fields)
		.map(([name, value]) => `<input type="hidden" name="${escapeHtml(name)}" value="${escapeHtml(value)}">`)
		.join('');
