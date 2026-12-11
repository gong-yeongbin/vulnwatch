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

// 화면 공통 스타일(인라인만 허용된다. CSP style-src 'unsafe-inline', 외부 글꼴·이미지 없음). 시스템 다크 모드를 따른다
const STYLE = `:root{--bg:#f4f6f9;--card:#fff;--text:#111827;--muted:#6b7280;--line:#e5e7eb;--panel:#f9fafb;--accent:#0891b2;--accent-hover:#0e7490;--danger:#b91c1c}
@media (prefers-color-scheme:dark){:root{--bg:#0b0e14;--card:#151a23;--text:#e5e7eb;--muted:#9ca3af;--line:#262d3a;--panel:#10141c;--accent:#22d3ee;--accent-hover:#67e8f9;--danger:#f87171}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:1.5rem;background:var(--bg);color:var(--text);font:16px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif}
main{width:100%;max-width:26rem;background:var(--card);border:1px solid var(--line);border-radius:16px;padding:2rem;box-shadow:0 10px 30px rgba(0,0,0,.06)}
.brand{display:flex;align-items:center;gap:.5rem;font-weight:700;letter-spacing:.01em;color:var(--muted);font-size:.9rem;margin-bottom:1.25rem}
.brand span{font-size:1.1rem}
h1{font-size:1.35rem;line-height:1.3;margin:0 0 .75rem}
p{margin:0 0 1rem;color:var(--text)}
main>p:last-child{margin-bottom:0}
.muted{color:var(--muted);font-size:.875rem}
.alert{color:var(--danger);font-weight:600}
dl{display:grid;grid-template-columns:auto 1fr;gap:.4rem 1rem;margin:0 0 1.5rem;padding:1rem;background:var(--panel);border:1px solid var(--line);border-radius:12px;font-size:.875rem}
dt{color:var(--muted)}
dd{margin:0;overflow-wrap:anywhere;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.8rem}
form{margin:0}
.actions{display:flex;flex-direction:column;gap:.5rem}
button{width:100%;font:inherit;font-weight:600;padding:.75rem 1rem;border-radius:10px;border:1px solid var(--line);background:transparent;color:var(--text);cursor:pointer}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
button.primary:hover{background:var(--accent-hover);border-color:var(--accent-hover)}
@media (prefers-color-scheme:dark){button.primary{color:#0b0e14}}
input[name=user_code]{width:100%;font:600 1.4rem ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.2em;text-align:center;text-transform:uppercase;padding:.75rem;margin:0 0 1rem;border:1px solid var(--line);border-radius:10px;background:var(--panel);color:var(--text)}
input[name=user_code]::placeholder{color:var(--muted);opacity:.45}`;

// body는 이미 이스케이프한 HTML이다
export function page(title: string, body: string): string {
	return `<!doctype html>
<html lang="ko">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="light dark"><title>${escapeHtml(title)} · vulnwatch</title>
<style>${STYLE}</style></head>
<body><main>
<div class="brand"><span>🛡️</span>vulnwatch</div>
<h1>${escapeHtml(title)}</h1>
${body}
</main></body>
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
