import { escapeHtml, hiddenInputs, page } from '@/common/http/html';
import type { DeviceGrant } from './ports/grant.store';

export const messagePage = (title: string, message: string) => page(title, `<p>${escapeHtml(message)}</p>`);

// 기기 승인 1단계: 터미널에 나온 코드를 입력한다
export function userCodePage(csrf: string, prefill: string, error?: string): string {
	return page(
		'기기 연결',
		`<p>터미널에 표시된 코드를 입력하세요.</p>${error ? `<p role="alert">${escapeHtml(error)}</p>` : ''}
<form method="post" action="/device">${hiddenInputs({ csrf })}
<input name="user_code" value="${escapeHtml(prefill)}" autocomplete="off" autocapitalize="characters" maxlength="9" required>
<button type="submit">다음</button>
</form>`,
	);
}

// 기기 승인 2단계: 요청한 기기 정보를 보여 주고 승인받는다
export function deviceConfirmPage(userCode: string, grant: DeviceGrant, email: string, csrf: string): string {
	return page(
		'기기 연결 승인',
		`<p>아래 기기가 ${escapeHtml(email)} 계정으로 로그인하려고 합니다. 직접 실행한 것이 맞을 때만 승인하세요.</p>
<dl><dt>코드</dt><dd>${escapeHtml(`${userCode.slice(0, 4)}-${userCode.slice(4)}`)}</dd>
<dt>기기(User-Agent)</dt><dd>${escapeHtml(grant.user_agent || '알 수 없음')}</dd>
<dt>IP</dt><dd>${escapeHtml(grant.ip)}</dd>
<dt>요청 시각</dt><dd>${escapeHtml(grant.created_at)}</dd></dl>
<form method="post" action="/device/confirm">${hiddenInputs({ csrf, user_code: userCode })}
<button type="submit" name="decision" value="approve">승인</button>
<button type="submit" name="decision" value="deny">거부</button>
</form>`,
	);
}
