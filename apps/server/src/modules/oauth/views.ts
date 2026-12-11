import { escapeHtml, hiddenInputs, page } from '@/common/http/html';
import type { DeviceGrant } from './ports/grant.store';

// 요청 시각을 한국 시간(UTC+9)으로 보인다. 저장 값은 ISO(UTC)다
const SEOUL = new Intl.DateTimeFormat('sv-SE', { timeZone: 'Asia/Seoul', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
export const formatSeoulTime = (iso: string): string => {
	const date = new Date(iso);
	return Number.isNaN(date.getTime()) ? iso : `${SEOUL.format(date)} (UTC+9)`;
};

export const messagePage = (title: string, message: string) => page(title, `<p>${escapeHtml(message)}</p>`);

// 코드 입력 화면. 링크 없이 /device로 왔거나 링크의 코드가 틀렸을 때만 보인다(vulnwatch login 명령은 코드를 출력한다)
export function userCodePage(csrf: string, error?: string): string {
	return page(
		'기기 연결',
		`<p class="muted">터미널에 표시된 코드를 입력하세요.</p>${error ? `<p class="alert" role="alert">${escapeHtml(error)}</p>` : ''}
<form method="post" action="/device">${hiddenInputs({ csrf })}
<input name="user_code" value="" placeholder="ABCD-EFGH" autocomplete="off" autocapitalize="characters" maxlength="9" required aria-label="코드">
<div class="actions"><button type="submit" class="primary">다음</button></div>
</form>`,
	);
}

// 승인 화면: 요청한 기기 정보를 보여 주고 승인받는다. 코드는 보이지 않는다(링크에 들어 있다).
// 남이 보낸 링크를 승인하는 피싱은 "직접 연 링크일 때만" 경고와 기기 정보로 막는다
export function deviceConfirmPage(userCode: string, grant: DeviceGrant, email: string, csrf: string): string {
	return page(
		'vulnwatch 연결 승인',
		`<p><strong>${escapeHtml(email)}</strong> 계정으로 vulnwatch를 연결합니다.</p>
<p class="muted">Claude Code에서 직접 연 링크일 때만 승인하세요. 아래 요청 정보가 낯설면 거부하세요.</p>
<dl><dt>기기</dt><dd>${escapeHtml(grant.user_agent || '알 수 없음')}</dd>
<dt>IP</dt><dd>${escapeHtml(grant.ip)}</dd>
<dt>요청 시각</dt><dd>${escapeHtml(formatSeoulTime(grant.created_at))}</dd></dl>
<form method="post" action="/device/confirm">${hiddenInputs({ csrf, user_code: userCode })}
<div class="actions"><button type="submit" name="decision" value="approve" class="primary">승인</button>
<button type="submit" name="decision" value="deny">거부</button></div>
</form>`,
	);
}
