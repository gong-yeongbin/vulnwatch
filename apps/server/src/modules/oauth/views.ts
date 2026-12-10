import { escapeHtml, hiddenInputs, page } from '@/common/http/html';
import type { AuthorizeRequest } from './authorization.service';
import type { DeviceGrant } from './ports/grant.store';

export const messagePage = (title: string, message: string) => page(title, `<p>${escapeHtml(message)}</p>`);

// authorize 동의 화면. DCR은 누구나 등록할 수 있어서, 어떤 클라이언트가 어디로 토큰을 받아 가는지 보여 주고 확인받는다
export function consentPage(request: AuthorizeRequest, email: string, csrf: string): string {
	const host = new URL(request.redirect_uri).host;
	const fields = hiddenInputs({
		csrf,
		client_id: request.client_id,
		redirect_uri: request.redirect_uri,
		code_challenge: request.code_challenge,
		...(request.state === undefined ? {} : { state: request.state }),
		...(request.resource === undefined ? {} : { resource: request.resource }),
	});
	return page(
		'접근 허용',
		`<p><strong>${escapeHtml(request.client_name)}</strong>이(가) ${escapeHtml(email)} 계정으로 vulnwatch 의존성 검사를 쓰려고 합니다.</p>
<dl><dt>돌아갈 주소</dt><dd>${escapeHtml(host)}</dd></dl>
<form method="post" action="/oauth/authorize">${fields}
<button type="submit" name="decision" value="approve">허용</button>
<button type="submit" name="decision" value="deny">거부</button>
</form>`,
	);
}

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
