const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);
const MAX_LENGTH = 2000;

// DCR로 등록할 수 있는 redirect_uri. https이거나 이 기기(localhost) http만, fragment는 안 된다(RFC 6749 3.1.2)
export function isAllowedRedirectUri(value: string): boolean {
	if (value.length > MAX_LENGTH) return false;
	let url: URL;
	try {
		url = new URL(value);
	} catch {
		return false;
	}
	if (url.hash !== '' || value.includes('#')) return false;
	// 주소에 계정 정보를 넣은 것은 받지 않는다(화면에 보이는 호스트와 실제 목적지가 달라 보일 수 있다)
	if (url.username !== '' || url.password !== '') return false;
	if (url.protocol === 'https:') return true;
	return url.protocol === 'http:' && LOOPBACK.has(url.hostname);
}

// authorize의 redirect_uri는 등록한 값과 글자 그대로 같아야 한다(앞부분 일치·정규화 일치 거부, 계획서 6-1)
export const matchesRegistered = (value: string, registered: readonly string[]): boolean => registered.includes(value);
