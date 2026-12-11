import { DEFAULT_NEXT, safeNextPath } from './next-path';

describe('safeNextPath', () => {
	it('이 서버의 기기 승인 화면 경로만 돌려준다', () => {
		for (const ok of ['/device', '/device?user_code=BCDF-GHJK']) expect(safeNextPath(ok)).toBe(ok);
	});

	it('다른 사이트나 다른 경로는 기본 경로로 바꾼다(open redirect 방지)', () => {
		for (const bad of [undefined, '', 'https://evil.example', '//evil.example', '/\\evil.example', '/devicex', '/oauth/authorize', '/oauth/authorize?client_id=x', '/api/check', 'device']) {
			expect(safeNextPath(bad)).toBe(DEFAULT_NEXT);
		}
	});
});
