// HomeController가 루트를 레포로 302 보내는지 라우트 메타데이터로 검증하는 유닛 테스트
import { REDIRECT_METADATA } from '@nestjs/common/constants';
import { HomeController, REPO_URL } from './home.controller';

describe('HomeController', () => {
	it('레포 URL로 302 리디렉션한다', () => {
		const controller = new HomeController();

		expect(controller.home()).toBeUndefined();
		const handler: unknown = Object.getOwnPropertyDescriptor(HomeController.prototype, 'home')?.value;
		expect(Reflect.getMetadata(REDIRECT_METADATA, handler as object)).toEqual({ url: REPO_URL, statusCode: 302 });
	});
});
