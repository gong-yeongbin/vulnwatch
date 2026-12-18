import { Controller, Get, Redirect } from '@nestjs/common';
import { Public } from '@/modules/auth/decorators';

export const REPO_URL = 'https://github.com/gong-yeongbin/vulnwatch';

// 서버 주소(루트)로 들어온 사람을 레포로 보낸다. GitHub 프로필 Website 칸에 짧은 주소를 쓰기 위해서다
@Controller()
export class HomeController {
	@Public()
	@Get()
	@Redirect(REPO_URL, 302)
	home(): void {}
}
