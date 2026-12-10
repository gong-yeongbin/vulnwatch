import { Controller, Get, Query, Req, Res } from '@nestjs/common';
import { writePage } from '@/common/http/html';
import { headerOf, type HttpReply, type HttpRequest } from '@/common/http/request';
import { Public } from '@/modules/auth/decorators';
import { GoogleLoginService } from './google-login.service';

@Controller('auth/google')
export class GoogleController {
	constructor(private readonly login: GoogleLoginService) {}

	// next: 로그인 뒤 돌아갈 이 서버의 동의·승인 화면 경로
	@Public()
	@Get('login')
	async start(@Query('next') next: unknown, @Res() reply: HttpReply): Promise<void> {
		const { redirectUrl, cookie } = await this.login.start(next);
		reply.header('set-cookie', cookie);
		writePage(reply, { kind: 'redirect', url: redirectUrl });
	}

	@Public()
	@Get('callback')
	async callback(@Query() query: { code?: unknown; state?: unknown }, @Req() request: HttpRequest, @Res() reply: HttpReply): Promise<void> {
		const { cookies, result } = await this.login.finish(query, headerOf(request, 'cookie'));
		reply.header('set-cookie', cookies);
		writePage(reply, result);
	}
}
