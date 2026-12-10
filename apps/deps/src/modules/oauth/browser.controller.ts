import { Body, Controller, Get, Post, Query, Req, Res } from '@nestjs/common';
import { writePage } from '@/common/http/html';
import type { HttpReply, HttpRequest } from '@/common/http/request';
import { Public } from '@/modules/auth/decorators';
import type { AuthorizeParams } from './authorization.service';
import { BrowserFlowService } from './browser-flow.service';

// 사람이 보는 화면. 로그인은 브라우저 세션 쿠키로 확인하므로(액세스 토큰이 아니다) 라우트는 @Public이다
@Controller()
export class BrowserController {
	constructor(private readonly flow: BrowserFlowService) {}

	@Public()
	@Get('oauth/authorize')
	async authorize(@Query() query: AuthorizeParams, @Req() request: HttpRequest, @Res() reply: HttpReply): Promise<void> {
		writePage(reply, await this.flow.authorizePage(query, request));
	}

	@Public()
	@Post('oauth/authorize')
	async authorizeSubmit(@Body() body: unknown, @Req() request: HttpRequest, @Res() reply: HttpReply): Promise<void> {
		writePage(reply, await this.flow.authorizeSubmit(body, request));
	}

	@Public()
	@Get('device')
	async device(@Query('user_code') userCode: string | undefined, @Req() request: HttpRequest, @Res() reply: HttpReply): Promise<void> {
		writePage(reply, await this.flow.devicePage(userCode, request));
	}

	@Public()
	@Post('device')
	async deviceLookup(@Body() body: unknown, @Req() request: HttpRequest, @Res() reply: HttpReply): Promise<void> {
		writePage(reply, await this.flow.deviceLookup(body, request));
	}

	@Public()
	@Post('device/confirm')
	async deviceConfirm(@Body() body: unknown, @Req() request: HttpRequest, @Res() reply: HttpReply): Promise<void> {
		writePage(reply, await this.flow.deviceConfirm(body, request));
	}
}
