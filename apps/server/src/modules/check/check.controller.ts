import { Body, Controller, HttpCode, Post } from '@nestjs/common';
import { RateLimit } from '@/common/http/rate-limit.guard';
import { Authenticated } from '@/modules/auth/decorators';
import { CheckService } from './check.service';
import { type CheckResponse, CheckRequestDto } from './dto/check.dto';

@Controller('api')
export class CheckController {
	constructor(private readonly checks: CheckService) {}

	// 액세스 토큰이 필요하다(단계 4). 사용자당 분당 120회
	@Authenticated()
	@RateLimit('check')
	@Post('check')
	@HttpCode(200)
	async check(@Body() body: CheckRequestDto): Promise<CheckResponse> {
		return { results: await this.checks.check(body.packages, body.runtime) };
	}
}
