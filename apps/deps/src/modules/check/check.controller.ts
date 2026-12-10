import { Body, Controller, HttpCode, Post, UseGuards } from '@nestjs/common';
import { RateLimitGuard } from '@/common/http/rate-limit.guard';
import { Public } from '@/modules/auth/decorators';
import { CheckService } from './check.service';
import { type CheckResponse, CheckRequestDto } from './dto/check.dto';

@Controller('api')
export class CheckController {
	constructor(private readonly checks: CheckService) {}

	// 인증 없이 부른다(토큰은 단계 4). IP별 호출 제한이 있다
	@Public()
	@UseGuards(RateLimitGuard)
	@Post('check')
	@HttpCode(200)
	async check(@Body() body: CheckRequestDto): Promise<CheckResponse> {
		return { results: await this.checks.check(body.packages) };
	}
}
