import { Controller, Get } from '@nestjs/common';
import { Public } from '@/modules/auth/decorators';

@Controller('health')
export class HealthController {
	@Public()
	@Get()
	check(): { status: string } {
		return { status: 'ok' };
	}
}
