import type { INestApplication } from '@nestjs/common';
import { PrismaService } from '@/infra/prisma/prisma.service';
import { CLI_CLIENT_ID } from '@/modules/oauth/ports/client.repository';
import { TokenService } from '@/modules/oauth/token.service';

// Google 로그인을 거치지 않고 사용자 행과 토큰을 만든다(검사 API처럼 토큰만 필요한 e2e용). google_sub는 email로 둔다
export async function signIn(app: INestApplication, email: string, now = new Date()) {
	const user = await app.get(PrismaService).users.upsert({
		where: { google_sub: `test:${email}` },
		create: { google_sub: `test:${email}`, email },
		update: {},
		select: { id: true, email: true },
	});
	const tokens = await app.get(TokenService).issue(user, CLI_CLIENT_ID, now);
	return { user, ...tokens };
}
