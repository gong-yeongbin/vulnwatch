import { defineConfig } from 'prisma/config';

// Prisma 7은 datasource URL을 schema.prisma에 둘 수 없어 여기서 주입한다.
// prisma.config.ts가 있으면 CLI가 .env를 자동 로드하지 않으므로 직접 읽는다.
// loadEnvFile은 셸에 이미 있는 변수를 덮지 않는다. 셸에 백엔드용 DATABASE_URL(munjigi)이 있으면 deps 마이그레이션이
// munjigi로 간다. 그럴 땐 DATABASE_URL을 deps database로 지정해 실행한다(CI는 step env로 준다).
try {
	process.loadEnvFile();
} catch {
	// .env가 없으면 셸 환경 변수의 DATABASE_URL을 그대로 쓴다
}

export default defineConfig({
	schema: 'prisma/schema.prisma',
	migrations: {
		path: 'prisma/migrations',
	},
	datasource: {
		url: process.env.DATABASE_URL,
	},
});
