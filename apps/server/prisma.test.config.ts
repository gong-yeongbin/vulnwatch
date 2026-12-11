import { defineConfig } from 'prisma/config';
import { TEST_DATABASE_URL } from './test/database';

// 테스트 global setup(test/global-setup.ts)이 vulnwatch_test database에 마이그레이션할 때만 쓴다.
// prisma.config.ts와 달리 .env를 읽지 않는다(개발 database로 가지 않게)
export default defineConfig({
	schema: 'prisma/schema.prisma',
	migrations: {
		path: 'prisma/migrations',
	},
	datasource: {
		url: TEST_DATABASE_URL,
	},
});
