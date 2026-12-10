import { readFileSync } from 'node:fs';
import { parseEnv } from 'node:util';
import { defineConfig } from 'prisma/config';

// Prisma 7은 datasource URL을 schema.prisma에 둘 수 없어 여기서 주입한다.
// prisma.config.ts가 있으면 CLI가 .env를 자동 로드하지 않으므로 직접 읽는다.
// .env 값이 셸 값을 덮는다. 셸에 다른 프로젝트의 DATABASE_URL이 남아 있어도
// vulnwatch 마이그레이션이 그쪽으로 가지 않게 하기 위해서다. CI처럼 .env가 없으면 셸(step env) 값을 그대로 쓴다.
try {
	Object.assign(process.env, parseEnv(readFileSync('.env', 'utf8')));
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
