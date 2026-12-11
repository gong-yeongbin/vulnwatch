import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { PrismaPg } from '@prisma/adapter-pg';
import { ADMIN_DATABASE_URL, TEST_DATABASE } from './database';
import { PrismaClient } from '@/generated/prisma/client';

const SERVER_DIR = join(__dirname, '..');

// 테스트 시작 전에 한 번: vulnwatch_test database가 없으면 만들고 마이그레이션을 적용한다(이미 적용됐으면 바로 끝난다)
export default async function setup(): Promise<void> {
	const admin = new PrismaClient({ adapter: new PrismaPg({ connectionString: ADMIN_DATABASE_URL }) });
	try {
		const found = await admin.$queryRaw<unknown[]>`SELECT 1 FROM pg_database WHERE datname = ${TEST_DATABASE}`;
		if (found.length === 0) await admin.$executeRawUnsafe(`CREATE DATABASE "${TEST_DATABASE}"`);
	} finally {
		await admin.$disconnect();
	}
	// prisma.config.ts는 .env(개발 database)를 읽으므로 테스트 전용 설정 파일을 쓴다
	execFileSync(join(SERVER_DIR, 'node_modules', '.bin', 'prisma'), ['migrate', 'deploy', '--config', 'prisma.test.config.ts'], { cwd: SERVER_DIR, stdio: 'pipe' });
}
