import 'reflect-metadata';

// vulnwatch 테스트는 vulnwatch database와 Valkey 1번만 쓴다(로컬 개발 서버는 0번).
// ??=로 두면 셸이나 CI job env의 다른 DATABASE_URL이 우선하므로 항상 덮어쓴다.
process.env.DATABASE_URL = 'postgresql://vulnwatch:1234@localhost:5433/vulnwatch';
process.env.REDIS_URL = 'redis://localhost:6380/1';
process.env.LOG_LEVEL ??= 'silent';
// 인증(단계 4). 테스트 전용 값이다(실제 Google·운영 키가 아니다)
process.env.VULNWATCH_PUBLIC_URL = 'http://localhost:3002';
process.env.VULNWATCH_KEY_ENCRYPTION_KEY = Buffer.alloc(32, 7).toString('base64');
process.env.GOOGLE_CLIENT_ID = 'test-client.apps.googleusercontent.com';
process.env.GOOGLE_CLIENT_SECRET = 'test-secret';
