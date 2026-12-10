import 'reflect-metadata';

// deps 테스트는 deps database와 Valkey 2번만 쓴다(백엔드 테스트는 munjigi database와 Valkey 1번).
// 백엔드처럼 ??=로 두면 CI의 job 전체 DATABASE_URL(munjigi)이 우선하므로 항상 덮어쓴다.
process.env.DATABASE_URL = 'postgresql://deps:1234@localhost:5432/deps';
process.env.REDIS_URL = 'redis://localhost:6379/2';
process.env.LOG_LEVEL ??= 'silent';
// 인증(단계 4). 테스트 전용 값이다(실제 Google·운영 키가 아니다)
process.env.DEPS_PUBLIC_URL = 'http://localhost:3002';
process.env.DEPS_KEY_ENCRYPTION_KEY = Buffer.alloc(32, 7).toString('base64');
process.env.GOOGLE_CLIENT_ID = 'test-client.apps.googleusercontent.com';
process.env.GOOGLE_CLIENT_SECRET = 'test-secret';
