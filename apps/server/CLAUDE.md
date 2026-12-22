# apps/server

JS 의존성 보안 검사 서버. Claude Code 플러그인(훅)의 `vulnwatch` CLI가 부르는 원격 서버다. NestJS 12 + Fastify + Prisma/PostgreSQL + Valkey(ioredis).
계획은 루트의 `munjigi-mcp-plan.pdf`(munjigi 레포에서 옮겨 온 문서라 옛 이름 deps를 쓴다), 단계별 작업은 `docs/tasks/deps-mvp*.md`(로컬 전용).

## 아키텍처

전체 헥사고날, 전 모듈 동일.

- service·scheduler·guard는 `ports/` 인터페이스만 주입받는다.
- `@prisma/client`·생성 클라이언트 런타임 import, `ioredis`, `@/infra/**`는 `adapters/`와 `infra/`에서만. 타입은 `import type`.
- `domain/`은 순수 함수만. `@nestjs/*`도 import하지 않는다. 시각은 `now: Date` 인자.
- 도메인 클래스·매퍼를 만들지 않는다. Prisma 생성 타입을 그대로 쓴다.

`eslint.config.mjs`가 이 경계를 경고로 잡는다. 경고가 나면 코드를 옮기지, 규칙을 완화하지 않는다. 경고 0이 완료 기준이다.

## 하지 않는 것

- Express 전용 API. 어댑터는 Fastify다.
- `console.log`. nestjs-pino `Logger`를 주입받는다.
- 비밀 값·토큰·인증 헤더를 로그에 남기는 것.
- `@/*` 외의 경로 별칭.

## 엔드포인트

- 전역 가드 deny-by-default. 모든 라우트에 `@Public()` 또는 `@Authenticated()`(`src/modules/auth/decorators.ts`).
  둘 다 없으면 403 `forbidden`. `/health`도 `@Public()`이 필요하다. `@Authenticated`는 vulnwatch가 발급한 ES256 액세스 JWT를 검증한다(아래 "인증").
- 전역 `ValidationPipe({ whitelist: true, transform: true, forbidNonWhitelisted: true })`. DTO는 class-validator, 필드 이름은 snake_case.
- 오류는 `{ code, message }`. code는 snake_case 기계용, message는 한국어 사람용. 검증 실패는
  `{ code: 'validation_failed', message, details: [{ field, message }] }`.
  커스텀 예외 클래스를 만들지 않는다. Nest 내장 예외에 객체를 넘긴다(`throw new NotFoundException({ code, message })`).
  상태 코드: 400 `validation_failed`, 401 `unauthenticated`, 403 `forbidden`, 429 `rate_limited`.
- 컨트롤러는 DTO 받기 → service 한 번 호출 → 반환. 분기·조회를 두지 않는다.
- 엔드포인트를 추가·변경하면 같은 커밋에 `http/<prefix>.http`(IntelliJ HTTP Client 형식)도 고친다.
  요청마다 `### 한국어 한 줄` 제목, 호스트는 `{{baseUrl}}`. 비밀 값은 `http/http-client.private.env.json`(git 제외)에 둔다.

## 테스트

- 유닛은 `src/**/*.spec.ts`, e2e는 `test/*.e2e-spec.ts`(`pnpm --filter vulnwatch-server test:e2e`). 커버리지 4지표 90%(`vitest.config.mts`).
- 컨트롤러 유닛은 service를 fake로 두고 상태 코드·응답 형식만 본다.
- e2e에 `@Public`·`@Authenticated` 없는 라우트가 403인 케이스를 둔다.

## 함정

- e2e에서 `await app.getHttpAdapter().getInstance().ready()`를 호출해야 Fastify 라우트가 뜬다. 안 하면 404. `test/health.e2e-spec.ts`를 따른다.
- tsc는 `paths`를 산출물에 반영하지 않는다(`tsc-alias`가 바꾼다). import 구조를 바꿨으면 `pnpm build` 후
  `node dist/main`을 직접 실행해 `/health`가 뜨는지 본다. 테스트는 통과해도 런타임에서 죽는다.
- Vitest의 `unplugin-swc`를 esbuild로 바꾸면 데코레이터 메타데이터가 사라져 DI가 깨진다.

## 제품 규칙

- **fail-open.** 서버·네트워크 오류, 시간 초과, 인증 실패 때 훅은 차단하지 않고 통과시킨다. 서버가 응답을 못 해도
  사용자의 설치·편집을 막지 않는다. 판정은 서버가 정상 응답했을 때만 낸다.
- **훅 출력 필드 제한.** 훅이 Claude에 넘기는 내용은 취약점 ID·심각도·known_exploited·패키지·버전·수정 버전·판정·source(런타임 결과의 Node.js 버전 출처)만이다.
  OSV 설명문 같은 외부 텍스트는 넣지 않는다(프롬프트 인젝션 경로가 된다).
- **Valkey 키는 모두 `vulnwatch:` 접두사.** 운영에서 다른 서비스와 같은 Valkey를 쓸 수 있어서다. 접두사 없는 키를 만들지 않고,
  `FLUSHDB`·`FLUSHALL`을 쓰지 않는다. 지울 때는 `vulnwatch:` 접두사로 SCAN해 지운다.
- **DB는 vulnwatch 전용.** `DATABASE_URL`은 `vulnwatch` database를 가리킨다(로컬·CI는 `postgres` 슈퍼유저로 접속).
  테스트는 `test/setup.ts`가 `DATABASE_URL`을 테스트 전용 `vulnwatch_test` database로, `REDIS_URL`을 Valkey 1번으로 항상 덮어쓴다
  (로컬 개발 서버는 `vulnwatch` database와 0번). `test/global-setup.ts`가 테스트 시작 때 `vulnwatch_test`가 없으면 만들고
  `prisma.test.config.ts`(.env를 읽지 않는다)로 마이그레이션한다. 셸이나 CI job env에 다른 값이 있어도 테스트가 그쪽으로 가지 않게 하고,
  `pnpm test`가 개발 데이터(OSV 적재·서명 키·사용자)를 건드리지 않게 하기 위해서다.
- **Prisma 생성 클라이언트는 `src/generated/prisma`.** 생성 파일은 git·coverage·eslint에서 제외돼 있다. import는 `@/generated/prisma/client`.
- 로컬 포트는 3002(`.env.example`).

## 인증 (OAuth 2.1 인가 서버 겸 리소스 서버)

- vulnwatch가 직접 토큰을 낸다. 사용자 확인만 Google OIDC(`modules/google`)에 맡긴다. 프로토콜은 `modules/oauth`, 세션·사용자는 `modules/account`.
- 로그인은 CLI의 Device Flow 하나다. MCP 서버와 MCP용 브라우저 OAuth(인가 코드 + PKCE, DCR, 동의 화면, 보호 리소스 메타데이터)는 두지 않는다(2026-12-11 결정).
  401의 `WWW-Authenticate`는 `Bearer`(잘못된 토큰이면 `Bearer error="invalid_token"`).
- 액세스 토큰은 ES256 JWT 1시간(`typ: at+jwt`, `iss`=`aud`=`PUBLIC_URL`). 리프레시는 30일, DB에는 SHA-256 해시만, 매번 교체하고 재사용이면 계열 전체 폐기.
  발급 때 그 사용자의 만료 행(`expires_at <= now`)만 지운다. 만료 전 used·revoked 행은 재사용 탐지 때문에 지우지 않는다.
- 서명 키는 `signing_keys` 테이블. 개인 JWK는 `ENCRYPTION_KEY`(32바이트 base64)로 AES-256-GCM 암호화. 30일마다 교체(Valkey 락), 이전 키는 2시간 JWKS에 남는다.
  `ENCRYPTION_KEY`를 바꾸면 기존 키를 풀 수 없으니 바꾸지 않는다.
- OAuth 프로토콜 엔드포인트의 오류는 RFC 형식 `{ error, error_description }`(`oauth-error.ts`). 다른 API는 `{ code, message }` 그대로.
- 브라우저 화면(기기 승인·로그인 실패)은 서버가 그리는 HTML이다(`views.ts`, JS 없음, CSRF 토큰, 출력은 모두 `escapeHtml`).
- OAuth 클라이언트는 마이그레이션이 넣는 CLI 클라이언트 `vulnwatch-cli`(device_code·refresh_token) 하나다.
- Google 클라이언트는 vulnwatch 전용이다. 콘솔에 `<PUBLIC_URL>/auth/google/callback`을 승인된 redirect URI로 등록한다.
- 테스트: 서비스 유닛은 `test/fakes.ts`의 메모리 저장소, Google은 `test/google.ts`(테스트 RSA 키 + msw), e2e 로그인 우회는 `test/auth.ts`의 `signIn`.
  `oauth.integration.spec.ts`는 `vulnwatch_test`의 `signing_keys`를 비운다.

## 로컬 DB

- 루트 `pnpm docker:up`이 postgres 17(호스트 포트 5433)과 Valkey 9.1(호스트 포트 6380)을 띄운다. munjigi 레포의 compose(5432·6379)와 동시에 띄울 수 있게 포트를 나눴다.
- compose의 `POSTGRES_DB`가 `vulnwatch` database를 만든다. postgres 이미지는 이 값을 **새 볼륨에서만** 적용한다.
  바꿨으면 `pnpm docker:down`(볼륨 삭제) 후 `pnpm docker:up`.
- `apps/server/.env`를 `.env.example`에서 만든다. `prisma.config.ts`는 `.env` 값으로 셸 값을 덮는다.
  셸에 다른 프로젝트의 `DATABASE_URL`이 남아 있어도 마이그레이션이 그쪽으로 가지 않게 하기 위해서다.
  `.env`가 없으면 셸 값을 쓴다(CI는 step env로 vulnwatch database를 준다).
- 스크립트: `pnpm --filter vulnwatch-server run migrate`(마이그레이션 파일만 생성), `deploy`, `generate`. 루트 `pnpm db:deploy`·`db:generate`가 같은 것을 부른다.
- OSV 전체 적재는 서버가 하지 않는다. 처음 한 번 `pnpm --filter vulnwatch-server build && pnpm --filter vulnwatch-server import-osv`.
  그 뒤 서버가 매일 04:00(Asia/Seoul)에 OSV 변경분을 받고, 같은 락 안에서 이어 CISA KEV 피드 전체를 받아 `known_exploited_cves`에 추가·삭제만 반영한다(Valkey 락 `vulnwatch:lock:collect`, 단계마다 따로 실패, 기존의 90% 미만이거나 비었으면 거부).
  이어서 Node.js 단계가 nodejs/security-wg `vuln/core/index.json`과 nodejs/Release `schedule.json`을 받아 `node_core_vulnerabilities`·`node_release_schedule`을
  한 트랜잭션으로 전체 교체한다(형식이 틀린 항목만 건너뛰고, 남은 항목이 비었거나 기존의 90% 미만이면 두 테이블 모두 그대로).
  `known_exploited_cves`는 `aliases.alias`로 잇고 FK가 없다(npm 밖 CVE가 대부분이고, OSV 레코드를 다시 넣어도 표시가 남게).
- EPSS 점수는 쓰지 않는다(2026-12-11 결정). 검사 결과 순서는 악성 → known_exploited 취약 → 나머지 취약 → Node.js 지원 종료(EOL)이고, 각각 GHSA 심각도 순(`check/domain/finding.ts`). Node.js 런타임 취약은 npm 취약과 같은 묶음에 섞인다.
  `known_exploited`는 취약점 id나 별칭(Node.js는 CVE 중 하나)이 CISA KEV에 있으면 true, 악성·EOL은 항상 false다.
- npm registry는 조회하지 않는다(2026-12-11 결정). 검사는 OSV·CISA KEV·Node.js 보안 데이터(DB)만 본다. 판정은 악성·취약과, 요청의 `runtime`(Node.js 버전)에 대한 런타임 취약(`runtime-vulnerable`)·런타임 EOL(`runtime-eol`, 결과에 `source`)이고,
  "존재하지 않음"·"의심"(registry·다운로드 API)은 뺐다. registry 조회가 검사 시간 대부분을 차지했고(lock 전체 수 초~십수 초, 다운로드 API 429), 부가 판정이라서다.
- 악성 신고(MAL-)도 OSV의 범위·버전 목록을 그대로 적재한다(2026-12-11 결정). 특정 버전만 감염된 정상 패키지(chalk·debug 등 2025-09 공급망 공격)를
  전체 악성으로 보면 정상 버전 설치까지 막기 때문이다. 범위·버전이 하나도 없는 신고만 패키지 전체로 본다(`collect/domain/osv-record.ts`).
  버전이 없거나 범위인 요청은 모든 버전을 덮는 신고(`introduced: 0`, 끝 없음)만 악성으로 본다(`check/domain/check-package.ts`).
  이 규칙을 바꾸면 기존 적재 데이터에는 `import-osv`를 다시 돌려야 반영된다.
- 통합·e2e 테스트는 `vulnwatch_test` database의 테이블(vulnerabilities 등)을 비우고 쓴다. 개발 database(`vulnwatch`)의 적재 데이터는 그대로다.
