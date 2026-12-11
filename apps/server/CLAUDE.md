# apps/server

JS 의존성 보안 검사 서버. Claude Code 플러그인(훅·MCP)과 `vulnwatch` CLI가 부르는 원격 서버다. NestJS 11 + Fastify + Prisma/PostgreSQL + Valkey(ioredis).
계획은 루트의 `munjigi-mcp-plan.pdf`(munjigi 레포에서 옮겨 온 문서라 옛 이름 deps를 쓴다), 단계별 작업은 `docs/tasks/deps-mvp*.md`(로컬 전용).

## 아키텍처

전체 헥사고날, 전 모듈 동일.

- service·scheduler·guard는 `ports/` 인터페이스만 주입받는다.
- `@prisma/client`·생성 클라이언트 런타임 import, `ioredis`, `@/infra/**`는 `adapters/`와 `infra/`에서만. 타입은 `import type`.
- `domain/`은 순수 함수만. `@nestjs/*`도 import하지 않는다. 시각은 `now: Date` 인자.
- 도메인 클래스·매퍼를 만들지 않는다. Prisma 생성 타입을 그대로 쓴다.
- 예외: MCP 모듈(`modules/mcp`)은 다른 모듈의 서비스를 재사용하는 어댑터 층이라 `CheckService`를 직접 주입받는다. 검사 API와 판정이 같아야 하므로 판정 로직을 MCP 쪽에 중복해 두지 않는다.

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
- **훅 출력 필드 제한.** 훅이 Claude에 넘기는 내용은 취약점 ID·심각도·패키지·버전·수정 버전·판정만이다.
  OSV 설명문 같은 외부 텍스트는 넣지 않는다(프롬프트 인젝션 경로가 된다).
- **Valkey 키는 모두 `vulnwatch:` 접두사.** 운영에서 다른 서비스와 같은 Valkey를 쓸 수 있어서다. 접두사 없는 키를 만들지 않고,
  `FLUSHDB`·`FLUSHALL`을 쓰지 않는다. 지울 때는 `vulnwatch:` 접두사로 SCAN해 지운다.
- **DB는 vulnwatch 전용.** `DATABASE_URL`은 `vulnwatch` database를 가리킨다(로컬·CI는 `postgres` 슈퍼유저로 접속).
  테스트는 `test/setup.ts`가 `DATABASE_URL`을 vulnwatch database로, `REDIS_URL`을 Valkey 1번으로 항상 덮어쓴다
  (로컬 개발 서버는 0번). 셸이나 CI job env에 다른 값이 있어도 테스트가 그쪽으로 가지 않게 하기 위해서다.
- **Prisma 생성 클라이언트는 `src/generated/prisma`.** 생성 파일은 git·coverage·eslint에서 제외돼 있다. import는 `@/generated/prisma/client`.
- 로컬 포트는 3002(`.env.example`).

### MCP (`/mcp`, `modules/mcp`)

- 원격 MCP 서버. 공식 SDK의 Streamable HTTP stateless 모드(세션 ID 없음, 요청마다 서버·transport 생성). POST만 받고 GET·DELETE는 인증 뒤 405 `method_not_allowed`.
  `@Authenticated()`, 호출 제한 `mcp`(사용자당 60초 120회, `check`와 카운터 분리).
- 도구 입력 스키마는 느슨하게 두고 상한·형식은 핸들러 안에서 검사한다. 위반은 JSON-RPC 오류가 아니라 도구 오류(`isError: true`, 한국어 한 줄).
- 모든 도구의 `content`는 text 한 항목(안내 문구 또는 `structuredContent`의 JSON 문자열)이고 `structuredContent`는 고정 필드다.
  - `check_packages`: `{ results, message }`. `results`는 검사 API와 같은 `Finding` 목록·순서, 비면 `message: "문제 없음"`, 아니면 null.
  - `get_vulnerability`: 찾으면 `{ found: true, id, aliases, malicious, severity, affected, description }`, 없거나 철회면 `{ found: false, message: "찾을 수 없음" }`(도구 오류 아님).
  - `suggest_fix`: `{ status, package, current, suggested, major_change, vulnerabilities, message }`. status·message는 `remove` "제거 권장", `already_safe` "이미 안전함",
    `no_safe_version` "안전한 버전 없음", `upgrade` `"<suggested>로 올리세요"`(메이저가 바뀌면 끝에 `" (메이저 변경)"`).
- **MCP 설명은 반드시 외부 데이터로 감싼다.** OSV summary·details는 `domain/external-text.ts`로 제어·방향 제어 문자를 지우고 `<`·`>`를 이스케이프해 2000 코드 포인트로 자른 뒤
  안내 한 줄 + `<external-data source="OSV">…</external-data>`로만 낸다. `check_packages`·`suggest_fix`에는 설명을 넣지 않는다.
- `suggest_fix`는 악성을 registry보다 먼저 본다. advisory에 악성이 하나라도 있으면 registry를 조회하지 않고 `remove`. 그다음 registry 장애·없는 패키지는 도구 오류.
- 도구 호출 로그는 한 줄에 사용자 ID·도구 이름·입력 개수·걸린 시간(ms)·결과 건수만 남긴다. 패키지 이름·버전·취약점 ID 원문과 토큰은 남기지 않는다.

## 인증 (OAuth 2.1 인가 서버 겸 리소스 서버)

- vulnwatch가 직접 토큰을 낸다. 사용자 확인만 Google OIDC(`modules/google`)에 맡긴다. 프로토콜은 `modules/oauth`, 세션·사용자는 `modules/account`.
- 액세스 토큰은 ES256 JWT 1시간(`typ: at+jwt`, `iss`=`aud`=`VULNWATCH_PUBLIC_URL`). 리프레시는 30일, DB에는 SHA-256 해시만, 매번 교체하고 재사용이면 계열 전체 폐기.
- 서명 키는 `signing_keys` 테이블. 개인 JWK는 `VULNWATCH_KEY_ENCRYPTION_KEY`(32바이트 base64)로 AES-256-GCM 암호화. 30일마다 교체(Valkey 락), 이전 키는 2시간 JWKS에 남는다.
  `VULNWATCH_KEY_ENCRYPTION_KEY`를 바꾸면 기존 키를 풀 수 없으니 바꾸지 않는다.
- OAuth 프로토콜 엔드포인트의 오류는 RFC 형식 `{ error, error_description }`(`oauth-error.ts`). 다른 API는 `{ code, message }` 그대로.
- 브라우저 화면(동의·기기 승인·로그인 실패)은 서버가 그리는 HTML이다(`views.ts`, JS 없음, CSRF 토큰, 출력은 모두 `escapeHtml`).
- CLI 클라이언트 `vulnwatch-cli`(device_code·refresh_token)는 마이그레이션이 넣는다. MCP 클라이언트는 DCR(`/oauth/register`)로 등록한다.
- Google 클라이언트는 vulnwatch 전용이다. 콘솔에 `<VULNWATCH_PUBLIC_URL>/auth/google/callback`을 승인된 redirect URI로 등록한다.
- 테스트: 서비스 유닛은 `test/fakes.ts`의 메모리 저장소, Google은 `test/google.ts`(테스트 RSA 키 + msw), e2e 로그인 우회는 `test/auth.ts`의 `signIn`.
  `oauth.integration.spec.ts`는 로컬 vulnwatch database의 `signing_keys`를 비운다(서버가 다음 기동 때 새로 만든다).

## 로컬 DB

- 루트 `pnpm docker:up`이 postgres 17(호스트 포트 5433)과 Valkey 9.1(호스트 포트 6380)을 띄운다. munjigi 레포의 compose(5432·6379)와 동시에 띄울 수 있게 포트를 나눴다.
- compose의 `POSTGRES_DB`가 `vulnwatch` database를 만든다. postgres 이미지는 이 값을 **새 볼륨에서만** 적용한다.
  바꿨으면 `pnpm docker:down`(볼륨 삭제) 후 `pnpm docker:up`.
- `apps/server/.env`를 `.env.example`에서 만든다. `prisma.config.ts`는 `.env` 값으로 셸 값을 덮는다.
  셸에 다른 프로젝트의 `DATABASE_URL`이 남아 있어도 마이그레이션이 그쪽으로 가지 않게 하기 위해서다.
  `.env`가 없으면 셸 값을 쓴다(CI는 step env로 vulnwatch database를 준다).
- 스크립트: `pnpm --filter vulnwatch-server run migrate`(마이그레이션 파일만 생성), `deploy`, `generate`. 루트 `pnpm db:deploy`·`db:generate`가 같은 것을 부른다.
- OSV 전체 적재는 서버가 하지 않는다. 처음 한 번 `pnpm --filter vulnwatch-server build && pnpm --filter vulnwatch-server import-osv`.
  그 뒤 서버가 매일 04:00(Asia/Seoul)에 OSV 변경분을 받는다(Valkey 락 `vulnwatch:lock:collect`).
- EPSS 점수는 쓰지 않는다(2026-12-11 결정). 검사 결과 순서는 악성 → 존재하지 않음 → 의심 → 취약이고, 취약끼리는 GHSA 심각도 순(`check/domain/finding.ts`).
- `src/modules/collect/adapters/*.spec.ts` 중 통합 테스트는 로컬 vulnwatch database의 vulnerabilities를 비우고 쓴다.
  `pnpm test` 뒤에는 실데이터가 fixture로 바뀌어 있다.
