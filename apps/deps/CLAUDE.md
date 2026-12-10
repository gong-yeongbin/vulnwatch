# apps/deps

JS 의존성 보안 검사 서버. Claude Code 플러그인(훅·MCP)이 부르는 원격 서버다. NestJS 11 + Fastify + Prisma/PostgreSQL + Valkey(ioredis).
계획은 루트의 `munjigi-mcp-plan.pdf`, 단계별 작업은 `docs/tasks/deps-mvp*.md`(로컬 전용).

## 백엔드와 같은 규칙

`apps/backend/CLAUDE.md`의 아래 절을 그대로 따른다. 다른 점만 이 문서에 적는다.

- 아키텍처(헥사고날 경계, `eslint.config.mjs`가 경고로 잡는다. 경고 0이 완료 기준이다).
- 하지 않는 것(`console.log` 금지, nestjs-pino `Logger`, 비밀 값·인증 헤더를 로그에 남기지 않음, `@/*` 외 별칭 금지).
- 엔드포인트의 요청·응답·오류 형식(`{ code, message }`, `validation_failed` + `details`, 커스텀 예외 클래스 없음).
- 인증: 전역 가드 deny-by-default. 모든 라우트에 `@Public()` 또는 `@Authenticated()`(`src/modules/auth/decorators.ts`).
  둘 다 없으면 403 `forbidden`. `@Authenticated`는 deps가 발급한 ES256 액세스 JWT를 검증한다(아래 "인증").
- 테스트: 유닛은 `src/**/*.spec.ts`, e2e는 `test/*.e2e-spec.ts`. 커버리지 4지표 90%(`vitest.config.mts`).
- 함정(e2e의 Fastify `ready()`, `pnpm build` 후 `node dist/main`으로 `/health` 확인, SWC 유지).

## deps에만 있는 규칙

- **fail-open.** 서버·네트워크 오류, 시간 초과, 인증 실패 때 훅은 차단하지 않고 통과시킨다. 서버가 응답을 못 해도
  사용자의 설치·편집을 막지 않는다. 판정은 서버가 정상 응답했을 때만 낸다.
- **훅 출력 필드 제한.** 훅이 Claude에 넘기는 내용은 취약점 ID·심각도·패키지·버전·수정 버전·판정만이다.
  OSV 설명문 같은 외부 텍스트는 넣지 않는다(프롬프트 인젝션 경로가 된다).
- **Valkey 키는 모두 `deps:` 접두사.** 운영에서 백엔드와 같은 Valkey를 쓸 수 있어서다. 접두사 없는 키를 만들지 않고,
  `FLUSHDB`·`FLUSHALL`을 쓰지 않는다. 지울 때는 `deps:` 접두사로 SCAN해 지운다.
- **DB는 deps 전용.** `DATABASE_URL`은 `deps` database(`deps` role)를 가리킨다. 백엔드의 `munjigi` database를 쓰지 않는다.
  테스트는 `test/setup.ts`가 `DATABASE_URL`을 deps database로, `REDIS_URL`을 Valkey 2번으로 항상 덮어쓴다
  (백엔드 테스트는 1번, 로컬 개발 서버는 0번). CI의 job env가 munjigi를 가리켜도 deps 테스트가 그쪽으로 가지 않게 하기 위해서다.
- **Prisma 생성 클라이언트는 `src/generated/prisma`.** 백엔드는 기본 출력(node_modules)을 쓰므로 같은 곳에 생성하면
  백엔드가 깨진다. 생성 파일은 git·coverage·eslint에서 제외돼 있다. import는 `@/generated/prisma/client`.
- 로컬 포트는 3002(`.env.example`). 백엔드는 3001(로컬 3010).

## 인증 (OAuth 2.1 인가 서버 겸 리소스 서버)

- deps가 직접 토큰을 낸다. 사용자 확인만 Google OIDC(`modules/google`)에 맡긴다. 프로토콜은 `modules/oauth`, 세션·사용자는 `modules/account`.
- 액세스 토큰은 ES256 JWT 1시간(`typ: at+jwt`, `iss`=`aud`=`DEPS_PUBLIC_URL`). 리프레시는 30일, DB에는 SHA-256 해시만, 매번 교체하고 재사용이면 계열 전체 폐기.
- 서명 키는 `signing_keys` 테이블. 개인 JWK는 `DEPS_KEY_ENCRYPTION_KEY`(32바이트 base64)로 AES-256-GCM 암호화. 30일마다 교체(Valkey 락), 이전 키는 2시간 JWKS에 남는다.
  `DEPS_KEY_ENCRYPTION_KEY`를 바꾸면 기존 키를 풀 수 없으니 바꾸지 않는다.
- OAuth 프로토콜 엔드포인트의 오류는 RFC 형식 `{ error, error_description }`(`oauth-error.ts`). 다른 API는 `{ code, message }` 그대로.
- 브라우저 화면(동의·기기 승인·로그인 실패)은 서버가 그리는 HTML이다(`views.ts`, JS 없음, CSRF 토큰, 출력은 모두 `escapeHtml`).
- CLI 클라이언트 `munjigi-cli`(device_code·refresh_token)는 마이그레이션이 넣는다. MCP 클라이언트는 DCR(`/oauth/register`)로 등록한다.
- Google 클라이언트는 deps 전용이다. 콘솔에 `<DEPS_PUBLIC_URL>/auth/google/callback`을 승인된 redirect URI로 등록한다.
- 테스트: 서비스 유닛은 `test/fakes.ts`의 메모리 저장소, Google은 `test/google.ts`(테스트 RSA 키 + msw), e2e 로그인 우회는 `test/auth.ts`의 `signIn`.
  `oauth.integration.spec.ts`는 로컬 deps database의 `signing_keys`를 비운다(서버가 다음 기동 때 새로 만든다).

## 로컬 DB

- `docker/postgres-init/01-deps.sql`이 `deps` role·database를 만든다. postgres 이미지는 이 스크립트를
  **새 볼륨에서만** 실행한다.
- deps를 추가하기 전부터 쓰던 볼륨이면 `pnpm docker:down`(볼륨 삭제) 후 `pnpm docker:up` 한 번이 필요하다.
  **munjigi 로컬 데이터도 지워진다.** 그 뒤 `pnpm db:deploy && pnpm db:seed`로 다시 채운다.
  루트 `pnpm dev`는 종료할 때 `docker:down`을 부르므로 매번 새 볼륨으로 시작한다.
- `apps/deps/.env`를 `.env.example`에서 만든다. `prisma.config.ts`는 `.env` 값으로 셸 값을 덮는다(백엔드와 다르다).
  셸에 백엔드용 `DATABASE_URL`(munjigi)이 남아 있어도 deps 마이그레이션이 munjigi로 가지 않게 하기 위해서다.
  `.env`가 없으면 셸 값을 쓴다(CI는 step env로 deps database를 준다).
- 스크립트: `pnpm --filter deps run migrate`(마이그레이션 파일만 생성), `deploy`, `generate`. 루트 `pnpm db:*`가 백엔드 다음에 deps를 돌린다.
- `migrate`(migrate dev)는 shadow database를 만들어야 하는데 `deps` role에 CREATEDB가 없어 P3014로 실패한다.
  첫 마이그레이션은 `prisma migrate diff --from-empty --to-schema prisma/schema.prisma --script`로 만들었다.
- OSV 전체 적재는 서버가 하지 않는다. 처음 한 번 `pnpm --filter deps build && pnpm --filter deps import-osv`.
  그 뒤 서버가 매일 04:00(Asia/Seoul)에 OSV 변경분과 EPSS를 받는다(Valkey 락 `deps:lock:collect`).
- `src/modules/collect/adapters/*.spec.ts` 중 통합 테스트는 로컬 deps database의 vulnerabilities·epss를 비우고 쓴다.
  `pnpm test` 뒤에는 실데이터가 fixture로 바뀌어 있다.
