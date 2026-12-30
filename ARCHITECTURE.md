# 아키텍처

vulnwatch가 어떻게 이어져 있고 왜 이렇게 만들었는지 적는다. 파일·함수 목록은 적지 않는다(코드가 더 정확하다).
규칙과 세부 동작은 `apps/server/CLAUDE.md`, `apps/cli/README.md`가 기준이다.

## 한눈에

```
Claude Code ──훅(stdin JSON)──▶ vulnwatch CLI ──HTTPS──▶ 서버 ──▶ Postgres (OSV·CISA KEV·Node.js 보안 데이터·사용자·서명 키)
 (플러그인)     apps/plugin       apps/cli (번들)          apps/server └▶ Valkey (락·일회용 코드)
                                                              ▲
          매일 04:00 KST  OSV 변경분 → CISA KEV → Node.js 수집 ┘
```

| 구성 | 역할 |
|---|---|
| `apps/plugin` | 훅·슬래시 명령·스킬 정의. 코드는 없고 `bin/vulnwatch.js`(CLI 번들 복사본, git에 커밋)를 부른다. 명령은 훅이 처리하고, 스킬 `/vulnwatch:fix`는 훅이 아니라 Claude가 절차를 따라 취약한 패키지를 올린다. |
| `apps/cli` | 서버의 클라이언트. lock을 읽어 패키지 이름·버전과 Node.js 버전(실행 중·프로젝트 지정)을 서버에 보내고, 결과를 훅 출력으로 바꾼다. |
| `apps/server` | 검사 서버이자 OAuth 인가 서버. OSV·CISA KEV·Node.js 보안 데이터(security-wg 코어 취약점·Release 일정)를 DB에 두고 판정한다. |

## 검사 흐름

1. 훅이 CLI를 부른다. SessionStart·FileChanged는 검사하고, UserPromptSubmit은 캐시를 읽어 경고를 낸다(마지막 전체 검사 뒤 데이터가 갱신됐으면 먼저 다시 검사한다).
2. CLI가 lock(`package-lock.json`·`pnpm-lock.yaml`)에서 `이름@버전`을 뽑아 `POST /api/check`로 보낸다(200개씩). 첫 요청에는 `runtime`으로 CLI를 실행하는 Node.js 버전과 프로젝트가 지정한 Node.js 버전·출처(`.nvmrc` → `.node-version` → `volta.node` → `engines.node` 중 처음 있는 것)를 함께 보낸다.
3. 서버는 OSV·CISA KEV·Node.js 보안 데이터(DB)만 보고 판정한다. 판정은 **악성**(MAL-), **취약**(GHSA 등), **런타임 취약**(`runtime-vulnerable`, Node.js 코어 취약점, 정확한 버전만), **런타임 EOL**(`runtime-eol`, 메이저 지원 종료) 넷이다. 런타임 결과에는 버전의 출처 `source`(`runtime`·`.nvmrc`·`.node-version`·`volta`·`engines`)가 붙는다. `known_exploited`는 취약점 id나 별칭(CVE)이 CISA KEV에 있으면 true(악성·EOL은 항상 false). 순서는 악성 → known_exploited 취약(런타임 포함) → 나머지 취약(런타임 포함) → EOL, 각각 심각도 순.
4. CLI가 결과를 프로젝트별 캐시(`findings`)에 쓰고, 훅 출력(Claude용 `additionalContext`, 사용자용 `systemMessage`)으로 낸다.
5. `via`(간접 의존이 어느 직접 의존을 거쳐 들어왔는지)는 CLI가 lock 그래프에서 계산한다. 서버는 모른다.

검사 시점은 여섯 곳이다. 세션 시작 때 전체(Node.js 포함), 마지막 전체 검사 뒤 06:00 KST가 지난 첫 프롬프트에서 전체(자동 재검사), lock이 바뀔 때 바뀐 항목만, `.nvmrc`·`.node-version`(또는 `package.json`의 Node.js 버전)이 바뀔 때 Node.js만, `/vulnwatch:scan`을 입력했을 때 전체, `/vulnwatch:fix`가 고치기 전과 고친 뒤에 전체(Claude가 CLI `scan`을 부르며 캐시를 쓰지 않는다).
세션 시작·`/vulnwatch:scan`은 캐시에 남긴 Node.js 버전·프로젝트 값이 지금과 다르면 최근에 검사했어도 다시 검사한다. 마지막 전체 검사 뒤 06:00 KST가 지났을 때도 같다.
06:00 KST는 서버의 매일 04:00 수집에 2시간 여유를 둔 값이고 CLI에 고정돼 있다. 수집 시각을 바꾸면 CLI(`session-start.ts`)도 고친다. 자동 재검사는 10분에 한 번만 시도하고 장애는 알리지 않는다.
경고는 검사 시점이 아니라 프롬프트마다 캐시에서 낸다. 그래서 매번 서버를 부르지 않아도 지속적으로 보인다.

## 로그인 흐름

로그인은 CLI의 OAuth Device Flow 하나다. 사용자 확인만 Google OIDC에 맡기고 토큰은 서버가 직접 낸다.

1. 쓸 수 있는 토큰이 없으면(없음·만료·폐기) 훅이 서버에 기기 코드를 요청하고 로그인 링크를 안내한다(기다리지 않는다). 요청은 `pending.json`에 둔다.
2. 사용자가 브라우저에서 Google 로그인 후 승인한다(서버가 그리는 HTML 화면).
3. 다음 훅이 저장된 토큰보다 먼저 그 기기 코드로 토큰을 한 번 받아 본다. 폴링 대신 훅마다 한 번이다. 먼저 보는 이유는 만료·폐기된 토큰이 저장소에 남아 있어도 새 로그인이 적용되게 하려고다.
4. 토큰은 ES256 JWT 액세스(1시간) + 교체형 리프레시(30일). 서명 키는 DB에 AES-256-GCM으로 암호화해 두고 30일마다 교체한다.

## 수집 흐름

- 처음 한 번 `import-osv`(별도 진입점)로 OSV npm 전체를 적재한다. 서버는 전체 적재를 하지 않는다.
- 이후 서버가 매일 04:00(Asia/Seoul)에 OSV 변경 목록을 읽어 바뀐 레코드만 반영한다. Valkey 락으로 중복 실행을 막는다.
- 어디까지 반영했는지는 `collect_state.osv_modified`에만 있다. 수집을 실제로 실행한 시각은 어디에도 남지 않는다.
- 철회된 레코드는 지우지 않고 `withdrawn`을 채워 검사에서 뺀다.
- 같은 락 안에서 OSV 다음에 CISA KEV 피드 전체를 받아 `known_exploited_cves`와 비교해 추가·삭제만 반영한다(한 트랜잭션). 기존의 90% 미만이거나 비었으면 반영하지 않는다(OSV 전체 적재와 같은 급감 방어). 두 단계는 따로 실패한다(한쪽이 실패해도 다른 쪽은 돈다).
- 이어서 Node.js 단계가 nodejs/security-wg `vuln/core/index.json`과 nodejs/Release `schedule.json`을 받아 `node_core_vulnerabilities`·`node_release_schedule`을 한 트랜잭션으로 전체 교체한다. 형식이 틀린 항목만 건너뛰고, 문서 자체가 틀렸거나 비었거나 기존의 90% 미만이면 두 테이블 모두 그대로 둔다. 이 단계도 다른 단계와 따로 실패한다.

## 서버 내부 구조

NestJS 모듈마다 같은 헥사고날 모양이다.

```
modules/<기능>/
  *.controller.ts   DTO 받고 service 한 번 호출
  *.service.ts      ports 인터페이스만 주입받는다
  domain/           순수 함수(Nest·DB import 금지, 시각은 인자)
  ports/            service가 필요로 하는 인터페이스
  adapters/         Prisma·Valkey·HTTP 구현
infra/              Prisma·Valkey·HTTPS·암호 같은 공용 연결
```

모듈: `check`(판정), `collect`(OSV·CISA KEV·Node.js 수집), `oauth`(토큰 발급), `google`(사용자 확인), `account`(세션·사용자), `auth`(가드), `health`.
경계는 eslint가 경고로 잡는다. 경고를 없애려면 코드를 옮긴다.

## 데이터

Postgres는 vulnwatch 전용 database다. 테이블은 세 묶음이다.

- 취약점: `vulnerabilities`(OSV 레코드) · `affected_ranges`(패키지별 영향 범위) · `aliases`(CVE·GHSA 별칭) · `collect_state` · `known_exploited_cves`(CISA KEV의 CVE와 추가일). KEV는 `aliases.alias`로 잇고 FK는 두지 않는다(KEV에는 npm 밖의 CVE가 대부분이고, OSV 레코드가 지워졌다 다시 들어와도 KEV 표시가 남게 하려고).
- Node.js: `node_core_vulnerabilities`(security-wg 코어 취약점, 영향·수정 범위와 CVE) · `node_release_schedule`(메이저별 지원 종료일). 매일 전체 교체한다. KEV 여부는 `cves`를 `known_exploited_cves`와 대조해 판정 때 계산한다.
- 인증: `users` · `oauth_clients`(CLI 하나) · `refresh_tokens`(해시만) · `signing_keys`.
  `refresh_tokens`는 스케줄러 없이, 발급할 때 그 사용자의 만료 행을 지운다. 다시 오지 않는 사용자의 행은 남는다.

Valkey는 락과 짧은 수명의 코드에만 쓴다. 키는 모두 `vulnwatch:` 접두사다.

## 설계 결정과 이유

- **fail-open.** 서버·네트워크·인증 어느 쪽이 실패해도 훅은 차단하지 않는다. 보안 도구가 설치와 편집을 막는 쪽이 더 큰 피해라서다. 판정은 서버가 정상 응답했을 때만 낸다.
- **서버는 DB만 본다(npm registry 조회 없음).** registry 조회가 검사 시간의 대부분이었고 부가 판정이라 뺐다. 판정은 악성·취약·런타임 취약·런타임 EOL 넷이다.
- **악성도 버전 범위를 그대로 적재.** 특정 버전만 감염된 정상 패키지를 통째로 악성으로 보면 정상 버전 설치까지 막기 때문이다. 버전이 범위인 요청(`package.json`)은 모든 버전을 덮는 신고만 악성으로 보고, 나머지는 설치 뒤 lock으로 잡는다.
- **훅이 Claude에 넘기는 필드는 제한.** ID·심각도·known_exploited·패키지·버전·수정 버전·판정·source(런타임 결과)만. OSV 설명문 같은 외부 텍스트는 프롬프트 인젝션 경로가 되어서 넣지 않는다.
- **서버로는 패키지 이름·버전과 Node.js 버전(실행 중·프로젝트 지정과 그 출처 이름)만.** 경로·파일 내용·프로젝트 식별자를 보내지 않는다. 프로젝트 해시는 로컬 캐시 파일 이름에만 쓴다.
- **로그인은 Device Flow 하나, MCP 서버 없음.** 터미널 안에서 끝나는 가장 작은 경로라서다.
- **lock은 npm·pnpm만.** yarn·bun은 지원하지 않는다. 직접 의존은 루트 package.json이 아니라 lock의 워크스페이스 정보에서 읽는다.
- **이름 규칙은 두 곳에 있다.** CLI `src/name.ts`와 서버 `common/npm/npm-name.ts`는 같아야 한다. 한쪽을 바꾸면 다른 쪽도 바꾼다.

## 더 보기

- 서버 규칙·인증·로컬 DB: `apps/server/CLAUDE.md`
- CLI 명령·훅 동작·캐시·환경 변수: `apps/cli/README.md`
- 설치·사용: 루트 `README.md`
