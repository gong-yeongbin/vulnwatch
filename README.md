# vulnwatch

Claude Code가 코드를 쓰는 동안 JS 의존성의 악성·취약 패키지를 자동으로 잡는 Claude Code 플러그인과 검사 서버다.
세션을 열 때와 `package.json`·lock 파일이 바뀔 때 의존성을 검사해 악성·취약 패키지를 알린다. 설치는 막지 않고 경고만 한다.
Claude가 설치했든 사용자가 직접(`!` 명령, 다른 터미널) 설치했든 lock 파일이 바뀌면 똑같이 검사한다.

## 동작

```
Claude Code ── 플러그인 훅 ── vulnwatch CLI ──HTTPS──> 검사 서버 ── PostgreSQL(OSV 취약점·악성 데이터)
```

| 훅 | 언제 | 하는 일 |
|---|---|---|
| SessionStart | 세션 시작·재개 | 프로젝트 lock 전체를 검사해 결과를 남긴다 |
| FileChanged | `package.json`·lock 파일이 디스크에서 바뀜(누가 바꿨든) | 바뀐 패키지만 검사해 결과를 남긴다(`package.json`은 버전이 범위라 패키지 전체가 악성인 것만). lock에서 빠진 패키지의 결과는 지운다 |
| UserPromptSubmit | 프롬프트 입력 | 남긴 결과(지금 설치된 문제 패키지)를 프롬프트마다 알린다. 로그인 전이면 로그인 링크를 안내하고, 승인 뒤 첫 검사를 한다. `/vulnwatch:login`·`/vulnwatch:status`를 처리한다 |

판정은 두 가지이고 이 순서로 보여 준다. 모두 서버에 적재한 OSV 데이터만 본다(npm registry는 조회하지 않는다).

- **악성**: OSV의 악성 패키지 신고(`MAL-`)의 영향 범위에 든다. 패키지 전체가 악성이면 버전과 상관없이 판정하고,
  정상 패키지의 특정 버전만 감염된 신고(예: chalk 5.6.1)는 그 버전일 때만 판정한다.
- **취약**: 설치한 버전(정확한 버전)이 OSV 취약점의 영향 범위에 든다. 심각도 순으로 보여 주고 수정 버전을 함께 알린다.

지키는 것:

- 서버로는 패키지 이름과 버전만 보낸다. 파일 경로·코드·lock 내용은 보내지 않는다.
- **경고만**: 설치·편집은 막지 않는다. 서버가 응답하지 않거나 로그인하지 않았으면 검사를 건너뛴다(fail-open).
- Claude에 넘기는 내용은 취약점 ID·심각도·패키지·버전·수정 버전·판정뿐이다. 취약점 설명문 같은 외부 텍스트는 넣지 않는다.
- lock 파일은 npm(`package-lock.json`), pnpm(`pnpm-lock.yaml`), yarn(`yarn.lock` classic·berry), bun(`bun.lock`)을 읽는다.

## 구성

pnpm + Turborepo 모노레포다.

| 경로 | 내용 |
|---|---|
| `apps/server` | 검사 서버(NestJS 11, Fastify, Prisma 7/PostgreSQL 17, Valkey). OSV 적재·검사 API·인증(Google 로그인 + Device Flow) |
| `apps/cli` | `vulnwatch` CLI(`login`, `status`, `scan`, `hook`). 훅이 부르는 서버 클라이언트다. [README](apps/cli/README.md) |
| `apps/plugin` | Claude Code 플러그인(매니페스트, `hooks/hooks.json`, `/vulnwatch:login`·`/vulnwatch:status` 명령). build가 CLI 번들을 `bin/vulnwatch.js`로 넣는다 |
| `packages/*` | 공유 ESLint·TypeScript 설정 |

## 사용 방법

### 1. 플러그인 설치

Claude Code 안에서 이 레포를 마켓플레이스로 추가하고 플러그인을 설치한다.

```
/plugin marketplace add gong-yeongbin/vulnwatch
/plugin install vulnwatch@vulnwatch
```

Node 24 이상이 필요하다. 검사를 실행하는 `vulnwatch` CLI는 플러그인에 들어 있어 따로 설치할 것은 없다.

### 2. 로그인

설치 뒤 첫 프롬프트를 입력하면 그 프롬프트는 막히고 로그인 안내가 나온다(세션마다 한 번).

```
🔐 vulnwatch needs authentication...
```

1. "vulnwatch needs authentication..."을 클릭해 브라우저를 열고, Google로 로그인한다.
   글자에 링크가 걸려 있다(터미널 하이퍼링크). 터미널이 지원하지 않아 클릭이 안 되면 `/vulnwatch:login`을 입력한다. 주소를 보여 주고 브라우저로 연다.
2. **승인**한다. 내가 Claude Code에서 연 링크일 때만 승인한다(남이 보낸 링크를 승인하면 그 사람이 내 계정으로 연결된다).
3. Claude Code로 돌아와 프롬프트를 다시 보내면 "vulnwatch에 연결했습니다"가 나오고, 그때 프로젝트 첫 검사를 한다.

링크는 5분 동안 유효하다. 지나면 다음 프롬프트에서 새 링크가 나온다. 언제든 `/vulnwatch:login`으로 링크를 다시 받을 수 있다.

로그인은 PC마다 한 번이다. 토큰은 macOS 키체인, 그 밖의 OS는 `~/.config/vulnwatch/credentials.json`(본인만 읽기)에 저장하고 알아서 갱신한다. 30일 동안 한 번도 쓰지 않으면 다시 링크가 나온다.

### 3. 평소처럼 쓰기

따로 할 일은 없다. Claude Code가 작업하는 동안 훅이 알아서 검사한다.

- **세션을 열면** 프로젝트 lock 파일 전체를 검사하고, 첫 프롬프트부터 문제가 있는 패키지를 알려 준다.
- **lock 파일이 바뀌면**(Claude가 설치했든 직접 설치했든) 새로 들어온 패키지를 검사하고, 다음 프롬프트부터 악성·취약 패키지와 수정 버전을 알려 준다.
- **`package.json`이 바뀌면** 새로 넣은 패키지가 패키지 전체가 악성인 이름인지 본다(특정 버전 감염·취약점은 설치 뒤 lock으로 본다).
- 설치를 막지는 않는다. 악성 패키지의 설치 스크립트는 경고 전에 이미 실행됐을 수 있으니, 경고가 나오면 바로 지우고 점검한다.
- 감시하는 파일은 Claude Code를 연 폴더의 `package.json`·lock 파일이다. 하위 폴더(모노레포의 각 앱)는 그 폴더에서 연 세션이 본다.

문제 있는 패키지가 설치되어 있는 동안에는 프롬프트마다 경고한다(지우거나 수정 버전으로 올리면 사라진다). 서버가 응답하지 않으면 검사를 건너뛰고 작업은 그대로 진행된다.

경고를 한 번만 보려면 Claude Code 설정(`~/.claude/settings.json` 또는 프로젝트의 `.claude/settings.json`)의 `env`에 판정별로 `once`를 넣는다. 기본은 `always`(프롬프트마다)다. `once`여도 지웠다가 다시 설치하면 다시 알린다.

```json
{ "env": { "VULNWATCH_WARN_MALICIOUS": "always", "VULNWATCH_WARN_VULNERABLE": "once" } }
```

### 4. 상태 확인·직접 검사

- `/vulnwatch:status`: 서버 주소, 로그인 계정, 토큰 만료 시각을 보여 준다.
- `/vulnwatch:login`: 로그인 링크를 다시 받고 브라우저로 연다(이미 로그인했으면 계정만 알려 준다).

플러그인에 들어 있는 CLI로 직접 검사할 수도 있다.

```sh
node "<플러그인 경로>/bin/vulnwatch.js" scan [폴더]   # 폴더(기본 현재 폴더)의 lock 파일을 검사한다
```

### 보내는 정보

서버로는 lock 파일에서 뽑은 **패키지 이름과 버전만** 보낸다. 소스 코드, 파일 경로, 프로젝트 이름은 보내지 않는다.

## 개발

완료 기준은 루트에서 아래가 모두 통과하는 것이다(lint 경고 0, 앱별 커버리지 4지표 90% 이상).

```sh
pnpm lint && pnpm check-types && pnpm build && pnpm test
pnpm --filter vulnwatch-server test:e2e
```

- 서버 테스트는 `pnpm docker:up`이 필요하다. 테스트 전용 database `vulnwatch_test`(없으면 테스트가 만든다)와 Valkey 1번을 쓰므로 개발 데이터는 그대로다.
- 규칙은 [CLAUDE.md](CLAUDE.md), [apps/server/CLAUDE.md](apps/server/CLAUDE.md), [apps/cli/README.md](apps/cli/README.md)에 있다.

## 데이터 출처

- [OSV](https://osv.dev) npm 취약점·악성 패키지 데이터(덤프 파일과 변경분)
