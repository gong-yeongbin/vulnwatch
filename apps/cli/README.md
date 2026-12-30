# apps/cli

`vulnwatch` 명령. Claude Code 훅이 부르는 의존성 보안 검사 클라이언트다(`login`, `scan`, `status`, `hook`).
esbuild로 `dist/vulnwatch.js` 한 파일에 번들하고 서버 의존성(NestJS·DB 드라이버)은 넣지 않는다.
npm에 올릴 패키지 이름은 배포 전에 정한다(그때까지 `private`).

## 명령

- `vulnwatch scan [폴더]`: 폴더(기본 현재 폴더)의 lock에서 이름·버전을 뽑아 서버에 검사를 맡긴다. 첫 요청에는 이 CLI를 실행하는 Node.js 버전과 그 폴더가 지정한 Node.js 버전(아래 "프로젝트 Node.js 버전")도 `runtime`으로 함께 보낸다. lock이 없으면 Node.js도 보지 않는다.
  lock은 `package-lock.json`(v1·v2·v3), `pnpm-lock.yaml`(v6·v7·v9)이다(`src/lock/`). yarn·bun은 지원하지 않아 그 lock만 있는 폴더는 lock이 없는 것처럼 건너뛴다.
  lock이 여럿이면 package.json `packageManager`가 가리키는 매니저의 것, 없으면 npm → pnpm 순서로 고른다.
  lock의 의존 그래프(npm v2·v3, pnpm)도 읽어 간접 의존의 결과에 경유하는 직접 의존(`via`)을 단다. 직접 의존은 루트 package.json이 아니라 lock의 워크스페이스 정보(pnpm `importers`, npm의 루트·워크스페이스 폴더 항목)에서 읽고, 워크스페이스 링크는 따라가지 않는다(그 폴더가 따로 직접 의존을 가진다). 그래프를 읽을 수 없는 npm v1은 `via` 없이 낸다. `via`는 클라이언트에서만 계산하고 서버로는 보내지 않는다(`src/lock/graph.ts`). `scan` 줄에는 `via=이름`(둘까지, 나머지는 `+N`)으로 붙는다.
  문제 있는 패키지만 한 줄씩 출력하고(200개씩 나눠 받은 결과를 합쳐 서버와 같은 순서로: 악성 → known_exploited 취약 → 나머지 취약 → Node.js 지원 종료, 각각 심각도 → 패키지·ID. Node.js 런타임 취약은 known_exploited·심각도에 따라 npm 취약과 같은 묶음에 섞이고, 런타임 결과 줄 끝에는 `source=<출처>`가 붙는다), lock이 없거나 읽지 못하거나 서버가 응답하지 않으면 건너뛴다는 한 줄을 낸다. 종료 코드는 0이다.
- `vulnwatch login`: Device Flow로 로그인한다. 주소와 코드를 출력하고, 브라우저에서 Google 로그인 → 승인할 때까지 폴링한다(`slow_down`이면 간격 +5초).
  OAuth 요청은 User-Agent `vulnwatch-cli (<OS> <CPU>; Node <버전>)`를 보낸다. 서버 승인 화면의 기기 정보로 보이고, 호스트 이름·사용자 이름은 보내지 않는다(`src/auth/oauth.ts`).
  거부·만료면 안내를 내고 종료 코드 1.
- `vulnwatch status`: 계정, 액세스 토큰 만료 시각, 저장 위치를 낸다(토큰 원문은 내지 않는다). 로그인하지 않았으면 종료 코드 1.
- `scan`은 토큰이 만료 60초 전이면 미리 재발급하고, 401이면 재발급 뒤 한 번만 다시 보낸다. 그래도 안 되면 `login` 안내를 내고 건너뛴다(종료 코드 0).
  재발급은 `~/.config/vulnwatch/refresh.lock` 파일 잠금 안에서 한다(키체인을 써도 같은 위치, 15초보다 오래된 잠금은 지운다). 다른 프로세스가 재발급 중이면 최대 8초 기다리고, 넘으면 건너뛴다.
- `vulnwatch hook <session-start|user-prompt-submit|file-changed>`: Claude Code 훅(`apps/plugin/hooks/hooks.json`)이 부른다. 훅 입력 JSON을 stdin으로 받는다.
  종료 코드는 언제나 0이고(2는 훅에 따라 차단이라 쓰지 않는다. 설치·편집은 막지 않는다), 한 번에 8초 안에 끝낸다(넘으면 건너뜀). 재발급 잠금 대기와 로그인 요청(승인 확인·재발급·링크 발급)도 이 8초 안에서 하고, 남은 시간이 없으면 보내지 않는다.
  - 훅 로그인: 쓸 수 있는 토큰이 없으면(없음, 만료·폐기돼 재발급이 거부됨) 훅이 Device Flow 요청을 만들어 로그인 링크(`verification_uri_complete`, 코드 포함)를 안내하고 기다리지 않는다.
    요청은 서버 주소별로 `~/.config/vulnwatch/pending.json`(폴더 700, 파일 600)에 기기 코드·사용자 코드·링크·만료 시각만 둔다(`src/auth/link.ts`).
    기다리는 요청이 있으면 다음 훅이 저장된 토큰보다 먼저 그 기기 코드로 토큰을 한 번 받아 본다(폴링 대신 훅마다 한 번. 만료·폐기된 토큰이 남아 있어도 새 로그인이 적용된다). 승인 전·`slow_down`·서버 장애면 저장된 토큰으로 이어 간다. `login`으로 로그인하면 요청을 버린다.
  - UserPromptSubmit(모든 프롬프트): 캐시 `findings`(지금 설치된 문제 패키지)를 매번 낸다(없으면 출력 없음, 악성 → known_exploited 취약 → 나머지 취약 → Node.js 지원 종료 순. 캐시에서 읽으므로 이름 규칙을 다시 거른다). 지우거나 고칠 때까지 악성과 known_exploited 취약(런타임 포함)은 프롬프트마다, 그 밖의 취약(런타임 포함)은 한 번만, Node.js 지원 종료는 설정과 상관없이 한 번만 보인다(`VULNWATCH_WARN_MALICIOUS=once`·`VULNWATCH_WARN_VULNERABLE=always`로 바꾼다. known_exploited 취약은 설정과 상관없이 프롬프트마다이고 `VULNWATCH_WARN_VULNERABLE`은 그 밖의 취약에만 쓴다. 악성의 known_exploited는 보지 않는다. 보인 결과 키는 캐시 `shown`). 승인되어 토큰을 받았으면 미뤄 둔 SessionStart 검사를 하고 결과를 낸다(결과가 없으면 "Connected to vulnwatch"),
    로그인 전이면 세션(`session_id`)마다 처음 한 번 프롬프트를 막고(`decision: block`) 링크를 안내한다(브라우저는 열지 않는다). 훅 안내는 주소 대신 "vulnwatch needs authentication..." 글자에 링크를 걸고(OSC 8 터미널 하이퍼링크), 한 줄만 낸다. 지원하지 않는 터미널은 `/vulnwatch:login`(주소 표시·브라우저 열기)을 쓴다. 그 뒤로는 요청이 없거나 만료돼 새로 만들었을 때만 `systemMessage`로 안내하고,
    이미 안내한 요청이면 조용히 넘어간다(플러그인 설치 직후에는 SessionStart가 불리지 않아 첫 프롬프트가 안내한다). `systemMessage`는 평소 화면에 잘 보이지 않아(Ctrl+O 기록 화면) 처음 안내는 막아서 보인다.
    서버에 닿지 못해 요청을 못 만들면 세션마다 한 번만 프롬프트를 막고 알린다. 세션 기록은 서버 주소별로 마지막에 알린 세션 ID만 `~/.config/vulnwatch/login.json`·`unreachable.json`에 둔다.
    마지막 전체 검사(`scannedAt`)가 가장 최근 06:00 KST보다 이르면(기록이 없거나 미래여도) 내기 전에 lock 전체와 Node.js를 다시 검사한다(자동 재검사. 서버가 매일 04:00 KST에 데이터를 갱신하므로 세션을 계속 열어 두어도 새 취약점을 알린다). 그 밖에는 서버에 묻지 않는다. 장애·시간 초과면 알리지 않고 캐시 결과만 내고, 로그인이 만료됐으면 로그인 안내만 낸다. 성공·실패와 상관없이 10분에 한 번만 시도한다(`rescanAt`). lock이 없거나 읽지 못하면 검사하지 않는다.
  - 브라우저 열기(`src/io/browser.ts`): 사용자가 `/vulnwatch:login`을 입력했을 때만 연다(요청 없이 탭이 뜨지 않게). 서버와 같은 출처의 http(s) 링크만, 셸 없이(macOS `open`, Windows `rundll32 url.dll,FileProtocolHandler`, Linux `xdg-open`은 `DISPLAY`·`WAYLAND_DISPLAY`가 있을 때만) 띄우고 기다리지 않는다.
    SSH 세션(`SSH_CONNECTION`·`SSH_TTY`)에서는 열지 않는다. 열지 못하면 링크 안내만 남는다.
    입력한 줄이 `/vulnwatch:login`·`/vulnwatch:status`·`/vulnwatch:scan`(플러그인 명령, `apps/plugin/commands/`)면 여기서 처리하고 멈춰(`continue: false`) 모델 차례 없이 안내만 보인다.
    `/vulnwatch:login`은 저장된 토큰을 만료 시각과 상관없이 한 번 재발급해 확인한다. 유효하거나 링크가 이미 승인됐으면 "Already connected"와 계정을, 거부됐거나 토큰이 없으면 로그인 링크를 내고, 서버에 닿지 못하면 다시 시도하라고 낸다.
    `/vulnwatch:status`는 서버에 묻지 않고 계정·만료 시각·저장 위치를 내고, 기다리는 로그인 요청이 있으면 그 링크도 낸다(저장된 토큰이 있어도).
    `/vulnwatch:fix`는 여기서 처리하지 않고 일반 프롬프트처럼 지나간다. Claude가 스킬(`apps/plugin/skills/fix/SKILL.md`)의 절차대로 `vulnwatch scan`을 불러 취약한 패키지를 올린다. 스킬이 `scan`의 안내 문구와 결과 줄 형식을 글자로 구분하므로 바꾸면 스킬도 고친다.
    `/vulnwatch:scan`은 `cwd` lock 전체와 Node.js(`runtime`)를 검사해 캐시 `findings`를 새로 쓰고(SessionStart와 같다) 결과 전부를 낸다(`once` 설정과 상관없이, 없으면 "✅ vulnwatch: no issues found"). 5분 안에 검사했고 그 뒤 06:00 KST가 지나지 않았고 lock의 모든 항목을 이미 검사했고 캐시의 Node.js 기록이 지금 값과 같으면 서버에 묻지 않고 캐시 결과에 "(scanned N min ago, reusing the results)"를 붙여 낸다. 로그인 전이면 링크, lock이 없거나 서버 장애면 그 안내를 낸다.
  - SessionStart(`startup|resume`): `cwd`의 lock(`scan`과 같은 규칙으로 고른다) 전체와, 훅을 실행하는 Node.js 버전·`cwd`가 지정한 Node.js 버전(`runtime`)을 검사해 캐시 `findings`를 새로 쓰고 Node.js 기록을 남긴다. 마지막 전체 검사(`scannedAt`)가 6시간 안이고 그 뒤 06:00 KST가 지나지 않았고 lock의 모든 항목을 이미 검사했고 Node.js 기록(실행 중인 버전·프로젝트 버전과 출처)이 지금 값과 같으면 서버에 묻지 않는다(경고는 캐시에서 계속 보인다. 기록이 없는 이전 형식 캐시는 한 번 다시 검사한다). 패키지가 0개인 lock이면 Node.js만 묻는다. 결과는 내지 않는다(첫 프롬프트가 보인다). lock이 없으면 출력 없음, 읽지 못하면 건너뜀 한 줄.
  - 프로젝트 Node.js 버전(`src/project-node.ts`): 프로젝트 폴더(하위·상위 폴더는 보지 않는다)의 `.nvmrc` → `.node-version` → `package.json` `volta.node` → `engines.node` 중 처음 있는 출처 하나만 읽는다. 버전 파일·`volta.node`는 `22.11.0`·`v22.11.0`(정확한 버전, 취약점과 지원 종료를 본다)이나 `18`·`v18`·`18.x`(메이저만, 지원 종료만 본다), `engines.node`는 `>=20`·`^20`·`20.x` 같은 단순한 하한만 메이저로 읽는다. 처음 있는 출처의 값을 이렇게 읽을 수 없으면(`lts/*`·`node`·`>=18 <21` 등) 다음 출처로 넘어가지 않고 프로젝트 버전을 보내지 않는다.
  - FileChanged(matcher `package.json|package-lock.json|pnpm-lock.yaml|.nvmrc|.node-version`): Claude Code가 연 폴더의 그 파일이 디스크에서 바뀌면(`change`·`add`, 지움은 무시) 불린다.
    `.nvmrc`·`.node-version`이면 그 폴더에 lock이 있을 때만 Node.js만 다시 검사하고(빈 `packages` + `runtime`), 캐시의 런타임 결과·Node.js 기록만 바꾼다. `package.json`이면 그 폴더에 lock이 있고 캐시에 Node.js 기록이 있으며 프로젝트 버전(`volta.node`·`engines.node` 등)이 기록과 다를 때만 `runtime`을 함께 보낸다. lock FileChanged는 `runtime`을 보내지 않고, lock 동기화는 런타임 결과를 지우지 않는다.
    Claude의 도구, `!` 명령, 다른 터미널 어느 쪽이 바꿨든 같다. 바뀐 파일의 폴더 기준으로 `package.json`이면 그 이름@범위, lock이면 그 폴더에서 고른 lock에서 지난번과 달라진 항목만 검사하고, 캐시를 지금 lock 기준으로 맞춘다(lock에서 빠진 항목은 검사 기록·결과에서 지워 더 보이지 않고, 다시 설치하면 다시 검사한다).
    FileChanged 출력은 화면에 보이지 않아(직접 확인) 결과는 출력하지 않고 캐시 `findings`에 더한다. 프롬프트마다 UserPromptSubmit이 알린다. 쓰기마다 불리지만 바뀐 항목만 보내 두 번째부터는 요청이 없다.
    훅 설정은 세션을 시작할 때 읽혀 플러그인 설치·갱신 뒤 새 세션부터 감시한다.
  - 판정은 악성(`malicious`)·취약(`vulnerable`)·런타임 취약(`runtime-vulnerable`)·런타임 지원 종료(`runtime-eol`) 넷이다(서버는 OSV·CISA KEV·Node.js 보안 데이터만 본다). 런타임 결과는 `package`가 `node`이고 버전의 출처 `source`(`runtime`·`.nvmrc`·`.node-version`·`volta`·`engines`)가 붙으며 `via`는 달지 않는다. 취약 결과(런타임 포함)의 `known_exploited`는 실제 공격이 확인된(CISA KEV) 취약점이면 true다. 버전이 범위(`package.json`)면 서버는 모든 버전을 덮는 악성 신고만 본다(특정 버전만 감염된 신고는 설치 뒤 lock으로 잡는다).
  - Claude(`hookSpecificOutput.additionalContext`)에는 정해진 필드의 결과 줄(`scan`과 같은 형식. known_exploited 취약이면 심각도 뒤에 `known_exploited` 토큰, 런타임 결과면 끝에 `source=<출처>`. 예: `vulnerable lodash@4.17.20 GHSA-35jh-r3h4-6jhm HIGH known_exploited fixed=4.17.21 via=express`, `runtime-eol node@18 source=.nvmrc`)을, 사용자(`systemMessage`)에는 같은 필드로 만든 경고를 보낸다.
    경고는 줄바꿈으로 시작해(Claude Code가 앞에 붙이는 "UserPromptSubmit says:" 다음 줄부터) 영어로 머리줄(판정별 개수, 0건은 뺀다. known_exploited 취약이 있으면 뒤에 괄호. 예: "⚠️  vulnwatch: 2 malicious, 3 vulnerable (❗ 1 known exploited)") 뒤에 패키지@버전마다 머리줄("🚨 [Malicious]"(빨강)·"🔸 [Vulnerable]"(노랑), known_exploited 결과가 있는 취약 묶음은 "❗ [Vulnerable]" 이름@버전 · via 직접 의존) 아래에 결과를 한 줄씩 낸다(악성이 먼저. 취약은 "ID, 심각도 — fixed in <버전>" 또는 "no fix available", 악성은 "ID — remove this package". known_exploited 결과 줄만 빨강. 묶음 안은 known_exploited 먼저 그다음 심각한 것부터, 패키지는 known_exploited가 있는 쪽 먼저 그다음 가장 심각한 것이 있는 쪽부터). Node.js 결과는 `[Vulnerable]` 다음에 Node.js 버전·출처마다 "🔸 [Node.js] node@<버전> (<source>)"(known_exploited가 있으면 ❗) 머리줄 아래에 취약 줄("ID, 심각도 — fixed in …")과 지원 종료 줄("node@<버전> — end-of-life, upgrade to a supported major", 묶음 끝)을 낸다. 머리줄 개수에서 런타임 취약은 vulnerable에 세고 지원 종료는 세지 않는다(ANSI SGR, `systemMessage`가 평소 흐리게 보여서다). 건너뜀·로그인 안내(로그인 링크)는 사용자에게만.
  - 같은 결과(판정·패키지·버전·ID, 런타임 결과는 source까지)는 한 줄만 낸다. 서버가 정상 응답했을 때만 결과를 고친다.
  - 캐시: `$XDG_CACHE_HOME/vulnwatch/<프로젝트 해시>.json`, 없으면 `~/.cache/vulnwatch/`(폴더 700, 파일 600, 임시 파일에 쓰고 rename. 토큰 파일 `credentials.json`과 같은 방식이고, 쓰지 못해도 훅을 막지 않는다). 검사한 `이름@버전`·package.json의 `이름@범위`, 지금 설치된 항목의 검사 결과(`findings`, 서버 응답과 같은 필드), 마지막 전체 검사 시각(`scannedAt`), 자동 재검사를 마지막으로 시도한 시각(`rescanAt`), 마지막으로 검사한 Node.js 버전과 프로젝트 버전·출처(`runtime`, 프로젝트 버전이 없었으면 `project: null`)만 담고 경로·원격 주소는 쓰지 않는다. `findings`의 `via`(경유하는 직접 의존 이름)만 서버 응답에 없는 로컬 값이며, 이전 형식의 캐시는 없는 대로 읽어 다음 검사 때 채운다(`known_exploited`는 `true`만 true, 없으면 false. FileChanged는 이미 있는 결과를 덮지 않아 다음 전체 검사에서 바뀐다). 지우면 다음 훅이 처음처럼 전부 검사한다.

## 환경 변수

| 이름 | 기본값 | 설명 |
|---|---|---|
| `VULNWATCH_URL` | `https://vulnwatch.gong-yeongbin.com` | 검사 서버 주소(기본값은 운영 서버). https만, http는 localhost만(로컬 개발: `http://localhost:3002`). |
| `VULNWATCH_WARN_MALICIOUS` | `always` | 악성 경고 반복. `always`: 설치되어 있는 동안 프롬프트마다, `once`: 한 번만(지웠다가 다시 설치하면 다시). 그 밖의 값은 `always`. |
| `VULNWATCH_WARN_VULNERABLE` | `once` | known_exploited가 아닌 취약 경고 반복. 값은 위와 같다(`always`면 프롬프트마다). 그 밖의 값은 `once`. known_exploited 취약은 이 값과 상관없이 프롬프트마다. |

## 규칙

- 서버로는 패키지 이름·버전과 Node.js 버전(실행 중인 버전, 프로젝트가 지정한 버전과 그 출처 이름)만 보낸다(경로·파일 내용 금지). 프로젝트 식별은 `src/project-id.ts`의 해시만 쓰고 서버로 보내지 않는다(훅 캐시 파일 이름에만).
- 파싱 중 아무것도 실행하지 않는다. lock은 50MB 이하만 읽고, JSON·YAML의 `__proto__`·`constructor`·`prototype` 키는 버린다.
  YAML(`pnpm-lock.yaml`)은 `yaml` 패키지를 failsafe 스키마(값은 모두 문자열, 태그 실행 없음)·별칭 100개 제한으로 읽는다(`src/io/safe-read.ts`).
- `yaml`은 CommonJS라 번들 banner의 `createRequire`가 필요하다(build 스크립트, `test/fixtures/index.ts`의 `BUNDLE_BANNER`와 같게 유지).
- 이름 규칙(`src/name.ts`)은 서버 `apps/server/src/common/npm/npm-name.ts`와 같아야 한다. 한쪽을 바꾸면 다른 쪽도 바꾼다.
- 서버 요청은 5초 제한, 200개씩. 실패하면 검사를 건너뛴다(fail-open).
- 토큰은 서버 주소별로 저장한다. macOS는 키체인(`security`, 서비스 `vulnwatch`). 토큰은 base64로 감싸 `security -i`의 stdin으로 넘긴다(명령 인자는 `ps`에 보인다).
  키체인을 쓸 수 없거나 다른 OS면 `~/.config/vulnwatch/credentials.json`(폴더 700, 파일 600). Linux secret-tool·keytar는 쓰지 않는다.
- OAuth 클라이언트 ID는 `vulnwatch-cli`(서버 마이그레이션이 넣는다). 계정 이메일은 액세스 토큰 payload에서 표시용으로만 읽는다.
