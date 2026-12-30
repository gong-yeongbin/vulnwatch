# vulnwatch

**한국어** | [English](README.md)

Claude Code에서 JS 프로젝트의 악성·취약 패키지를 경고해 주는 플러그인.

## 요구 사항

- Claude Code
- Node 24 이상
- Google 계정(로그인용)

## 설치

Claude Code 안에서 입력한다.

```
/plugin marketplace add gong-yeongbin/gong-yeongbin-skills
/plugin install vulnwatch@gong-yeongbin-skills
```

설치가 끝나면 새 세션을 연다. 따로 설치할 CLI는 없다(플러그인에 들어 있다).

## 로그인

설치 뒤 첫 프롬프트를 입력하면 그 프롬프트는 막히고 아래 안내가 나온다.

```
🔐 vulnwatch needs authentication...
```

1. 안내 글자를 클릭해 브라우저를 열고 Google로 로그인한다.
   클릭이 안 되는 터미널이면 `/vulnwatch:login`을 입력한다(주소를 보여 주고 브라우저로 연다).
2. **승인**을 누른다. 내가 Claude Code에서 연 링크일 때만 승인한다.
3. Claude Code로 돌아와 프롬프트를 다시 보낸다. "vulnwatch에 연결했습니다"가 나오면 끝이다.

- 로그인은 PC마다 한 번이다. 30일 동안 쓰지 않으면 다시 안내가 나온다.
- 링크는 5분 동안 유효하다. 지나면 `/vulnwatch:login`으로 다시 받는다.

## 사용

할 일은 없다. 평소처럼 Claude Code를 쓰면 된다.

- 세션을 열 때 프로젝트의 lock 파일 전체와, Claude Code를 실행하는 Node.js 버전·프로젝트가 지정한 Node.js 버전을 함께 검사한다.
- 취약점 데이터는 매일 갱신된다. 오전 6시(한국 시간)가 지난 뒤 첫 프롬프트에서 전체를 다시 검사한다. 세션을 계속 열어 두어도 같다.
- `package.json`이나 lock 파일이 바뀌면 새로 들어온 패키지를 검사한다. Claude가 설치했든, `!` 명령이나 다른 터미널에서 직접 설치했든 같다.
- `.nvmrc`·`.node-version`이 바뀌거나 `package.json`의 Node.js 버전(`volta.node`·`engines.node`)이 바뀌면 Node.js만 다시 검사한다.
- 문제가 있으면 프롬프트를 입력할 때 경고가 나온다.

```
⚠️  vulnwatch: 1 malicious, 5 vulnerable (❗ 1 known exploited)
  🚨 [Malicious] flatmap-stream@0.0.1-security
      MAL-2025-20690 — remove this package
  ❗ [Vulnerable] jquery@3.4.1
      GHSA-jpcq-cgw6-v4j6, MODERATE — fixed in 3.5.0
      GHSA-257q-pv89-v3xv, MODERATE — fixed in 3.5.0
      GHSA-gxr4-xjj5-5px2, MODERATE — fixed in 3.5.0
  🔸 [Vulnerable] lodash@4.17.20 · via express
      GHSA-35jh-r3h4-6jhm, HIGH — fixed in 4.17.21
  🔸 [Node.js] node@18.20.0 (runtime)
      CVE-2024-27983, HIGH — fixed in 18.20.1
      node@18.20.0 — end-of-life, upgrade to a supported major
```

- **[Malicious]**(빨강): 악성 패키지다. 바로 지우고 점검한다. 설치는 막지 않으므로 설치 스크립트가 이미 실행됐을 수 있다.
- **[Vulnerable]**(노랑): 알려진 취약점이 있는 버전이다. 패키지@버전마다 머리줄 아래에 취약점을 한 줄씩(known exploited 먼저, 그다음 심각한 것부터) 보이고, `fixed in` 뒤의 버전 이상으로 올린다. 같은 패키지에 취약점이 여럿이면 그중 가장 높은 `fixed in` 버전이 필요하다.
- **❗ known exploited**: 실제 공격에 쓰인 것이 확인된 취약점([CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog))이다. 그 결과 줄만 빨강이고, 이런 취약점이 있는 패키지는 머리줄이 `🔸` 대신 `❗`이며 악성 다음, 다른 취약 패키지보다 먼저 나온다. 먼저 고친다. KEV에 없다고 공격받지 않는다는 뜻은 아니다.
- **[Node.js]**(노랑): 알려진 취약점이 있는(`runtime-vulnerable`) 또는 지원이 끝난(`runtime-eol`) Node.js 버전이다. 괄호는 버전의 출처다. `runtime`은 Claude Code를 실행하는 Node.js, `.nvmrc`·`.node-version`·`volta`·`engines`는 프로젝트가 지정한 버전이다. known exploited Node.js 취약점은 다른 known exploited 취약과 같이 세고 같은 순서로 나온다. 지원 종료 줄은 맨 끝이고 첫 줄 개수에 세지 않는다.
- `via`: 직접 설치하지 않은 패키지(간접 의존)는 그것을 끌고 오는 직접 의존의 이름을 보인다(둘까지, 나머지는 `+N`). 그 직접 의존을 올리면 고쳐지는 경우가 많다. 직접 의존이면 나오지 않는다.
- 악성 경고와 known exploited 취약 경고는 패키지를 지우거나 고친 버전으로 올릴 때까지 프롬프트마다, 그 밖의 취약 경고(Node.js 포함)는 한 번만 나온다(`VULNWATCH_WARN_*`로 바꾼다. known exploited 취약은 설정과 상관없이 프롬프트마다). Node.js 지원 종료 경고는 설정과 상관없이 한 번만 나온다.

지원하는 lock 파일: `package-lock.json`, `pnpm-lock.yaml`.
Claude Code를 연 폴더의 파일만 본다. 모노레포의 하위 앱은 그 폴더에서 Claude Code를 연다.

## 설정

악성 경고는 프롬프트마다, 취약 경고는 한 번만 낸다(known exploited 취약은 설정과 상관없이 프롬프트마다). 바꾸려면 Claude Code 설정(`~/.claude/settings.json` 또는 프로젝트의 `.claude/settings.json`)의 `env`에 넣는다.

```json
{ "env": { "VULNWATCH_WARN_MALICIOUS": "once", "VULNWATCH_WARN_VULNERABLE": "always" } }
```

| 환경 변수 | 값 | 기본 |
|---|---|---|
| `VULNWATCH_WARN_MALICIOUS` | `always`: 프롬프트마다, `once`: 한 번만 | `always` |
| `VULNWATCH_WARN_VULNERABLE` | `always`: 프롬프트마다, `once`: 한 번만(known exploited가 아닌 취약에만) | `once` |

`once`여도 지웠다가 다시 설치하면 다시 경고한다. 그 밖의 값은 기본을 따른다. 설정을 바꾼 뒤에는 새 세션을 연다.

## 명령

| 명령 | 하는 일 |
|---|---|
| `/vulnwatch:scan` | 지금 폴더의 lock 파일을 바로 검사해 결과를 모두 보여 준다 |
| `/vulnwatch:fix [패키지...]` | Claude가 취약한 패키지를(이름을 주면 그것만) 같은 메이저 안에서 올리고 재검사·빌드·테스트를 한다. 커밋은 하지 않는다 |
| `/vulnwatch:status` | 로그인 계정, 토큰 만료 시각, 저장 위치를 보여 준다. 승인을 기다리는 로그인 링크가 있으면 함께 보여 준다 |
| `/vulnwatch:login` | 로그인이 아직 유효한지 확인하고, 아니면 로그인 링크를 받아 브라우저로 연다 |

`/vulnwatch:fix`는 Claude가 수행하는 스킬이다. 나머지 명령은 Claude를 거치지 않고 플러그인의 훅이 처리한다.

## 보내는 정보

서버로는 **패키지 이름과 버전**, **Claude Code를 실행하는 Node.js 버전**, **프로젝트가 지정한 Node.js 버전**(과 그 값을 읽은 파일)을 보낸다. 프로젝트 버전은 프로젝트 폴더의 `.nvmrc` → `.node-version` → `package.json` `volta.node` → `engines.node` 중 처음 있는 것에서 읽고, 그 값을 버전으로 읽을 수 없으면 보내지 않는다. 소스 코드, 파일 경로, 프로젝트 이름은 보내지 않는다.
서버가 응답하지 않거나 로그인하지 않았으면 검사를 건너뛰고, 작업은 그대로 진행된다.

## 데이터 출처

[OSV](https://osv.dev)의 npm 데이터, [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) 목록([피드](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)), [Node.js Security Working Group](https://github.com/nodejs/security-wg)의 Node.js 코어 취약점과 [nodejs/Release](https://github.com/nodejs/Release)의 지원 종료일을 쓴다. 취약점 ID나 별칭(CVE)이 KEV에 있으면 known exploited로 표시한다.

| ID | 출처 | 라이선스 |
|---|---|---|
| `GHSA-…` | [GitHub Advisory Database](https://github.com/github/advisory-database) | [CC-BY 4.0](https://creativecommons.org/licenses/by/4.0/) |
| `MAL-…` | [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages) | [Apache-2.0](https://github.com/ossf/malicious-packages/blob/main/LICENSE) |
| known exploited | [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | [CC0 1.0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt) |
| Node.js `CVE-…`·`NSWG-COR-…` | [nodejs/security-wg](https://github.com/nodejs/security-wg) (`vuln/core`) | [MIT](https://github.com/nodejs/security-wg/blob/main/LICENSE.md) |
| Node.js 지원 종료 | [nodejs/Release](https://github.com/nodejs/Release) (`schedule.json`) | 라이선스 파일 없음(사실 정보인 릴리스 일정) |

## 라이선스

[MIT](LICENSE)
