# apps/cli

`vulnwatch` 명령. Claude Code 훅이 부르는 의존성 보안 검사 클라이언트다(`login`, `scan`, `status`).
esbuild로 `dist/vulnwatch.js` 한 파일에 번들하고 서버 의존성(NestJS·DB 드라이버)은 넣지 않는다.
npm에 올릴 패키지 이름은 배포 전에 정한다(그때까지 `private`).

## 명령

- `vulnwatch scan [폴더]`: 폴더(기본 현재 폴더)의 `package-lock.json`(v1·v2·v3)에서 이름·버전만 뽑아 서버에 검사를 맡긴다.
  문제 있는 패키지만 한 줄씩 출력하고, lock을 읽지 못하거나 서버가 응답하지 않으면 건너뛴다는 한 줄을 낸다. 종료 코드는 0이다.
- `vulnwatch login`: Device Flow로 로그인한다. 주소와 코드를 출력하고, 브라우저에서 Google 로그인 → 승인할 때까지 폴링한다(`slow_down`이면 간격 +5초).
  거부·만료면 안내를 내고 종료 코드 1.
- `vulnwatch status`: 서버 주소, 계정, 액세스 토큰 만료 시각, 저장 위치를 낸다(토큰 원문은 내지 않는다). 로그인하지 않았으면 종료 코드 1.
- `scan`은 토큰이 만료 60초 전이면 미리 재발급하고, 401이면 재발급 뒤 한 번만 다시 보낸다. 그래도 안 되면 `login` 안내를 내고 건너뛴다(종료 코드 0).

## 환경 변수

| 이름 | 기본값 | 설명 |
|---|---|---|
| `VULNWATCH_URL` | `https://vulnwatch.example.invalid` | 검사 서버 주소(운영 도메인을 정하면 기본값을 바꾼다). https만, http는 localhost만(로컬 개발: `http://localhost:3002`) |

## 규칙

- 서버로는 패키지 이름·버전만 보낸다(경로·파일 내용 금지). 프로젝트 식별은 `src/project-id.ts`의 해시만 쓴다(전송은 단계 5부터).
- 파싱 중 아무것도 실행하지 않는다. lock은 50MB 이하만 읽고, JSON의 `__proto__`·`constructor`·`prototype` 키는 버린다.
- 이름 규칙(`src/name.ts`)은 서버 `apps/server/src/common/npm/npm-name.ts`와 같아야 한다. 한쪽을 바꾸면 다른 쪽도 바꾼다.
- 서버 요청은 5초 제한, 200개씩. 실패하면 검사를 건너뛴다(fail-open).
- 토큰은 서버 주소별로 저장한다. macOS는 키체인(`security`, 서비스 `vulnwatch`). 토큰은 base64로 감싸 `security -i`의 stdin으로 넘긴다(명령 인자는 `ps`에 보인다).
  키체인을 쓸 수 없거나 다른 OS면 `~/.config/vulnwatch/credentials.json`(폴더 700, 파일 600). Linux secret-tool·keytar는 쓰지 않는다.
- OAuth 클라이언트 ID는 `vulnwatch-cli`(서버 마이그레이션이 넣는다). 계정 이메일은 액세스 토큰 payload에서 표시용으로만 읽는다.
