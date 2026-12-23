# vulnwatch

vulnwatch(JS 의존성 보안 검사 서버와 Claude Code 훅용 CLI) 전용 레포. pnpm + Turborepo 모노레포.

- `apps/server`: JS 의존성 보안 검사 서버(NestJS). 규칙은 `apps/server/CLAUDE.md`.
- `apps/cli`: `vulnwatch` CLI(서버의 클라이언트, esbuild 단일 번들). 규칙은 `apps/cli/README.md`.
- `apps/plugin`: Claude Code 플러그인(매니페스트·`hooks/hooks.json`·`commands/`(`/vulnwatch:login`·`/vulnwatch:status`·`/vulnwatch:scan`, 처리는 UserPromptSubmit 훅)·`skills/fix`(`/vulnwatch:fix`, 훅이 아니라 Claude가 처리)). MCP 서버는 두지 않는다(로그인은 훅이 안내하는 링크). build가 CLI 번들을 `bin/vulnwatch.js`로 복사한다. 마켓플레이스가 git을 그대로 설치하므로 번들도 커밋한다(CLI를 바꾸면 `pnpm build` 후 같은 커밋에 넣는다. CI가 소스와 다르면 실패시킨다).
- 배포: 이 레포는 마켓플레이스가 아니다. `gong-yeongbin-skills` 마켓플레이스가 `git-subdir` 형식으로 `apps/plugin`을 가리킨다(`vulnwatch@gong-yeongbin-skills`). 로컬 검증은 `claude --plugin-dir apps/plugin`으로 한다.
- `packages/{eslint-config,typescript-config}`: 공유 설정.
- `.github/workflows/ci.yml`: PR마다 아래 완료 기준 + 서버 e2e.
- `.github/workflows/release.yml`: release-please(`release-please-config.json`). main 커밋으로 릴리스 PR을 열고, 병합하면 태그 `v<버전>`과 GitHub 릴리스를 만든 뒤 `deploy.yml`을 불러 서버를 배포한다(main push만으로는 배포하지 않는다).
  버전은 플러그인·CLI 하나(`version.txt`·`plugin.json`·`apps/cli/package.json`)이고 커밋 type으로 정한다. 직접 올리지 않는다.

## 문서

구성 요소 관계와 데이터 흐름, 설계 결정의 이유는 루트 `ARCHITECTURE.md`.
계획은 루트 `munjigi-mcp-plan.pdf`. munjigi 레포에서 옮겨 온 문서라 옛 이름(munjigi, deps)을 쓴다.
단계별 작업·테스트 리스트는 `docs/tasks/deps-mvp*.md`, 작업 기록은 `_workspace/`. 계획 PDF와 함께 모두 로컬 전용이라 git에 올리지 않는다(`.gitignore`).

## 버전 동결

메이저를 올리지 않는다. Node 24, pnpm 10.13.1, NestJS 12, Vitest 4, ioredis 5, Prisma 7.

## 완료 기준

루트에서 `pnpm lint && pnpm check-types && pnpm build && pnpm test`. lint는 경고 0.
통합·e2e는 `pnpm docker:up`(postgres 17 + valkey 9.1, 호스트 포트 5433·6380) 뒤에 실행한다.
환경 변수를 추가하면 해당 앱의 `.env.example`과 루트 `turbo.json`의 `globalEnv`에 같이 넣는다.
구현 변경에는 테스트가 같은 커밋에 따라온다.
커버리지는 앱마다 4지표(lines·branches·functions·statements) 90% 이상. vitest `thresholds`가
`pnpm test`에서 강제하므로 미만이면 완료가 아니다. 임계값을 낮추거나 파일을 exclude에 넣어 맞추지 않는다.

## 커밋

제목은 `type: 한국어 요약` 한 줄(72자 이내), 이유·세부는 본문에 3줄 이내로 쓴다. 커밋은 사용자가 직접 한다. 메시지는 `commit-message` 스킬로 만들어 제안한다.
