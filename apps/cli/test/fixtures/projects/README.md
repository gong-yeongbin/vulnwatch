# 매니저별 샘플 프로젝트 fixture

다섯 폴더는 같은 `package.json.txt`(@types/node 20.11.0, express 4.21.2, lodash 4.17.20, `lodash-alias`→`npm:lodash@4.17.21`,
react 18.2.0, 피어 의존성이 있는 use-sync-external-store 1.2.0)로 각 매니저를 돌려 만든 lock이다.
파일 이름 끝의 `.txt`는 저장소의 의존성 스캐너가 실제 lock으로 읽지 않게 붙였다. 테스트가 임시 폴더에 원래 이름으로 복사해 쓴다.

| 폴더 | 매니저 | 명령 |
|---|---|---|
| `npm` | npm 11.21.3 | `npm install --package-lock-only --ignore-scripts` |
| `pnpm` | pnpm 10.13.1 (lockfile v9) | `pnpm install --lockfile-only --ignore-scripts` |
| `yarn-classic` | yarn 1.22.22 | `yarn install --ignore-scripts` |
| `yarn-berry` | yarn 4.9.2 | `yarn-classic`의 yarn.lock을 복사해 `YARN_ENABLE_SCRIPTS=0 yarn install --mode=update-lockfile`(v1에서 옮겨 같은 해석 결과를 유지한다. 새로 해석하면 전이 의존성 버전이 달라진다) |
| `bun` | bun 1.4.5 (`bun.lock`) | `bun install --lockfile-only --ignore-scripts` |

- 다섯 lock에서 같은 이름·버전 집합이 나와야 한다(중복 제거 기준).
- 들어 있는 경우: 스코프 이름(`@types/node`), `npm:` 별칭, 피어 접미사(pnpm `use-sync-external-store@1.2.0(react@18.2.0)`),
  한 항목에 여러 범위(yarn `unpipe@1.0.0, unpipe@~1.0.0`), 중첩 버전(`send`의 `ms@2.1.3`, bun `send/ms`).
