# npm registry fixture

`lodash.json`은 `https://registry.npmjs.org/lodash` 응답에서 검사가 쓰는 필드(`dist-tags`, `versions`의 키, `time`)만
남기고 버전을 세 개로 줄인 것이다. 생성일(`time.created`)과 세 버전의 게시 시각은 실제 값이다.
테스트는 이 파일을 msw로 돌려준다. 자동 테스트에서 실제 registry를 부르지 않는다.
