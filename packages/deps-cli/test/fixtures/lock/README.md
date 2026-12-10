# package-lock.json fixture

`package.json.txt`(lodash 4.17.20, express 4.21.2, @types/node 20.11.0)로 실제 npm 11.21.3을 돌려 만든 lock이다.

```
npm install --package-lock-only --ignore-scripts --lockfile-version=<1|2|3>
```

- `v3.json`, `v2.json`, `v1.json`: 같은 의존성의 lockfileVersion 3·2·1. 세 파일에서 같은 이름·버전 집합이 나와야 한다.
- v3에는 중첩 경로(`node_modules/send/node_modules/ms`)가 있다.
