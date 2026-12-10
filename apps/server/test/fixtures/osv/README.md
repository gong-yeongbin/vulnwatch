# OSV fixture

- `GHSA-p6mc-m468-83gw.json`, `MAL-2023-1.json`: 실제 OSV 레코드를 그대로 저장했다
  (https://osv-vulnerabilities.storage.googleapis.com/npm/<id>.json, 2026-12-10).
  GHSA는 GitHub Advisory Database(CC-BY 4.0), MAL-은 OpenSSF malicious-packages(Apache 2.0) 출처다.
- `INVALID-*.json`: 버려져야 하는 레코드(필수 필드 없음, npm 이름 규칙 위반).
- `all.zip`: 위 네 파일. `shrunk.zip`: `MAL-2023-1.json` 하나(급감 덤프). 다시 만들 때는 이 폴더에서
  `zip -X all.zip GHSA-p6mc-m468-83gw.json MAL-2023-1.json INVALID-*.json && zip -X shrunk.zip MAL-2023-1.json`.
