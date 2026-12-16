# KEV fixture

- `known_exploited_vulnerabilities.json`: 실제 CISA KEV 피드
  (https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json, 2026-12-16 받음, catalogVersion 2026.12.15)에서
  항목 3개(`CVE-2021-44228`, 그리고 피드 맨 앞 두 개를 그 뒤에)만 남기고 나머지를 지웠다. 남긴 항목의 내용과 최상위 필드는 그대로이고 `count`만 남긴 건수로 바꿨다.
  출처는 CISA Known Exploited Vulnerabilities Catalog다.
