# Node.js fixture

- `index.json`: 실제 nodejs/security-wg 코어 취약점 목록
  (https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json, 2026-12-22 받음, 204건)에서
  항목 7개(`1`·`2`·`4`·`6`·`8`·`45`·`204`)만 남기고 나머지를 지웠다. 남긴 항목의 내용은 그대로다.
  severity 다섯 값(critical·high·medium·low·unknown), CVE가 빈 항목(`2`), patched에 없는 메이저가 있는 항목(`1`의 5.x), 최근 항목(`204`)을 고른 것이다.
  출처는 nodejs/security-wg(MIT)다.
- `schedule.json`: 실제 nodejs/Release 일정
  (https://raw.githubusercontent.com/nodejs/Release/main/schedule.json, 2026-12-22 받음)에서 `v18`·`v20`·`v22`·`v24`·`v26`만 남겼다. 내용은 그대로다.
  출처는 nodejs/Release다(저장소에 라이선스 파일이 없다. 메이저별 날짜라는 사실 정보만 쓴다).
