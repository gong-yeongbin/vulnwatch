# Changelog

## [0.6.1](https://github.com/gong-yeongbin/vulnwatch/compare/v0.6.0...v0.6.1) (2026-12-30)


### Bug Fixes

* 로그인 만료·폐기 뒤 새 로그인이 적용되지 않던 문제 수정 ([466ef4e](https://github.com/gong-yeongbin/vulnwatch/commit/466ef4e4e857fc26db949ac3d344bfc78328d177))

## [0.6.0](https://github.com/gong-yeongbin/vulnwatch/compare/v0.5.0...v0.6.0) (2026-12-30)


### Features

* 취약점 데이터 갱신 뒤 첫 프롬프트에서 자동 재검사 ([9d61a80](https://github.com/gong-yeongbin/vulnwatch/commit/9d61a802346df357f36f564f322003f34873f49f))

## [0.5.0](https://github.com/gong-yeongbin/vulnwatch/compare/v0.4.0...v0.5.0) (2026-12-23)


### Features

* /vulnwatch:fix 스킬 추가로 취약 패키지 업그레이드 지원 ([f83f634](https://github.com/gong-yeongbin/vulnwatch/commit/f83f634447d28c63d73c3228d6c1cbdaf2ef4ce9))


### Bug Fixes

* Node.js 수집 결과를 운영 로그에 남기도록 수정 ([382f94a](https://github.com/gong-yeongbin/vulnwatch/commit/382f94a3a0aaac7415291c7ec5dc2d5a00c0b0d6))
* 이미 패치된 Node.js 버전을 취약으로 판정하던 오탐 수정 ([8d92495](https://github.com/gong-yeongbin/vulnwatch/commit/8d924950292867c8b9873c5b451d9d12e9292f07))

## [0.4.0](https://github.com/gong-yeongbin/vulnwatch/compare/v0.3.1...v0.4.0) (2026-12-22)


### Features

* Node.js 런타임 취약점·EOL 검사 추가 ([fff2028](https://github.com/gong-yeongbin/vulnwatch/commit/fff2028a9148c9ce2460cdab5e71857d59916573))

## [0.3.1](https://github.com/gong-yeongbin/vulnwatch/compare/v0.3.0...v0.3.1) (2026-12-21)


### Bug Fixes

* 운영 로그를 장애·수집 결과·warn/error만 남기도록 축소 ([e8a4a82](https://github.com/gong-yeongbin/vulnwatch/commit/e8a4a8268fa61ccfbe16d57e97537d7fbc01acfb))

## [0.3.0](https://github.com/gong-yeongbin/vulnwatch/compare/v0.2.2...v0.3.0) (2026-12-18)


### Features

* 서버 루트(GET /)를 GitHub 레포로 302 리디렉션 ([aaaff83](https://github.com/gong-yeongbin/vulnwatch/commit/aaaff830054816f6f798dcce2a7e24f686186570))

## [0.2.2](https://github.com/gong-yeongbin/vulnwatch/compare/v0.2.1...v0.2.2) (2026-12-17)


### Bug Fixes

* semver를 7.8.6으로 올려 ReDoS 취약점(GHSA-rfgr-cjwv-66j6) 대응 ([c232e49](https://github.com/gong-yeongbin/vulnwatch/commit/c232e497af3fba4ee56d1bf2442029a1b00766af))

## [0.2.1](https://github.com/gong-yeongbin/vulnwatch/compare/v0.2.0...v0.2.1) (2026-12-16)


### Bug Fixes

* 토큰 발급 때 해당 사용자의 만료된 refresh_tokens 행 삭제 ([e5e8a31](https://github.com/gong-yeongbin/vulnwatch/commit/e5e8a314e2d962ce9addd457893aa23a05f982f1))

## [0.2.0](https://github.com/gong-yeongbin/vulnwatch/compare/v0.1.2...v0.2.0) (2026-12-16)


### Features

* CISA KEV 피드 수집과 검사 결과의 known_exploited 표시·정렬 추가 ([a718fb6](https://github.com/gong-yeongbin/vulnwatch/commit/a718fb67a59530cf681e3036f965f78bf2a95f93))
