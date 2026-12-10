-- vulnwatch 서버 전용 role·database. 운영도 전용 role·database로 격리하므로 로컬도 같은 구조로 둔다.
-- postgres 이미지는 /docker-entrypoint-initdb.d를 데이터 디렉터리가 비어 있을 때(새 볼륨)만 실행한다.
-- 기존 볼륨이 있으면 이 파일은 돌지 않는다. 반영하려면 `pnpm docker:down`(볼륨 삭제) 후 `pnpm docker:up`.
-- CI는 서비스 컨테이너에 이 파일을 마운트할 수 없어 .github/workflows/ci.yml이 같은 파일을 psql로 실행한다.
CREATE ROLE vulnwatch LOGIN PASSWORD '1234';
CREATE DATABASE vulnwatch OWNER vulnwatch;
