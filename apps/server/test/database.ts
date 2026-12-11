// 테스트 전용 database. 로컬 개발 서버가 쓰는 vulnwatch database와 나눠, 테스트가 개발 데이터(OSV 적재·서명 키·사용자)를 지우지 않게 한다
export const TEST_DATABASE = 'vulnwatch_test';
export const TEST_DATABASE_URL = `postgresql://postgres:1234@localhost:5433/${TEST_DATABASE}`;
// CREATE DATABASE는 다른 database에 접속해서 보낸다(postgres 이미지가 늘 만드는 기본 database)
export const ADMIN_DATABASE_URL = 'postgresql://postgres:1234@localhost:5433/postgres';
