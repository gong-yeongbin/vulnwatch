-- MCP·브라우저 OAuth(인가 코드 + PKCE, DCR)를 쓰지 않는다(2026-12-11 결정). CLI 클라이언트만 남긴다.
-- DCR로 등록한 클라이언트를 지우면 그 리프레시 토큰도 함께 지워진다(ON DELETE CASCADE)
DELETE FROM "oauth_clients" WHERE "id" <> 'vulnwatch-cli';

ALTER TABLE "oauth_clients" DROP COLUMN "redirect_uris";
