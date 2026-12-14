# 운영 시크릿. SSM SecureString에 넣고 ECS가 태스크 시작 때 주입한다. 경로는 /mecrosspro/ 아래(A의 권한 범위).
# 자동 생성하는 값은 state(B 버킷, 암호화·비공개)에도 남는다.

resource "random_password" "db" {
  length  = 32
  special = false # URL에 그대로 들어가야 해서 영숫자만
}

# 서명 키(ES256 개인 키)를 DB에 감싸는 AES-256-GCM 키(base64 32바이트). 바꾸면 저장된 서명 키를 못 읽고 발급된 토큰이 모두 무효가 되므로 destroy를 막는다
resource "random_bytes" "encryption_key" {
  length = 32

  lifecycle {
    prevent_destroy = true
  }
}

# role·database는 Terraform이 못 만든다(RDS가 비공개 서브넷). outputs의 db_role_sql을 A bastion에서 한 번 실행한다.
# sslmode=no-verify: RDS Postgres 17은 SSL을 강제하고 pg의 require는 RDS CA를 검증해 실패한다. mecross·munjigi와 같은 선택
resource "aws_ssm_parameter" "database_url" {
  name  = "${local.ssm_prefix}/DATABASE_URL"
  type  = "SecureString"
  value = "postgresql://${local.db_name}:${random_password.db.result}@${data.aws_db_instance.postgres.address}:${data.aws_db_instance.postgres.port}/${local.db_name}?sslmode=no-verify"
}

resource "aws_ssm_parameter" "encryption_key" {
  name  = "${local.ssm_prefix}/VULNWATCH_KEY_ENCRYPTION_KEY"
  type  = "SecureString"
  value = random_bytes.encryption_key.base64
}

# Google이 발급하는 값이라 Terraform이 만들 수 없다. 껍데기만 만들고 값은 사람이 콘솔·CLI로 넣는다(이후 apply가 덮어쓰지 않는다)
resource "aws_ssm_parameter" "google_client_secret" {
  name  = "${local.ssm_prefix}/GOOGLE_CLIENT_SECRET"
  type  = "SecureString"
  value = "REPLACE_ME"

  lifecycle {
    ignore_changes = [value]
  }
}

locals {
  # 컨테이너 secrets(name → SSM ARN). execution 역할의 ssm:GetParameters 범위도 이 셋이다
  secret_arns = {
    DATABASE_URL                 = aws_ssm_parameter.database_url.arn
    VULNWATCH_KEY_ENCRYPTION_KEY = aws_ssm_parameter.encryption_key.arn
    GOOGLE_CLIENT_SECRET         = aws_ssm_parameter.google_client_secret.arn
  }
}
