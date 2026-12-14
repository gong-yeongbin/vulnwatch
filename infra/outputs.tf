# 첫 apply의 1단계 뒤 이 값을 B의 상위 도메인 존에 NS 레코드(이름: var.domain)로 등록한다
output "name_servers" {
  value = aws_route53_zone.this.name_servers
}

output "ecr_repository_url" {
  value = aws_ecr_repository.this.repository_url
}

output "public_url" {
  value = local.public_url
}

# Google 콘솔의 승인된 리디렉션 URI
output "google_redirect_uri" {
  value = "${local.public_url}/auth/google/callback"
}

# A bastion에서 psql로 한 번 실행한다. 비밀번호는 SSM의 DATABASE_URL 값에 들어 있다(값은 이 출력에 없다)
output "db_role_sql" {
  value = "CREATE ROLE ${local.db_name} LOGIN PASSWORD '<SSM ${local.ssm_prefix}/DATABASE_URL의 비밀번호>'; CREATE DATABASE ${local.db_name} OWNER ${local.db_name};"
}
