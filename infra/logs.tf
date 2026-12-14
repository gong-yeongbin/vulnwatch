# ECS 로그 그룹. 이름은 mecrosspro-terraform의 /ecs/mecrosspro-* 범위 안이다.
# 서버는 수집 실행 시각을 기록하지 않으므로(ARCHITECTURE.md) 04:00 수집이 돌았는지는 여기 로그로 본다
resource "aws_cloudwatch_log_group" "this" {
  name              = "/ecs/${var.name}"
  retention_in_days = 14
}

# 마이그레이션 태스크는 따로 둬서 배포 워크플로가 실패 원인을 바로 꺼내 보인다
resource "aws_cloudwatch_log_group" "migrate" {
  name              = "/ecs/${var.name}-migrate"
  retention_in_days = 14
}
