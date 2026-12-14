# 빌려 쓰는 mecross 자원(A 계정)을 이름으로 찾는다. 만들지 않고 읽기만 한다

# VPC는 ALB에서 얻는다. 서브넷·SG·타겟 그룹은 어차피 ALB와 같은 VPC여야 한다
data "aws_lb" "a" {
  name = var.a.alb_name
}

locals {
  vpc_id = data.aws_lb.a.vpc_id
}

# 태스크를 두는 서브넷. mecross 태스크와 같은 단일 AZ(RDS·Valkey와 같은 AZ). NAT가 없어 공인 IP가 필요하다
data "aws_subnet" "app" {
  vpc_id = local.vpc_id
  filter {
    name   = "tag:Name"
    values = [var.a.app_subnet_name]
  }
}

# mecross 태스크의 보안 그룹을 그대로 쓴다(ALB→3001 인바운드, RDS·Valkey SG 허용 대상, egress 전체).
# A의 SG가 inline 규칙이라 여기서 규칙을 붙이면 A의 다음 apply가 지운다. 그래서 새 SG 대신 공유한다
data "aws_security_group" "app" {
  vpc_id = local.vpc_id
  name   = var.a.app_sg_name
}

data "aws_lb_listener" "https" {
  load_balancer_arn = data.aws_lb.a.arn
  port              = 443
}

data "aws_ecs_cluster" "a" {
  cluster_name = var.a.cluster_name
}

# 노드형 Valkey, TLS·AUTH 없음. primary 엔드포인트 하나로 접속한다
data "aws_elasticache_replication_group" "valkey" {
  replication_group_id = var.a.valkey_id
}

data "aws_db_instance" "postgres" {
  db_instance_identifier = var.a.rds_id
}

# GitHub OIDC 공급자는 A에 이미 있다(mecross·munjigi가 만듦). 계정당 URL 하나라 만들지 않고 찾는다. 배포 역할의 trust에 쓴다
data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}
