# ECS 서비스 하나(태스크 1개 = 컨테이너 1개)와 마이그레이션 태스크 정의. 클러스터·서브넷·보안 그룹은 mecross 것을 빌린다.
# 서버는 Node 프로세스 하나다(API와 04:00 OSV 수집 스케줄러가 같이 돈다). 수집 중복은 Valkey 락이 막으므로 태스크를 늘려도 안전하지만 1개로 시작한다

locals {
  container_port = 3001
  image          = "${aws_ecr_repository.this.repository_url}:latest"

  environment = {
    NODE_ENV             = "production"
    PORT                 = tostring(local.container_port)
    LOG_LEVEL            = "info"
    VULNWATCH_PUBLIC_URL = local.public_url
    GOOGLE_CLIENT_ID     = var.google_client_id
    # A Valkey는 TLS·AUTH 없음. DB 번호로 mecross·munjigi와 키를 나눈다
    REDIS_URL = "redis://${data.aws_elasticache_replication_group.valkey.primary_endpoint_address}:6379/${var.redis_db}"
  }

  container_environment = [for k, v in local.environment : { name = k, value = v }]
  container_secrets     = [for k, arn in local.secret_arns : { name = k, valueFrom = arn }]
}

# Graviton(ARM64). 이미지는 arm64로 빌드한다(Dockerfile --platform=linux/arm64)
resource "aws_ecs_task_definition" "this" {
  family                   = var.name
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.cpu
  memory                   = var.memory
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "ARM64"
  }

  container_definitions = jsonencode([
    {
      name      = "api"
      image     = local.image
      essential = true
      portMappings = [
        { containerPort = local.container_port, protocol = "tcp" }
      ]
      environment = local.container_environment
      secrets     = local.container_secrets
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.this.name
          "awslogs-region"        = var.region
          "awslogs-stream-prefix" = "api"
        }
      }
    },
  ])
}

# prisma migrate deploy 한 번 돌리고 끝나는 태스크. 배포 워크플로가 서비스 갱신 전에 run-task로 띄운다. DATABASE_URL만 필요하다.
# :migrate 이미지는 Prisma CLI를 포함해야 한다(런타임 이미지와 별도 타깃)
resource "aws_ecs_task_definition" "migrate" {
  family                   = "${var.name}-migrate"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 512
  execution_role_arn       = aws_iam_role.execution.arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "ARM64"
  }

  container_definitions = jsonencode([
    {
      name      = "migrate"
      image     = "${aws_ecr_repository.this.repository_url}:migrate"
      essential = true
      secrets = [
        { name = "DATABASE_URL", valueFrom = local.secret_arns.DATABASE_URL }
      ]
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.migrate.name
          "awslogs-region"        = var.region
          "awslogs-stream-prefix" = "migrate"
        }
      }
    },
  ])
}

resource "aws_ecs_service" "this" {
  name            = var.name
  cluster         = data.aws_ecs_cluster.a.arn
  task_definition = aws_ecs_task_definition.this.arn
  desired_count   = 1
  launch_type     = "FARGATE"

  health_check_grace_period_seconds = 60

  # mecross 태스크와 같은 서브넷·SG. NAT가 없어 공인 IP로 나간다(ECR pull, OSV 다운로드, Google OAuth)
  network_configuration {
    subnets          = [data.aws_subnet.app.id]
    security_groups  = [data.aws_security_group.app.id]
    assign_public_ip = true
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.this.arn
    container_name   = "api"
    container_port   = local.container_port
  }

  # 새 태스크가 계속 죽으면 배포를 멈추고 이전 태스크 정의로 되돌린다
  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  # 타겟 그룹이 리스너 규칙으로 ALB에 붙은 뒤에 서비스를 만들어야 한다
  depends_on = [aws_lb_listener_rule.this]
}
