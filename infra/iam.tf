# IAM 역할 둘. execution(ECS 에이전트: 이미지 pull·로그·SSM 주입), task(앱 코드).
# 이름이 mecrosspro-* 라 mecrosspro-terraform 역할의 IAM 범위 안이다. GitHub Actions 배포 역할은 CI/CD 단계에서 더한다

data "aws_iam_policy_document" "ecs_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "execution" {
  name               = "${var.name}-ecs-execution"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

data "aws_iam_policy_document" "execution_secrets" {
  statement {
    actions   = ["ssm:GetParameters"]
    resources = values(local.secret_arns)
  }
}

resource "aws_iam_role_policy" "execution_secrets" {
  name   = "read-ssm-secrets"
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.execution_secrets.json
}

# 앱 코드가 AWS API를 부르지 않아 권한이 없다. 나중에 필요해질 때 정책을 붙인다
resource "aws_iam_role" "task" {
  name               = "${var.name}-ecs-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

# ── deploy (GitHub Actions) ───────────────────────────────────────────────────
# deploy.yml이 OIDC로 assume한다. main의 production 환경에서만. 권한은 이 저장소 push, 마이그레이션 run-task, 이 서비스 갱신뿐이다.
# 인프라(Terraform)는 CI가 건드리지 않고 로컬에서 직접 apply한다. 그래서 이 역할에는 IAM·ALB·SSM 같은 인프라 권한이 없다

data "aws_iam_policy_document" "deploy_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [data.aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    # 이 저장소의 sub는 불변 형식(repo:<소유자>@<ID>/<저장소>@<ID>)이다. 이름이 바뀌거나 같은 이름을 다른 사람이 만들어도 ID가 달라 통과하지 못한다.
    # environment를 쓰는 job의 sub 형식이고, 이름 자리는 *로 두고 소유자 ID·저장소 ID에만 묶는다(StringLike)
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repo}:environment:production"]
    }
  }
}

resource "aws_iam_role" "deploy" {
  name               = "${var.name}-github-actions"
  assume_role_policy = data.aws_iam_policy_document.deploy_trust.json
}

locals {
  ecs_arn_prefix = "arn:aws:ecs:${var.region}:${local.a_account_id}"
}

data "aws_iam_policy_document" "deploy" {
  # 로그인 토큰은 리소스를 못 좁힌다
  statement {
    sid       = "EcrLogin"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }
  # push와 latest 재태그(BatchGetImage → PutImage)
  statement {
    sid = "EcrPush"
    actions = [
      "ecr:BatchCheckLayerAvailability", "ecr:GetDownloadUrlForLayer", "ecr:BatchGetImage",
      "ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload", "ecr:PutImage",
    ]
    resources = [aws_ecr_repository.this.arn]
  }
  # 마이그레이션 태스크만, mecross 클러스터에서만 띄울 수 있다
  statement {
    sid       = "RunMigrate"
    actions   = ["ecs:RunTask"]
    resources = ["${local.ecs_arn_prefix}:task-definition/${var.name}-migrate:*"]
    condition {
      test     = "ArnEquals"
      variable = "ecs:cluster"
      values   = [data.aws_ecs_cluster.a.arn]
    }
  }
  # wait tasks-stopped. 태스크 ARN은 ID만 달라 클러스터 단위로 연다
  statement {
    sid       = "WatchTasks"
    actions   = ["ecs:DescribeTasks"]
    resources = ["${local.ecs_arn_prefix}:task/${var.a.cluster_name}/*"]
  }
  statement {
    sid       = "UpdateService"
    actions   = ["ecs:UpdateService", "ecs:DescribeServices"]
    resources = ["${local.ecs_arn_prefix}:service/${var.a.cluster_name}/${var.name}"]
  }
  # run-task가 태스크 정의의 execution 역할을 ECS에 넘긴다(마이그레이션 태스크는 task 역할이 없다)
  statement {
    sid       = "PassRolesToTasks"
    actions   = ["iam:PassRole"]
    resources = [aws_iam_role.execution.arn]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["ecs-tasks.amazonaws.com"]
    }
  }
  # 마이그레이션 출력을 워크플로 로그에 그대로 보인다
  statement {
    sid       = "ReadMigrateLogs"
    actions   = ["logs:GetLogEvents"]
    resources = ["${aws_cloudwatch_log_group.migrate.arn}:*"]
  }
}

resource "aws_iam_role_policy" "deploy" {
  name   = "${var.name}-github-actions"
  role   = aws_iam_role.deploy.id
  policy = data.aws_iam_policy_document.deploy.json
}
