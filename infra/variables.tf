# infra/ 입력. A에 만드는 자원 이름은 name(mecrosspro-backend-1)에서 나오고, 빌려 쓰는 mecross 자원은 a 객체의 이름으로 찾는다
variable "region" {
  description = "A 계정에서 서버를 두는 리전. mecross 스택과 같다"
  type        = string
  default     = "ap-northeast-2"
}

variable "project" {
  description = "A 계정의 프로젝트 이름. mecrosspro-terraform 역할이 mecrosspro-* 이름과 /mecrosspro/* SSM 경로로 권한이 좁혀져 있어 이 접두사를 따른다"
  type        = string
  default     = "mecrosspro"
}

variable "name" {
  description = "서비스 이름. ECR·로그 그룹·IAM 역할·타겟 그룹·ECS 서비스 이름에 그대로 쓴다. project로 시작해야 한다"
  type        = string
  default     = "mecrosspro-backend-1"

  validation {
    condition     = startswith(var.name, "${var.project}-")
    error_message = "name은 project 접두사(mecrosspro-)로 시작해야 한다. A의 권한 경계가 이름으로 걸려 있다."
  }
}

variable "domain" {
  description = "서버 주소. Route 53 호스팅 존은 A에 새로 만들고, 상위 도메인(B)에서 이 이름으로 NS 위임을 한다. OAuth issuer·토큰 aud·Google 리디렉션 URI의 기준이다"
  type        = string
  default     = "vulnwatch.gong-yeongbin.com"
}

variable "google_client_id" {
  description = "vulnwatch 전용 Google OAuth 웹 클라이언트 ID. 비밀은 아니라 환경 변수로 넣는다. 시크릿은 SSM에 사람이 직접 넣는다(secrets.tf)"
  type        = string

  validation {
    condition     = var.google_client_id != ""
    error_message = "google_client_id가 비어 있다."
  }
}

variable "cpu" {
  description = "태스크 vCPU 단위(256=0.25). Node 프로세스 하나(API + 04:00 수집 스케줄러)라 munjigi(1024)보다 작게 시작한다"
  type        = number
  default     = 512
}

variable "memory" {
  description = "태스크 메모리(MiB). OSV 전체 적재(import-osv)는 별도 태스크로 돌리므로 여기에 포함하지 않는다"
  type        = number
  default     = 1024
}

variable "listener_priority" {
  description = "443 리스너의 host 규칙 우선순위. munjigi가 10을 쓴다"
  type        = number
  default     = 20
}

variable "redis_db" {
  description = "A Valkey의 DB 번호. mecross가 0, munjigi가 1을 쓴다. 키는 vulnwatch: 접두사가 붙지만 메모리·용량은 격리되지 않는다"
  type        = number
  default     = 2
}

variable "a" {
  description = "빌려 쓰는 A 계정(mecross) 자원. ID 대신 이름으로 찾아, A에서 이름이 바뀌면 plan이 실패해 바로 드러난다. VPC는 ALB의 것을 쓴다"
  type = object({
    app_subnet_name = string
    app_sg_name     = string
    alb_name        = string
    cluster_name    = string
    valkey_id       = string
    rds_id          = string
  })
  default = {
    app_subnet_name = "mecross-public-0"
    app_sg_name     = "mecross-app"
    alb_name        = "mecross-alb"
    cluster_name    = "mecross-cluster"
    valkey_id       = "mecross-valkey"
    rds_id          = "mecross-postgres"
  }
}

locals {
  public_url = "https://${var.domain}"
  # Postgres role·database 이름. 서비스 이름과 별개로 고정한다. munjigi가 role·database를 같은 이름(mecrosspro)으로 둔 것과 같은 방식
  db_name = "${var.project}1"
  # SSM 경로. mecrosspro-terraform의 /mecrosspro/* 안에 둔다
  ssm_prefix = "/${var.project}/${trimprefix(var.name, "${var.project}-")}/prod"
}
