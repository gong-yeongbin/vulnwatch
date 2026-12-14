# 자원은 A 계정(mecross)에 만든다. 자격 증명은 실행하는 쪽의 AWS_PROFILE이고, 계정은 코드에 적지 않는다.
# 도메인의 Route 53 존이 있는 B에는 레코드만 쓴다(alias b, dns.tf·alb.tf)
provider "aws" {
  region = var.region

  # mecross 스택의 태그 규칙. A 콘솔에서 Project 태그로 구분한다
  default_tags {
    tags = {
      Project   = var.project
      Service   = var.name
      ManagedBy = "terraform"
    }
  }
}

# B 계정(호스팅 존). Route 53은 글로벌이라 리전은 무관하다. 프로필은 실행할 때 TF_VAR_b_profile로 넘긴다
provider "aws" {
  alias   = "b"
  region  = var.region
  profile = var.b_profile
}

data "aws_caller_identity" "a" {}

locals {
  a_account_id = data.aws_caller_identity.a.account_id
}
