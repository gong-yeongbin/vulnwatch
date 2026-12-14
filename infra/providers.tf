# 자원은 전부 A 계정(mecross)에 만든다. 자격 증명은 실행하는 쪽의 AWS_PROFILE이고, 계정은 코드에 적지 않는다.
# 도메인이 있는 B의 Route 53에는 쓰지 않는다. A에 서브도메인 존을 만들고 B에서는 NS 위임만 한 번 한다(dns.tf)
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

data "aws_caller_identity" "a" {}

locals {
  a_account_id = data.aws_caller_identity.a.account_id
}
