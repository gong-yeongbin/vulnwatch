# infra/의 Terraform·provider 버전과 state 위치
terraform {
  required_version = "~> 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    # 암호화 키·DB 비밀번호 생성(random_bytes는 3.6부터)
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }

  # state는 B 계정의 vulnwatch 전용 버킷(vulnwatch-tfstate-<B 계정 ID>)에 둔다. munjigi 버킷과 분리해 시크릿이 든 state의 접근을 나눈다.
  # 버킷은 Terraform으로 만들 수 없어(자기 state를 둘 곳이 없다) 한 번 CLI로 만든다. 버킷 이름과 자격 증명은 init 때 넘긴다:
  #   terraform init -backend-config="bucket=<TFSTATE_BUCKET>" -backend-config="profile=<B 프로필>"
  backend "s3" {
    key          = "vulnwatch/terraform.tfstate"
    region       = "ap-northeast-2"
    use_lockfile = true
  }
}
