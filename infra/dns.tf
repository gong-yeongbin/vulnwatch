# 호스팅 존은 B에 있다(상위 도메인 gong-yeongbin.com). A에는 존을 만들지 않고, B 존에 레코드만 쓴다(munjigi와 같은 방식).
# 인증서는 ALB와 같은 계정(A)에서 발급하고(alb.tf), 그 검증 레코드와 서비스 레코드를 B 존에 쓴다.
# 그래서 apply 한 번에 A(기본 provider)와 B(alias b) 두 계정의 자격 증명이 필요하다
data "aws_route53_zone" "parent" {
  provider = aws.b
  name     = "${var.parent_domain}."
}

resource "aws_route53_record" "app" {
  provider = aws.b
  zone_id  = data.aws_route53_zone.parent.zone_id
  name     = var.domain
  type     = "A"

  alias {
    name                   = data.aws_lb.a.dns_name
    zone_id                = data.aws_lb.a.zone_id
    evaluate_target_health = false
  }
}
