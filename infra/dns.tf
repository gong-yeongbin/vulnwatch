# 서브도메인 위임. 상위 도메인(gong-yeongbin.com)의 호스팅 존은 B에 있다. A에 var.domain 이름의 존을 만들고,
# B에는 이 존의 NS 레코드 4줄(output name_servers)을 한 번만 넣는다. 그 뒤 인증서 검증·ALB 레코드는 모두 A 안에서 끝난다.
#
# 첫 apply는 두 단계다. 위임 전에는 ACM 검증이 끝나지 않아 apply가 멈춘다.
#   1) terraform apply -target=aws_route53_zone.this  → output name_servers를 B 존에 NS 레코드로 등록
#   2) terraform apply                                 → 인증서 검증 이후 전부
resource "aws_route53_zone" "this" {
  name = var.domain
}

resource "aws_route53_record" "app" {
  zone_id = aws_route53_zone.this.zone_id
  name    = var.domain
  type    = "A"

  alias {
    name                   = data.aws_lb.a.dns_name
    zone_id                = data.aws_lb.a.zone_id
    evaluate_target_health = false
  }
}
