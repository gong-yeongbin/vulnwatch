# var.domain을 mecross ALB에 얹는다. ALB와 443 리스너는 mecross 것이고, 여기서는 인증서 하나·host 규칙 하나·타겟 그룹 하나만 붙인다.
# 인증서는 ALB와 같은 계정(A)에 있어야 하고, 검증 레코드는 호스팅 존이 있는 B(provider b)에 쓴다(dns.tf)

resource "aws_acm_certificate" "this" {
  domain_name       = var.domain
  validation_method = "DNS"

  lifecycle {
    create_before_destroy = true
  }
}

# 검증 레코드의 for_each 키는 변수에서 바로 아는 도메인 이름으로 두고 값만 인증서에서 찾는다(키를 apply 뒤에야 아는 값으로 두면 plan이 실패한다)
locals {
  acm_validation = { for dvo in aws_acm_certificate.this.domain_validation_options : dvo.domain_name => dvo }
}

resource "aws_route53_record" "acm_validation" {
  provider        = aws.b
  for_each        = toset([var.domain])
  zone_id         = data.aws_route53_zone.parent.zone_id
  name            = local.acm_validation[each.key].resource_record_name
  type            = local.acm_validation[each.key].resource_record_type
  ttl             = 60
  records         = [local.acm_validation[each.key].resource_record_value]
  allow_overwrite = true
}

resource "aws_acm_certificate_validation" "this" {
  certificate_arn         = aws_acm_certificate.this.arn
  validation_record_fqdns = [for r in aws_route53_record.acm_validation : r.fqdn]
}

# 리스너의 기본 인증서는 mecross 것. SNI로 인증서를 더한다
resource "aws_lb_listener_certificate" "this" {
  listener_arn    = data.aws_lb_listener.https.arn
  certificate_arn = aws_acm_certificate_validation.this.certificate_arn
}

resource "aws_lb_target_group" "this" {
  name        = var.name
  port        = local.container_port
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = local.vpc_id

  deregistration_delay = 30

  health_check {
    path                = "/health"
    matcher             = "200"
    interval            = 30
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }
}

# host 규칙. 리스너의 기본 동작(mecross-backend로 forward)보다 먼저 평가된다
resource "aws_lb_listener_rule" "this" {
  listener_arn = data.aws_lb_listener.https.arn
  priority     = var.listener_priority

  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.this.arn
  }

  condition {
    host_header {
      values = [var.domain]
    }
  }
}
