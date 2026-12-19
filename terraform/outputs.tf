output "account_id" {
  description = "Account the plan was evaluated against (verify this is 8954••••1107 before any apply)."
  value       = data.aws_caller_identity.current.account_id
}

output "instance_id" {
  description = "Lab instance ID (populated only after an approved apply)."
  value       = aws_instance.app.id
}

output "app_url" {
  description = "App URL reachable only from operator_cidr (populated only after an approved apply)."
  value       = "http://${aws_instance.app.public_dns}:${var.app_port}/"
}

output "log_group" {
  description = "CloudWatch log group receiving container logs."
  value       = aws_cloudwatch_log_group.app.name
}

output "security_group_id" {
  description = "Lab security group ID."
  value       = aws_security_group.app.id
}
