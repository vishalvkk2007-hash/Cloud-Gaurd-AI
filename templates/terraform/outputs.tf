output "role_arn" {
  description = "The ARN of the cross-account IAM Role created for CloudGuardAI. Enter this into CloudGuardAI Connect AWS."
  value       = aws_iam_role.cloudguardai_role.arn
}

output "role_name" {
  description = "The name of the IAM Role."
  value       = aws_iam_role.cloudguardai_role.name
}

output "remediation_enabled" {
  description = "Whether active remediation controls are enabled."
  value       = var.enable_remediation_permissions
}
