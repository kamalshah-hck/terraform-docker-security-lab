variable "aws_region" {
  description = "AWS region for the lab. Matches Kamal's free-plan account home region."
  type        = string
  default     = "ap-southeast-2"
}

variable "operator_cidr" {
  description = "Operator public IP as a /32 (e.g. 203.0.113.10/32). The ONLY source allowed to reach the app port. Required — no default, and 0.0.0.0/0 is rejected."
  type        = string

  validation {
    condition     = can(regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}/32$", var.operator_cidr)) && var.operator_cidr != "0.0.0.0/32"
    error_message = "operator_cidr must be a single-host /32 IPv4 CIDR (your public IP). 0.0.0.0/0 and ranges are not allowed."
  }
}

variable "app_port" {
  description = "Port the containerised app listens on."
  type        = number
  default     = 8080

  validation {
    condition     = var.app_port >= 1024 && var.app_port <= 65535
    error_message = "app_port must be an unprivileged port (1024-65535)."
  }
}

variable "instance_type" {
  description = "EC2 instance type. t3.micro keeps the lab inside free-plan-friendly territory; verify credit impact in the plan review."
  type        = string
  default     = "t3.micro"
}

variable "vpc_id" {
  description = "Existing VPC to deploy into. Leave empty to use the account default VPC. This lab deliberately creates NO new VPC (ec2:CreateVpc was SCP-blocked in the prior lab)."
  type        = string
  default     = ""
}

variable "subnet_id" {
  description = "Existing subnet for the instance. Leave empty to use a default-VPC subnet. No subnet is created by this lab."
  type        = string
  default     = ""
}

variable "container_image" {
  description = "Digest-pinned reference to the BUILT secure-lab-app image in a registry Kamal controls (push it before any approved apply). The default base image alone will not serve the app."
  type        = string
  default     = "python:3.12.7-slim-bookworm"
}

variable "log_retention_days" {
  description = "CloudWatch log retention for the lab log group."
  type        = number
  default     = 14

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90], var.log_retention_days)
    error_message = "log_retention_days must be a valid CloudWatch retention value (1,3,5,7,14,30,60,90)."
  }
}

variable "lab_name" {
  description = "Name prefix applied to every lab resource so it is unmistakably separate from Sentinel-NHI resources."
  type        = string
  default     = "tf-docker-lab"
}
