variable "region" {
  type    = string
  default = "cn-hangzhou"
}

variable "prefix" {
  type    = string
  default = "mbrspace"
}

variable "env" {
  type    = string
  default = "dev"
}

variable "rotation_interval" {
  type    = string
  default = "365d"
}

variable "app_role_name" {
  type    = string
  default = "mbrspace-dev-app"
}

variable "ops_role_name" {
  type    = string
  default = "mbrspace-dev-ops"
}

variable "alert_webhook_url" {
  type      = string
  sensitive = true
  default   = "https://alert-hook.invalid/webhook/mbrspace-dev"
}
