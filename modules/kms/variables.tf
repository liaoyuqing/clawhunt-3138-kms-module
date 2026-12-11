variable "prefix" {
  type        = string
  description = "资源名前缀，参与别名 alias/{prefix}-{env}-{用途} 与凭据名 {prefix}/{env}/{name}。"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,15}$", var.prefix))
    error_message = "prefix 需为 2-16 位小写字母、数字或连字符，且以字母开头。"
  }
}

variable "env" {
  type        = string
  description = "环境短名（dev / staging / prod 等），参与别名与凭据名。"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,11}$", var.env))
    error_message = "env 需为 1-12 位小写字母、数字或连字符，且以字母开头。"
  }
}

variable "rotation_interval" {
  type        = string
  description = "主密钥自动轮换周期，形如 365d；平台允许 90d-2560d。"
  default     = "365d"

  validation {
    condition     = can(regex("^(9[0-9]|[1-9][0-9]{2}|1[0-9]{3}|2[0-5][0-9]{2})d$", var.rotation_interval))
    error_message = "rotation_interval 需为 90d-2560d 的字符串，例如 365d。"
  }
}

variable "app_role_name" {
  type        = string
  description = "应用 RAM 角色名：只解密/派生数据密钥，只能读本环境前缀凭据。角色本身由账号 IAM 统一创建，本模块只创建策略并绑定。"
}

variable "ops_role_name" {
  type        = string
  description = "运维 RAM 角色名：可管理密钥与凭据版本，但不可解密 cmk_app、不可读取凭据明文。"
}

variable "alert_webhook_url" {
  type        = string
  sensitive   = true
  description = "告警机器人 webhook 地址，由调用方传入后写入凭据管家（本模块不生成该值）。"
}

variable "secret_values" {
  type        = map(string)
  default     = {}
  sensitive   = true
  description = "调用方传入的凭据明文，键取 db_password / redis_password / jwt_signing_key / qr_login_app_secret / alert_webhook_url；未提供的键由 random_password 生成（告警 webhook 除外，必须经 alert_webhook_url 传入）。"
}

variable "secret_name_separator" {
  type        = string
  description = "凭据名分隔符。题面命名规则使用 /；若目标账号的 Secrets Manager 命名规则不接受斜杠，可改为 - 或 _。"
  default     = "/"

  validation {
    condition     = contains(["/", "-", "_"], var.secret_name_separator)
    error_message = "secret_name_separator 只能是 /、- 或 _。"
  }
}

variable "generated_secret_length" {
  type        = number
  description = "random_password 生成的凭据长度（random provider 用 crypto/rand 生成）。"
  default     = 48

  validation {
    condition     = var.generated_secret_length >= 16 && var.generated_secret_length <= 64
    error_message = "generated_secret_length 需在 16-64 之间。"
  }
}

variable "region" {
  type        = string
  description = "KMS 所在地域，用于拼 RAM 策略里的资源 ARN。"
  default     = "cn-hangzhou"
}

variable "account_id" {
  type        = string
  description = "阿里云账号 ID，用于收紧 RAM 策略 ARN 的账号段；留空时账号段为 *，资源边界仍由具体密钥 ID 与 {prefix}/{env}/ 前缀约束。"
  default     = ""
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "附加到主密钥与凭据上的标签。"
}
