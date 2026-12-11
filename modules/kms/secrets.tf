locals {
  # 凭据清单：name => 说明。name 参与凭据名 {prefix}/{env}/{name}。
  secret_defs = {
    db_password = {
      description = "数据库（PostgreSQL）应用账号口令"
    }
    redis_password = {
      description = "Redis 连接口令"
    }
    jwt_signing_key = {
      description = "JWT 签名密钥（HS256）"
    }
    qr_login_app_secret = {
      description = "扫码登录应用密钥"
    }
    alert_webhook_url = {
      description = "告警机器人 webhook 地址"
    }
  }

  # 可自动生成的凭据；调用方在 secret_values 里给了同名键时不再生成。
  generated_secret_names = setsubtract(
    toset(["db_password", "redis_password", "jwt_signing_key", "qr_login_app_secret"]),
    keys(nonsensitive(var.secret_values)),
  )

  # 最终写入凭据管家的值：生成值 < 调用方传入值 < alert_webhook_url
  secret_payload = merge(
    { for name in local.generated_secret_names : name => random_password.generated[name].result },
    { for name in keys(nonsensitive(var.secret_values)) : name => var.secret_values[name] },
    { alert_webhook_url = var.alert_webhook_url },
  )
}

resource "random_password" "generated" {
  for_each = local.generated_secret_names

  length  = var.generated_secret_length
  special = true
}

resource "alicloud_kms_secret" "this" {
  for_each = local.secret_defs

  secret_name                   = "${local.secret_name_prefix}${each.key}"
  description                   = each.value.description
  secret_data                   = local.secret_payload[each.key]
  version_id                    = "v1"
  encryption_key_id             = alicloud_kms_key.secrets.id
  recovery_window_in_days       = 30
  force_delete_without_recovery = false
  tags                          = local.tags
}
