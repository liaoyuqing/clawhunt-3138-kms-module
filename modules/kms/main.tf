locals {
  name_prefix = "${var.prefix}-${var.env}"

  # 凭据名前缀：{prefix}/{env}/，凭据全名为 {prefix}/{env}/{name}
  secret_name_prefix = "${var.prefix}${var.secret_name_separator}${var.env}${var.secret_name_separator}"

  tags = merge(var.tags, {
    module      = "kms"
    environment = var.env
    managed_by  = "terraform"
  })
}

# 三个对称主密钥：数据面、应用层字段、凭据管家。
# 统一开启自动轮换，删除一律走「计划删除」，等待期固定 30 天（等待期内可取消）。

resource "alicloud_kms_key" "data" {
  description            = "${local.name_prefix} 数据面主密钥：数据库与对象存储服务端加密"
  key_usage              = "ENCRYPT/DECRYPT"
  key_spec               = "Aliyun_AES_256"
  automatic_rotation     = "Enabled"
  rotation_interval      = var.rotation_interval
  pending_window_in_days = 30
  tags                   = local.tags
}

resource "alicloud_kms_key" "app" {
  description            = "${local.name_prefix} 应用层主密钥：TOTP 密钥、第三方访问令牌等字段级加密"
  key_usage              = "ENCRYPT/DECRYPT"
  key_spec               = "Aliyun_AES_256"
  automatic_rotation     = "Enabled"
  rotation_interval      = var.rotation_interval
  pending_window_in_days = 30
  tags                   = local.tags
}

resource "alicloud_kms_key" "secrets" {
  description            = "${local.name_prefix} 凭据管家主密钥：Secret 信封加密"
  key_usage              = "ENCRYPT/DECRYPT"
  key_spec               = "Aliyun_AES_256"
  automatic_rotation     = "Enabled"
  rotation_interval      = var.rotation_interval
  pending_window_in_days = 30
  tags                   = local.tags
}

# 别名 alias/{prefix}-{env}-{用途}

resource "alicloud_kms_alias" "data" {
  alias_name = "alias/${var.prefix}-${var.env}-data"
  key_id     = alicloud_kms_key.data.id
}

resource "alicloud_kms_alias" "app" {
  alias_name = "alias/${var.prefix}-${var.env}-app"
  key_id     = alicloud_kms_key.app.id
}

resource "alicloud_kms_alias" "secrets" {
  alias_name = "alias/${var.prefix}-${var.env}-secrets"
  key_id     = alicloud_kms_key.secrets.id
}