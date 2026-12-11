locals {
  account_scope = var.account_id == "" ? "*" : var.account_id

  key_arns = {
    data    = "acs:kms:${var.region}:${local.account_scope}:key/${alicloud_kms_key.data.id}"
    app     = "acs:kms:${var.region}:${local.account_scope}:key/${alicloud_kms_key.app.id}"
    secrets = "acs:kms:${var.region}:${local.account_scope}:key/${alicloud_kms_key.secrets.id}"
  }

  secret_arn_prefix = "acs:kms:${var.region}:${local.account_scope}:secret/${local.secret_name_prefix}"

  policy_vars = {
    key_arn_data      = local.key_arns["data"]
    key_arn_app       = local.key_arns["app"]
    key_arn_secrets   = local.key_arns["secrets"]
    secret_arn_prefix = local.secret_arn_prefix
  }

  app_policy_document = templatefile("${path.module}/policies/app_policy.json.tftpl", local.policy_vars)
  ops_policy_document = templatefile("${path.module}/policies/ops_policy.json.tftpl", local.policy_vars)
}

resource "alicloud_ram_policy" "app" {
  policy_name     = "${local.name_prefix}-app-kms"
  policy_document = local.app_policy_document
  description     = "${local.name_prefix} 应用角色：KMS 解密与数据密钥 + 仅本环境前缀凭据读取"
}

resource "alicloud_ram_policy" "ops" {
  policy_name     = "${local.name_prefix}-ops-kms"
  policy_document = local.ops_policy_document
  description     = "${local.name_prefix} 运维角色：密钥与凭据版本管理，但禁止解密 cmk_app、禁止读取凭据明文"
}

resource "alicloud_ram_role_policy_attachment" "app" {
  policy_name = alicloud_ram_policy.app.policy_name
  policy_type = "Custom"
  role_name   = var.app_role_name
}

resource "alicloud_ram_role_policy_attachment" "ops" {
  policy_name = alicloud_ram_policy.ops.policy_name
  policy_type = "Custom"
  role_name   = var.ops_role_name
}
