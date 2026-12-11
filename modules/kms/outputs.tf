output "cmk_ids" {
  description = "三个主密钥的 KeyId。"
  value = {
    data    = alicloud_kms_key.data.id
    app     = alicloud_kms_key.app.id
    secrets = alicloud_kms_key.secrets.id
  }
}

output "cmk_aliases" {
  description = "三个主密钥的别名，形如 alias/{prefix}-{env}-{用途}。"
  value = {
    data    = alicloud_kms_alias.data.alias_name
    app     = alicloud_kms_alias.app.alias_name
    secrets = alicloud_kms_alias.secrets.alias_name
  }
}

output "secret_names" {
  description = "凭据名清单，形如 {prefix}/{env}/{name}。"
  value = {
    for name, secret in alicloud_kms_secret.this : name => secret.secret_name
  }
}

output "ram_policy_names" {
  description = "应用与运维两个自定义 RAM 策略名。"
  value = {
    app = alicloud_ram_policy.app.policy_name
    ops = alicloud_ram_policy.ops.policy_name
  }
}

output "ram_policy_documents" {
  description = "两份策略文档的最终 JSON（含真实密钥 ID，便于审计与本地复核）。"
  value = {
    app = local.app_policy_document
    ops = local.ops_policy_document
  }
}
