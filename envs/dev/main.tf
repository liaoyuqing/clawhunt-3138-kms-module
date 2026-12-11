terraform {
  required_version = ">= 1.5.0"

  required_providers {
    alicloud = {
      source  = "aliyun/alicloud"
      version = ">= 1.210, < 2.0"
    }
  }
}

provider "alicloud" {
  region = var.region
}

# dev 环境调用示例：全部为虚构值，不含任何真实账号、企业或个人信息。
module "kms" {
  source = "../../modules/kms"

  prefix            = var.prefix
  env               = var.env
  rotation_interval = var.rotation_interval
  app_role_name     = var.app_role_name
  ops_role_name     = var.ops_role_name
  alert_webhook_url = var.alert_webhook_url
  region            = var.region

  tags = {
    project = "member-space"
  }
}
