#!/usr/bin/env python3
"""KMS 模块的源码级语义断言。

用纯标准库解析仓库里的 Terraform / tfvars / Markdown 文本，断言：
  * 3 个主密钥、别名格式、自动轮换、删除等待期 30 天
  * 变量 prefix / env / rotation_interval / app_role_name / ops_role_name 与默认值
  * 凭据名规则 {prefix}/{env}/{name} 与 5 条凭据清单
  * envs/dev 调用示例把必需变量都传进了模块
  * README 的必需章节与两条回滚命令

只读文本，不联网、不调用 terraform、不需要云凭据；退出码 0 表示全部断言通过。
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[1]

EXPECTED_KEYS = {"data", "app", "secrets"}
EXPECTED_SECRET_NAMES = [
    "db_password",
    "redis_password",
    "jwt_signing_key",
    "qr_login_app_secret",
    "alert_webhook_url",
]
REQUIRED_VARIABLES = ["prefix", "env", "rotation_interval", "app_role_name", "ops_role_name"]


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def resource_blocks(text: str, resource_type: str) -> dict:
    blocks = {}
    pattern = re.compile(r'resource\s+"' + re.escape(resource_type) + r'"\s+"([A-Za-z0-9_-]+)"\s*\{')
    for match in pattern.finditer(text):
        name = match.group(1)
        index = match.end()
        depth = 1
        while index < len(text) and depth > 0:
            char = text[index]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
            index += 1
        blocks[name] = text[match.end() : index - 1]
    return blocks


def named_blocks(text: str, keyword: str) -> dict:
    blocks = {}
    pattern = re.compile(r"^" + re.escape(keyword) + r'\s+"([A-Za-z0-9_-]+)"\s*\{', re.MULTILINE)
    for match in pattern.finditer(text):
        index = match.end()
        depth = 1
        while index < len(text) and depth > 0:
            char = text[index]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
            index += 1
        blocks[match.group(1)] = text[match.end() : index - 1]
    return blocks


def attribute(block: str, name: str):
    match = re.search(r"^\s*" + re.escape(name) + r"\s*=\s*(.+?)\s*$", block, re.MULTILINE)
    return match.group(1).strip() if match else None


def days_from_interval(value: str) -> int:
    match = re.fullmatch(r'"([0-9]+)d"', value.strip())
    if not match:
        raise ValueError("rotation_interval 不是 <n>d 形式: %r" % value)
    return int(match.group(1))


def load_tfvars(path: Path) -> dict:
    parsed = {}
    for line in read_text(path).splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^([A-Za-z0-9_]+)\s*=\s*(.+?)\s*$", line)
        if match:
            parsed[match.group(1)] = match.group(2).strip().strip('"')
    return parsed


def check_repository(root: Path) -> list:
    checks = []

    def add(check_id, ok, message):
        checks.append({"id": check_id, "ok": bool(ok), "message": message})

    module_dir = root / "modules" / "kms"
    main_tf = read_text(module_dir / "main.tf")
    variables_tf = read_text(module_dir / "variables.tf")
    secrets_tf = read_text(module_dir / "secrets.tf")
    ram_tf = read_text(module_dir / "ram.tf")
    dev_main = read_text(root / "envs" / "dev" / "main.tf")
    tfvars = load_tfvars(root / "envs" / "dev" / "terraform.tfvars")
    readme = read_text(root / "README.md")

    keys = resource_blocks(main_tf, "alicloud_kms_key")
    add("keys.count", set(keys) == EXPECTED_KEYS, "alicloud_kms_key 资源 = %s（期望 %s）" % (sorted(keys), sorted(EXPECTED_KEYS)))

    for name in sorted(EXPECTED_KEYS & set(keys)):
        block = keys[name]
        add("key.%s.automatic_rotation" % name, attribute(block, "automatic_rotation") == '"Enabled"', "automatic_rotation = %s" % attribute(block, "automatic_rotation"))
        add("key.%s.rotation_interval" % name, attribute(block, "rotation_interval") == "var.rotation_interval", "rotation_interval = %s" % attribute(block, "rotation_interval"))
        add("key.%s.pending_window" % name, attribute(block, "pending_window_in_days") == "30", "pending_window_in_days = %s" % attribute(block, "pending_window_in_days"))
        add("key.%s.key_spec" % name, attribute(block, "key_spec") == '"Aliyun_AES_256"', "key_spec = %s" % attribute(block, "key_spec"))
        add("key.%s.key_usage" % name, attribute(block, "key_usage") == '"ENCRYPT/DECRYPT"', "key_usage = %s" % attribute(block, "key_usage"))

    variables = named_blocks(variables_tf, "variable")
    for name in REQUIRED_VARIABLES:
        add("var.%s" % name, name in variables, "variable %r %s" % (name, "存在" if name in variables else "缺失"))

    rotation_default = attribute(variables.get("rotation_interval", ""), "default") or ""
    try:
        rotation_days = days_from_interval(rotation_default)
    except ValueError:
        rotation_days = 0
    add("var.rotation_interval.default", rotation_days > 0, "rotation_interval 默认 = %s（%d 天 > 0）" % (rotation_default or "<缺失>", rotation_days))
    add("var.rotation_interval.default_365", rotation_days == 365, "default 是否 365 天：%s" % (rotation_days == 365))

    aliases = resource_blocks(main_tf, "alicloud_kms_alias")
    add("aliases.count", set(aliases) == EXPECTED_KEYS, "alicloud_kms_alias 资源 = %s" % sorted(aliases))
    for name in sorted(EXPECTED_KEYS & set(aliases)):
        expected = '"alias/${var.prefix}-${var.env}-%s"' % name
        add("alias.%s.format" % name, attribute(aliases[name], "alias_name") == expected, "alias_name = %s" % attribute(aliases[name], "alias_name"))

    prefix_line = re.search(r"^\s*secret_name_prefix\s*=\s*(.+)$", main_tf, re.MULTILINE)
    add(
        "secrets.name_prefix_template",
        bool(prefix_line) and all(part in prefix_line.group(1) for part in ["var.prefix", "var.env", "var.secret_name_separator"]),
        "secret_name_prefix = %s" % (prefix_line.group(1).strip() if prefix_line else "<缺失>"),
    )

    secret_name_line = re.search(r"^\s*secret_name\s*=\s*(.+)$", secrets_tf, re.MULTILINE)
    add(
        "secrets.secret_name_template",
        bool(secret_name_line) and "local.secret_name_prefix" in secret_name_line.group(1) and "each.key" in secret_name_line.group(1),
        "alicloud_kms_secret.secret_name = %s" % (secret_name_line.group(1).strip() if secret_name_line else "<缺失>"),
    )

    inventory_path = root / "docs" / "secret-inventory.csv"
    inventory_names = []
    if inventory_path.exists():
        rows = [line for line in read_text(inventory_path).splitlines() if line.strip() and not line.startswith("name,")]
        inventory_names = [row.split(",")[0] for row in rows]
    add("secrets.inventory", inventory_names == EXPECTED_SECRET_NAMES, "docs/secret-inventory.csv 行 = %s" % inventory_names)

    for name in EXPECTED_SECRET_NAMES:
        add("secrets.def.%s" % name, name in secrets_tf, "secrets.tf 包含凭据名 %r" % name)

    add("secrets.alert_webhook_wired", "alert_webhook_url = var.alert_webhook_url" in secrets_tf, "告警 webhook 由变量传入")
    for name in ["db_password", "redis_password", "jwt_signing_key", "qr_login_app_secret"]:
        add("secrets.generated.%s" % name, name in secrets_tf, "凭据 %r 可由 random_password 生成" % name)
    add("secrets.random_password", 'resource "random_password" "generated"' in secrets_tf, "使用 random_password 生成凭据")
    add("secrets.caller_override", "var.secret_values" in secrets_tf, "调用方可通过 secret_values 覆盖凭据值")

    add("ram.app_policy_template", "policies/app_policy.json.tftpl" in ram_tf, "应用策略模板已引用")
    add("ram.ops_policy_template", "policies/ops_policy.json.tftpl" in ram_tf, "运维策略模板已引用")
    add("ram.app_attachment", "alicloud_ram_role_policy_attachment" in ram_tf and "var.app_role_name" in ram_tf, "应用角色绑定使用 app_role_name")
    add("ram.ops_attachment", "var.ops_role_name" in ram_tf, "运维角色绑定使用 ops_role_name")

    ops_template = read_text(module_dir / "policies" / "ops_policy.json.tftpl")
    add("ram.ops_no_explicit_deny", '"Deny"' not in ops_template, "运维策略没有 Effect=Deny 语句（只用 Allow，未授予即拒绝）")
    decrypt_tokens = [token for token in ("kms:Decrypt", "kms:GenerateDataKey", "kms:ReEncrypt") if token in ops_template]
    add("ram.ops_no_decrypt_grant", not decrypt_tokens, "运维策略 Allow 里不含解密类动作（命中=%s）" % (decrypt_tokens or "无"))

    for name in REQUIRED_VARIABLES:
        add("dev.passes.%s" % name, ("var.%s" % name) in dev_main, "envs/dev 传入了 %s" % name)
    add("dev.tfvars.prefix", bool(tfvars.get("prefix")), "tfvars prefix = %r" % tfvars.get("prefix"))
    add("dev.tfvars.env", tfvars.get("env") == "dev", "tfvars env = %r" % tfvars.get("env"))
    try:
        dev_rotation_days = days_from_interval('"%s"' % tfvars.get("rotation_interval", ""))
    except ValueError:
        dev_rotation_days = 0
    add("dev.tfvars.rotation", dev_rotation_days > 0, "tfvars rotation_interval = %r" % tfvars.get("rotation_interval"))

    for heading_id, heading in [
        ("keys", "## 2. 三个主密钥"),
        ("evidence", "## 7. AC 对应证据"),
        ("cancel", "## 8. 回滚：取消计划删除"),
        ("version", "## 9. 回滚：凭据版本回退"),
    ]:
        add("readme.heading.%s" % heading_id, heading in readme, "README 含标题 %r" % heading)

    add("readme.cancel_delete_cmd", "aliyun kms CancelKeyDeletion" in readme, "README 含取消删除命令")
    add("readme.rollback_cmd", "aliyun kms UpdateSecretVersionStage" in readme, "README 含凭据版本回退命令")
    add("readme.naming_rule", "{prefix}/{env}/{name}" in readme, "README 含凭据命名规则")
    add("readme.rotation", "rotation_interval" in readme, "README 说明 rotation_interval")
    add("readme.webhook", "webhook" in readme, "README 说明 webhook 凭据")

    return checks


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="KMS 模块源码级语义断言")
    parser.add_argument("--root", default=str(DEFAULT_ROOT), help="仓库根目录")
    args = parser.parse_args(argv)

    print("KMS 模块源码级语义断言（source-level，无云凭据，不执行 terraform plan/apply）")
    print("root: %s" % Path(args.root).resolve())
    print("")

    checks = check_repository(Path(args.root))
    failed = 0
    for item in checks:
        status = "PASS" if item["ok"] else "FAIL"
        if not item["ok"]:
            failed += 1
        print("[%s] %-42s %s" % (status, item["id"], item["message"]))

    print("")
    print("RESULT: %s checks=%d failed=%d" % ("PASS" if failed == 0 else "FAIL", len(checks), failed))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
