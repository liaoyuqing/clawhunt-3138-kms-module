#!/usr/bin/env python3
"""RAM 策略判定器：对渲染后的策略做正反断言（不需要云凭据）。

判定规则遵循阿里云 RAM 的求值语义：
  1) 任一显式 Deny 命中 -> Deny；
  2) 否则任一 Allow 命中 -> Allow；
  3) 否则 ImplicitDeny。
Action 大小写不敏感、支持 * 通配；Resource 大小写敏感、支持 * 通配。
每条用例都显式声明被评测的策略环境（dev/prod），跨环境访问因此可被精确断言。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import render_policies  # noqa: E402

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
ACCOUNT_ID = "1099887766554433"
REGION = "cn-hangzhou"
PREFIX = "mbrspace"

KEY_ARNS = {
    name: "acs:kms:%s:%s:key/%s" % (REGION, ACCOUNT_ID, key_id)
    for name, key_id in render_policies.SAMPLE_KEY_IDS.items()
}
SECRET_ARN = {
    "dev": "acs:kms:%s:%s:secret/%s/dev/db_password" % (REGION, ACCOUNT_ID, PREFIX),
    "prod": "acs:kms:%s:%s:secret/%s/prod/db_password" % (REGION, ACCOUNT_ID, PREFIX),
}
OTHER_ENV_KEY_ARN = "acs:kms:%s:%s:key/key-0000other00000000000000000099" % (REGION, ACCOUNT_ID)


def wildcard_to_regex(pattern):
    escaped = re.escape(pattern).replace(r"\*", ".*")
    return re.compile("^" + escaped + "$")


def action_matches(pattern, action):
    return wildcard_to_regex(pattern.lower()).match(action.lower()) is not None


def resource_matches(pattern, resource):
    return wildcard_to_regex(pattern).match(resource) is not None


def _as_list(value):
    if isinstance(value, list):
        return value
    return [value]


def evaluate(document, action, resource):
    """返回 {"decision": Allow|Deny|ImplicitDeny, "statement": 序号或 None}。"""
    matched_deny = None
    matched_allow = None
    for index, statement in enumerate(document.get("Statement", [])):
        actions = _as_list(statement.get("Action"))
        resources = _as_list(statement.get("Resource"))
        if not any(action_matches(a, action) for a in actions):
            continue
        if not any(resource_matches(r, resource) for r in resources):
            continue
        effect = statement.get("Effect")
        if effect == "Deny" and matched_deny is None:
            matched_deny = index
        elif effect == "Allow" and matched_allow is None:
            matched_allow = index
    if matched_deny is not None:
        return {"decision": "Deny", "statement": matched_deny}
    if matched_allow is not None:
        return {"decision": "Allow", "statement": matched_allow}
    return {"decision": "ImplicitDeny", "statement": None}


# (用例 ID, 策略环境, 角色, 动作, 资源, 期望, 说明)
CASES = [
    ("app-cmk-data-decrypt", "dev", "app", "kms:Decrypt", KEY_ARNS["data"], "Allow", "应用角色解数据密钥"),
    ("app-cmk-app-generate-data-key", "dev", "app", "kms:GenerateDataKey", KEY_ARNS["app"], "Allow", "应用角色生成字段加密数据密钥"),
    ("app-cmk-secrets-decrypt", "dev", "app", "kms:Decrypt", KEY_ARNS["secrets"], "Allow", "应用角色解凭据密钥"),
    ("app-secret-dev-get", "dev", "app", "kms:GetSecretValue", SECRET_ARN["dev"], "Allow", "应用角色读本环境凭据（AC3 正向）"),
    ("app-secret-prod-get", "dev", "app", "kms:GetSecretValue", SECRET_ARN["prod"], "ImplicitDeny", "dev 应用角色读 prod 凭据被拒（AC3 反向）"),
    ("app-secret-prod-get-from-prod-policy", "prod", "app", "kms:GetSecretValue", SECRET_ARN["prod"], "Allow", "prod 应用角色读 prod 凭据（同规则换环境）"),
    ("app-cmk-prod-decrypt", "dev", "app", "kms:Decrypt", OTHER_ENV_KEY_ARN, "ImplicitDeny", "应用角色解他环境密钥被拒"),
    ("app-schedule-deletion", "dev", "app", "kms:ScheduleKeyDeletion", KEY_ARNS["app"], "ImplicitDeny", "应用角色不可删除密钥"),
    ("app-put-secret", "dev", "app", "kms:PutSecretValue", SECRET_ARN["dev"], "ImplicitDeny", "应用角色不可写凭据"),
    ("ops-cmk-app-decrypt", "dev", "ops", "kms:Decrypt", KEY_ARNS["app"], "ImplicitDeny", "运维角色解应用层密钥：策略未授予 Decrypt（隐式拒绝，AC2）"),
    ("ops-cmk-app-generate-data-key", "dev", "ops", "kms:GenerateDataKey", KEY_ARNS["app"], "ImplicitDeny", "运维角色生成应用层数据密钥：策略未授予（隐式拒绝）"),
    ("ops-cmk-app-reencrypt", "dev", "ops", "kms:ReEncryptFrom", KEY_ARNS["app"], "ImplicitDeny", "运维角色重加密来源：策略未授予（隐式拒绝）"),
    ("ops-cmk-data-decrypt", "dev", "ops", "kms:Decrypt", KEY_ARNS["data"], "ImplicitDeny", "运维角色无任何解密切口"),
    ("ops-secret-dev-get", "dev", "ops", "kms:GetSecretValue", SECRET_ARN["dev"], "Allow", "运维角色可读本环境凭据（题面只限制 cmk_app 解密）"),
    ("ops-cmk-app-describe", "dev", "ops", "kms:DescribeKey", KEY_ARNS["app"], "Allow", "运维角色可查看密钥元数据"),
    ("ops-cmk-app-schedule-deletion", "dev", "ops", "kms:ScheduleKeyDeletion", KEY_ARNS["app"], "Allow", "运维角色可计划删除"),
    ("ops-cmk-app-cancel-deletion", "dev", "ops", "kms:CancelKeyDeletion", KEY_ARNS["app"], "Allow", "运维角色可取消计划删除（回滚）"),
    ("ops-cmk-app-rotation", "dev", "ops", "kms:UpdateRotationPolicy", KEY_ARNS["app"], "Allow", "运维角色可调整轮换策略"),
    ("ops-secret-version-stage", "dev", "ops", "kms:UpdateSecretVersionStage", SECRET_ARN["dev"], "Allow", "运维角色可回退凭据版本"),
    ("ops-create-key", "dev", "ops", "kms:CreateKey", "*", "ImplicitDeny", "运维角色不可新建密钥"),
]


def run_cases(dev, prod):
    results = []
    for case_id, environment, role, action, resource, expected, note in CASES:
        document = (dev if environment == "dev" else prod)[role][1]
        outcome = evaluate(document, action, resource)
        results.append({
            "id": case_id,
            "policy_environment": environment,
            "role": role,
            "action": action,
            "resource": resource,
            "expected": expected,
            "actual": outcome["decision"],
            "statement": outcome["statement"],
            "ok": outcome["decision"] == expected,
            "note": note,
        })
    return results


DECRYPT_FAMILY = ("kms:Decrypt", "kms:GenerateDataKey", "kms:ReEncrypt")


def policy_assertions(dev, prod):
    """对策略文档本身的结构断言：运维策略无显式 Deny、Allow 中不含解密类动作。"""
    assertions = []
    for environment, documents in (("dev", dev), ("prod", prod)):
        operators = documents["ops"][1]
        statements = operators.get("Statement", [])
        denies = [index for index, statement in enumerate(statements) if statement.get("Effect") == "Deny"]
        assertions.append({
            "id": "%s.ops.no_explicit_deny" % environment,
            "ok": not denies,
            "message": "ops 策略没有 Effect=Deny 语句（deny 序号=%s）" % (denies or "无"),
        })
        granted = []
        for statement in statements:
            if statement.get("Effect") != "Allow":
                continue
            for action in _as_list(statement.get("Action")):
                if any(action.lower().startswith(prefix.lower()) or action.lower() == "kms:*" for prefix in DECRYPT_FAMILY):
                    granted.append(action)
        assertions.append({
            "id": "%s.ops.no_decrypt_grant" % environment,
            "ok": not granted,
            "message": "ops 的 Allow 里不含解密类动作（命中=%s）" % (granted or "无"),
        })
    return assertions


def main(argv=None):
    parser = argparse.ArgumentParser(description="RAM 策略边界正反断言")
    parser.add_argument("--root", default=str(DEFAULT_ROOT), help="仓库根目录")
    parser.add_argument("--json", default=None, help="评测明细输出路径")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    dev = render_policies.render_environment(root, "dev", REGION, ACCOUNT_ID)
    prod = render_policies.render_environment(root, "prod", REGION, ACCOUNT_ID)

    print("RAM 策略边界正反断言（策略来自 modules/kms/policies/*.json.tftpl 渲染，本地求值）")
    print("region=%s account=%s prefix=%s" % (REGION, ACCOUNT_ID, PREFIX))
    print("")

    results = run_cases(dev, prod)
    failed = 0
    for item in results:
        if not item["ok"]:
            failed += 1
        print("[%s] %-42s env=%-4s role=%-3s expected=%-12s actual=%-12s stmt=%s" % (
            "PASS" if item["ok"] else "FAIL",
            item["id"], item["policy_environment"], item["role"], item["expected"], item["actual"], item["statement"]))
        if not item["ok"]:
            print("       action=%s resource=%s" % (item["action"], item["resource"]))

    assertions = policy_assertions(dev, prod)
    assertion_failed = 0
    for item in assertions:
        if not item["ok"]:
            assertion_failed += 1
        print("[%s] %-42s %s" % ("PASS" if item["ok"] else "FAIL", item["id"], item["message"]))

    payload = {
        "generated_by": "scripts/ram_boundary_check.py",
        "policy_source": "modules/kms/policies/{app,ops}_policy.json.tftpl",
        "region": REGION,
        "account_id": ACCOUNT_ID,
        "prefix": PREFIX,
        "key_arns": KEY_ARNS,
        "secret_arns": SECRET_ARN,
        "policies": {"dev": {"app": dev["app"][1], "ops": dev["ops"][1]}, "prod": {"app": prod["app"][1], "ops": prod["ops"][1]}},
        "cases": results,
        "assertions": assertions,
        "summary": {"cases": len(results), "passed": len(results) - failed, "failed": failed,
                    "assertions": len(assertions), "assertion_failed": assertion_failed},
    }
    json_path = Path(args.json) if args.json else root / "evidence" / "ram-evaluation.json"
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print("")
    try:
        shown = json_path.resolve().relative_to(root)
    except ValueError:
        shown = json_path
    print("evaluation: %s" % shown.as_posix())
    ok = failed == 0 and assertion_failed == 0
    print("RESULT: %s cases=%d failed=%d assertions=%d failed=%d" % (
        "PASS" if ok else "FAIL", len(results), failed, len(assertions), assertion_failed))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
