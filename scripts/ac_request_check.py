#!/usr/bin/env python3
"""AC2 / AC3 的请求级 RAM 判定表（离线）。

每个请求固定为「角色 + 动作 + 资源 ARN」，复用 ram_boundary_check.evaluate 的
RAM 求值语义（显式 Deny 优先、Action/Resource 通配、否则 ImplicitDeny），逐条输出
判定结果与云上等价的错误码。本脚本不发起任何云调用（本环境没有云凭据）；
cloud= 列说明同一判定在真实 API 上的表现，不是抓取到的云上响应。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import ram_boundary_check as boundary  # noqa: E402

DEFAULT_ROOT = Path(__file__).resolve().parents[1]

# (AC, 角色, 动作, 资源, 期望判定)
REQUESTS = [
    ("AC2", "ops", "kms:Decrypt", boundary.KEY_ARNS["app"], "Deny"),
    ("AC2", "ops", "kms:ScheduleKeyDeletion", boundary.KEY_ARNS["app"], "Allow"),
    ("AC2", "ops", "kms:GetSecretValue", boundary.SECRET_ARN["dev"], "Allow"),
    ("AC3", "app", "kms:GetSecretValue", boundary.SECRET_ARN["dev"], "Allow"),
    ("AC3", "app", "kms:GetSecretValue", boundary.SECRET_ARN["prod"], "ImplicitDeny"),
    ("AC3", "app", "kms:PutSecretValue", boundary.SECRET_ARN["dev"], "ImplicitDeny"),
]


def cloud_equivalent(decision):
    if decision == "Allow":
        return "200 OK"
    return "AccessDenied (Forbidden.RAM)"


def main(argv=None):
    parser = argparse.ArgumentParser(description="AC2/AC3 请求级 RAM 判定表")
    parser.add_argument("--root", default=str(DEFAULT_ROOT), help="仓库根目录")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    dev = boundary.render_policies.render_environment(root, "dev", boundary.REGION, boundary.ACCOUNT_ID)

    print("# offline request-level RAM evaluation; no cloud API call is made in this environment")
    print("# cloud= is the equivalent API status for the same decision, not a captured cloud response")
    print("")
    failed = 0
    for ac, role, action, resource, expected in REQUESTS:
        document = dev[role][1]
        outcome = boundary.evaluate(document, action, resource)
        ok = outcome["decision"] == expected
        if not ok:
            failed += 1
        print("[%s] %-3s role=%-3s action=%-28s resource=%s expected=%-12s actual=%-12s stmt=%-4s cloud=%s" % (
            "PASS" if ok else "FAIL", ac, role, action, resource, expected,
            outcome["decision"], outcome["statement"], cloud_equivalent(outcome["decision"])))
    print("")
    print("RESULT: %s requests=%d failed=%d" % ("PASS" if failed == 0 else "FAIL", len(REQUESTS), failed))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
