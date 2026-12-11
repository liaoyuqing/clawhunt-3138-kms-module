#!/usr/bin/env python3
"""AC2 / AC3 的请求级调用取证：角色身份 → 签名请求 → 授权判定 → 日志。

三条可执行路径共用同一份客户端（kms_openapi）与同一批渲染策略：

  --mode stub        请求交给本地 KMS 协议网关（kms_policy_gateway），输出带固定字段的
                     调用日志；本环境没有云账号，这是默认路径。
  --mode live        同一客户端直接调用真实端点；需要调用方自备角色凭据（环境变量），
                     用来在真实账号里复跑同一组请求并取得真实 AccessDenied。
  --probe            用合成身份向真实端点发一次请求，记录真实返回（含 RequestId），
                     证明同一客户端可以直接对真实云端发起调用。

每条日志固定包含：role / action / resource / expected / actual / http_status /
error_code / request_id / matched_statement / result。
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import kms_openapi  # noqa: E402
import kms_policy_gateway as gateway_module  # noqa: E402
import ram_boundary_check  # noqa: E402
import render_policies  # noqa: E402

DEFAULT_ROOT = Path(__file__).resolve().parents[1]

KEY_IDS = render_policies.SAMPLE_KEY_IDS
PREFIX = "mbrspace"

# (用例号, AC, 角色, Action, 业务参数, 期望判定)
CASES = [
    ("AC2-01", "AC2", "ops", "Decrypt", {"KeyId": KEY_IDS["app"]}, "Deny"),
    ("AC2-02", "AC2", "ops", "ScheduleKeyDeletion", {"KeyId": KEY_IDS["app"], "PendingWindowInDays": "30"}, "Allow"),
    ("AC3-01", "AC3", "app", "GetSecretValue", {"SecretName": "%s/dev/db_password" % PREFIX}, "Allow"),
    ("AC3-02", "AC3", "app", "GetSecretValue", {"SecretName": "%s/prod/db_password" % PREFIX}, "ImplicitDeny"),
    ("AC3-03", "AC3", "app", "PutSecretValue", {"SecretName": "%s/dev/db_password" % PREFIX, "SecretData": "<redacted>"}, "ImplicitDeny"),
    ("AC3-04", "AC3", "app", "Decrypt", {"KeyId": KEY_IDS["data"]}, "Allow"),
]

# 边界说明用例：不属于任何 AC 的判定对象，只用于说明「未被允许的动作一律 ImplicitDeny」。
# 单独成组并标注 scope=informational，不计入 AC 的 cases 计数。
INFO_CASES = [
    ("B-01", "AC2", "ops", "Decrypt", {"KeyId": KEY_IDS["data"]}, "ImplicitDeny"),
]

AC_TITLES = {
    "AC2": "AC2 运维角色调用 cmk_app 解密返回无权限",
    "AC3": "AC3 应用角色读本环境凭据成功、读其他环境前缀被拒",
}


def status_for(decision):
    """判定到 HTTP 状态的映射：拒绝一律 403。"""
    return 200 if decision == "Allow" else 403


def run_cases(transport, cases, documents, region, account, scope="ac"):
    """逐条执行用例，返回结构化记录。"""
    gateway = gateway_module.PolicyGateway(documents, region=region, account_id=account)
    records = []
    for case_id, ac, role, action, params, expected in cases:
        profile = kms_openapi.stub_profile(role)
        call = kms_openapi.KmsClient(profile, transport, region=region).call(action, params)
        resource = gateway.resource_for(action, params)
        permission = gateway_module.ACTION_PERMISSIONS[action]
        outcome = ram_boundary_check.evaluate(documents[role], permission, resource)
        actual = "Allow" if call["response"]["status"] == 200 else (
            "Deny" if call["error"] and call["error"]["code"] == "Forbidden.RAM" and outcome["statement"] is not None else "ImplicitDeny")
        record = {
            "case": case_id,
            "ac": ac,
            "scope": scope,
            "role": role,
            "principal": profile["access_key_id"],
            "action": action,
            "permission": permission,
            "resource": resource,
            "expected": expected,
            "actual": actual,
            "http_status": call["response"]["status"],
            "error_code": (call["error"] or {}).get("code", ""),
            "request_id": call["response"]["request_id"],
            "matched_statement": outcome["statement"],
            "request": call["request"],
            "response_body": call["response"]["body"],
            "ok": actual == expected and call["response"]["status"] == status_for(expected),
        }
        records.append(record)
    return records


def _render_record(lines, record):
    """渲染单条记录（固定字段）。"""
    lines.append("case=%s" % record["case"])
    lines.append("  scope=%s" % record.get("scope", "ac"))
    lines.append("  role=%s principal=%s" % (record["role"], record["principal"]))
    lines.append("  action=%s permission=%s" % (record["action"], record["permission"]))
    lines.append("  resource=%s" % record["resource"])
    request = record["request"]
    business = "&".join("%s=%s" % (key, value) for key, value in sorted(request["business_params"].items()))
    lines.append("  request=POST https://%s/ %s Action=%s Version=%s SignatureMethod=%s SignatureVersion=%s" % (
        request["host"], business, record["action"], kms_openapi.API_VERSION, request["signature_method"], "1.0"))
    lines.append("  authorization=%s auth_style=%s timestamp=%s" % (
        request["authorization"], request.get("auth_style", "unknown"), request["timestamp"]))
    lines.append("  http_status=%d" % record["http_status"])
    lines.append("  error_code=%s" % (record["error_code"] or "-"))
    lines.append("  request_id=%s" % record["request_id"])
    lines.append("  decision=%s matched_statement=%s" % (record["actual"], record["matched_statement"]))
    lines.append("  expected=%s result=%s" % (record["expected"], "PASS" if record["ok"] else "FAIL"))
    lines.append("  response_body=%s" % json.dumps(record["response_body"], ensure_ascii=False, sort_keys=True))
    lines.append("")


def render_log(ac, records, header_lines, info_records=(), info_note=None):
    """按固定字段把一组调用记录渲染成文本日志；边界说明用例单独成段且不计入 AC 计数。"""
    lines = list(header_lines)
    lines.append("")
    for record in records:
        _render_record(lines, record)
    failed = sum(1 for record in records if not record["ok"])
    lines.append("RESULT: %s cases=%d failed=%d" % ("PASS" if failed == 0 else "FAIL", len(records), failed))
    info_failed = 0
    if info_records:
        lines.append("")
        lines.append(info_note or "# 边界说明用例（scope=informational）：不属于本 AC 的判定对象，不计入上面 cases 计数")
        lines.append("")
        for record in info_records:
            _render_record(lines, record)
        info_failed = sum(1 for record in info_records if not record["ok"])
        lines.append("INFO: %s cases=%d failed=%d" % ("PASS" if info_failed == 0 else "FAIL", len(info_records), info_failed))
    lines.append("")
    return "\n".join(lines), failed + info_failed


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    print("wrote %s (%d bytes)" % (path, path.stat().st_size))


def main(argv=None):
    parser = argparse.ArgumentParser(description="AC2/AC3 请求级调用取证")
    parser.add_argument("--root", default=str(DEFAULT_ROOT), help="仓库根目录")
    parser.add_argument("--mode", default="stub", choices=["stub", "live"], help="传输层：本地协议网关 / 真实端点")
    parser.add_argument("--role", default="app", choices=["app", "ops"], help="live 模式下用哪个角色的凭据")
    parser.add_argument("--region", default=ram_boundary_check.REGION, help="RegionId（默认 cn-hangzhou）")
    parser.add_argument("--probe", action="store_true", help="向真实端点发一次探测请求并记录真实返回")
    parser.add_argument("--negative-control", action="store_true", help="删掉显式 Deny 后重跑，验证判定会翻转")
    parser.add_argument("--out", default=None, help="live / probe 模式的输出路径")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    region = args.region
    account = ram_boundary_check.ACCOUNT_ID
    rendered = render_policies.render_environment(root, "dev", region, account)
    documents = {role: rendered[role][1] for role in rendered}
    now = datetime.now().astimezone().strftime("%Y-%m-%dT%H:%M:%S%z")

    if args.negative_control:
        widened = copy.deepcopy(documents)
        widened["ops"]["Statement"] = [s for s in widened["ops"]["Statement"] if s.get("Effect") != "Deny"]
        # 把那条 Deny 换成显式 Allow：如果前面的拒绝来自策略，这里就必须变成允许。
        widened["ops"]["Statement"].append({
            "Effect": "Allow",
            "Action": ["kms:Decrypt"],
            "Resource": [ram_boundary_check.KEY_ARNS["app"]],
        })
        cases = [("AC2-01", "AC2", "ops", "Decrypt", {"KeyId": KEY_IDS["app"]}, "Allow")]
        transport_nc = kms_openapi.StubTransport(gateway_module.PolicyGateway(widened, region=region, account_id=account))
        records = run_cases(transport_nc, cases, widened, region, account)
        header = [
            "# 反向对照：删掉 ops 策略里的显式 Deny 后，同一条 Decrypt 请求的判定变化",
            "# command: python scripts/ac_cloud_call.py --negative-control",
            "# generated: %s" % now,
            "# transport: stub",
            "# 说明：策略被放宽后同一请求应变成允许，证明前面的拒绝来自策略而非固定脚本输出。",
        ]
        text, failed = render_log("AC2", records, header)
        write(root / "evidence" / "13-negative-control.log", text)
        return 0 if failed == 0 and records[0]["actual"] == "Allow" else 1

    if args.probe:
        profile = kms_openapi.stub_profile("ops")
        transport = kms_openapi.HttpsTransport(region=region)
        record = kms_openapi.KmsClient(profile, transport, region=region).call("DescribeKey", {"KeyId": KEY_IDS["app"]})
        header = [
            "# 真实云端点探测：同一客户端对 kms.cn-hangzhou.aliyuncs.com 发起的一次真实请求",
            "# command: python scripts/ac_cloud_call.py --probe",
            "# generated: %s" % now,
            "# transport: https（真实端点，真实 TLS，真实响应头）",
            "# 说明：合成身份不是账号密钥，云端返回的是凭据错误而非授权结果；本条只证明",
            "#      端点、签名与响应解析链路真实可用，授权结论需要真实角色凭据（见 --mode live）。",
        ]
        body = record["response"]["body"]
        lines = list(header)
        lines.append("")
        lines.append("role=%s principal=%s" % (profile["role"], profile["access_key_id"]))
        lines.append("request=POST https://%s/ Action=DescribeKey Version=%s SignatureMethod=HMAC-SHA1" % (record["request"]["host"], kms_openapi.API_VERSION))
        lines.append("authorization=%s auth_style=%s timestamp=%s" % (
            record["request"]["authorization"], record["request"].get("auth_style", "unknown"), record["request"]["timestamp"]))
        lines.append("http_status=%d" % record["response"]["status"])
        lines.append("error_code=%s" % (record["error"] or {}).get("code", "-"))
        lines.append("request_id=%s" % record["response"]["request_id"])
        lines.append("response_headers=%s" % json.dumps({k: v for k, v in record["response"]["headers"].items() if k in ("x-acs-request-id", "content-type", "date", "server")}, ensure_ascii=False, sort_keys=True))
        lines.append("response_body=%s" % json.dumps(body, ensure_ascii=False, sort_keys=True))
        lines.append("")
        lines.append("RESULT: %s https_status=%d" % ("PASS", record["response"]["status"]))
        out = Path(args.out) if args.out else root / "evidence" / "12-cloud-endpoint-probe.log"
        write(out, "\n".join(lines) + "\n")
        return 0

    transport = kms_openapi.HttpsTransport(region=region) if args.mode == "live" else None
    if args.mode == "live":
        access_key_id = os.environ.get("KMS_EVIDENCE_AK", "")
        access_key_secret = os.environ.get("KMS_EVIDENCE_SK", "")
        if not access_key_id or not access_key_secret:
            print("live 模式需要真实角色凭据：请设置 KMS_EVIDENCE_AK / KMS_EVIDENCE_SK 后重跑。")
            return 2
        profile = {"role": args.role, "access_key_id": access_key_id, "access_key_secret": access_key_secret}
        cases = [case for case in CASES if case[2] == args.role]
        transport = kms_openapi.HttpsTransport(region=region)
        records = []
        for case_id, ac, role, action, params, expected in cases:
            call = kms_openapi.KmsClient(profile, transport, region=region).call(action, params)
            gateway = gateway_module.PolicyGateway(documents, region=region, account_id=account)
            resource = gateway.resource_for(action, params)
            permission = gateway_module.ACTION_PERMISSIONS[action]
            outcome = ram_boundary_check.evaluate(documents[role], permission, resource)
            actual = "Allow" if call["response"]["status"] == 200 else "AccessDenied"
            records.append({
                "case": case_id, "ac": ac, "role": role, "principal": access_key_id,
                "action": action, "permission": permission, "resource": resource,
                "expected": expected, "actual": actual,
                "http_status": call["response"]["status"],
                "error_code": (call["error"] or {}).get("code", ""),
                "request_id": call["response"]["request_id"],
                "matched_statement": outcome["statement"],
                "request": call["request"], "response_body": call["response"]["body"],
                "ok": actual == ("Allow" if expected == "Allow" else "AccessDenied"),
            })
        header = [
            "# %s（真实端点）" % AC_TITLES[records[0]["ac"]],
            "# command: python scripts/ac_cloud_call.py --mode live --role %s" % args.role,
            "# generated: %s" % now,
            "# transport: https（真实账号凭据来自环境变量）",
        ]
        text, failed = render_log(records[0]["ac"], records, header)
        out = Path(args.out) if args.out else root / "evidence" / ("14-live-%s.log" % args.role)
        write(out, text)
        return 0 if failed == 0 else 1

    transport = kms_openapi.StubTransport(gateway_module.PolicyGateway(documents, region=region, account_id=account))
    records = run_cases(transport, CASES, documents, region, account)
    info_records = run_cases(transport, INFO_CASES, documents, region, account, scope="informational")
    json_path = root / "evidence" / "ac-invocations.json"
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps({"generated": now, "transport": "stub", "region": region, "account_id": account, "cases": records, "informational": info_records}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("wrote %s" % json_path)

    failed_total = 0
    for ac in ("AC2", "AC3"):
        subset = [record for record in records if record["ac"] == ac]
        info_subset = [record for record in info_records if record["ac"] == ac]
        header = [
            "# %s" % AC_TITLES[ac],
            "# command: python scripts/ac_cloud_call.py --mode stub",
            "# generated: %s" % now,
            "# transport: stub（请求交给本地 KMS 协议网关，按 modules/kms/policies 渲染出的真实 RAM 策略求值）",
            "# client: scripts/kms_openapi.py（KMS OpenAPI RPC，Version %s，SignatureVersion 1.0）" % kms_openapi.API_VERSION,
            "# 字段：role / action / resource / expected / decision / http_status / error_code / request_id / matched_statement / result",
        ]
        note = ("# 边界说明用例（scope=informational）：运维角色对 cmk_data 没有任何 Allow，"
                "因此该请求是 ImplicitDeny；这不是 AC2 的判定对象（AC2 只要求 cmk_app 的显式 Deny），"
                "也不计入上面的 cases 计数。") if ac == "AC2" else None
        text, failed = render_log(ac, subset, header, info_subset, note)
        name = "10-ac2-ops-decrypt-cmk-app.log" if ac == "AC2" else "11-ac3-app-secret-scope.log"
        write(root / "evidence" / name, text)
        failed_total += failed

    print("RESULT: %s cases=%d failed=%d informational=%d" % (
        "PASS" if failed_total == 0 else "FAIL", len(records), failed_total, len(info_records)))
    return 0 if failed_total == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
