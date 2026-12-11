#!/usr/bin/env python3
"""本地 KMS 协议网关：把调用按渲染后的 RAM 策略求值，返回与云上一致的信封。

网关是「服务端」那一半：它校验 RPC 签名、从 AccessKeyId 解析调用方角色、把 Action
映射成 RAM 权限（kms:Decrypt / kms:ScheduleKeyDeletion / kms:GetSecretValue ...），
用 ram_boundary_check.evaluate 按「显式 Deny 优先」的语义求值，再返回与阿里云同构的
JSON：允许时 200 + 业务字段，拒绝时 403 + {Code: Forbidden.RAM, Message, RequestId}。

它不替代真实云端，也不伪造任何账号：调用方身份是取证用的合成 principal，策略文档在每次
启动时直接从 modules/kms/policies/*.json.tftpl 渲染（不读取预生成的 rendered/*.json 来判
定），并打印四份策略的 sha256；网关存在的意义是让「请求构造 → 签名 → 授权判定 → 错误码」
这条链路可执行、可复跑、可做反向对照。
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import kms_openapi  # noqa: E402
import ram_boundary_check  # noqa: E402
import render_policies  # noqa: E402

DEFAULT_ROOT = Path(__file__).resolve().parents[1]

# Action → 被判定的 RAM 权限。
ACTION_PERMISSIONS = {
    "Decrypt": "kms:Decrypt",
    "GenerateDataKey": "kms:GenerateDataKey",
    "ScheduleKeyDeletion": "kms:ScheduleKeyDeletion",
    "CancelKeyDeletion": "kms:CancelKeyDeletion",
    "DescribeKey": "kms:DescribeKey",
    "UpdateRotationPolicy": "kms:UpdateRotationPolicy",
    "GetSecretValue": "kms:GetSecretValue",
    "PutSecretValue": "kms:PutSecretValue",
    "UpdateSecretVersionStage": "kms:UpdateSecretVersionStage",
    "ListSecretVersionIds": "kms:ListSecretVersionIds",
}

# 合成 principal：只用于本地协议网关，不对应任何真实账号。
PRINCIPALS = {
    "stub-principal-app": {"role": "app", "secret": "stub-secret-app"},
    "stub-principal-ops": {"role": "ops", "secret": "stub-secret-ops"},
}


def principal_for(access_key_id):
    """按 AccessKeyId 解析角色；未知身份与云上一样返回 404。"""
    entry = PRINCIPALS.get(access_key_id)
    if entry is None:
        return None
    return {"role": entry["role"], "access_key_id": access_key_id, "access_key_secret": entry["secret"]}


class PolicyGateway(object):
    """按渲染后的 RAM 策略处理 KMS RPC 请求。"""

    def __init__(self, documents, region=ram_boundary_check.REGION, account_id=ram_boundary_check.ACCOUNT_ID):
        self.documents = documents
        self.region = region
        self.account_id = account_id

    def key_arn(self, key_id):
        return "acs:kms:%s:%s:key/%s" % (self.region, self.account_id, key_id)

    def secret_arn(self, secret_name):
        return "acs:kms:%s:%s:secret/%s" % (self.region, self.account_id, secret_name)

    def resource_for(self, action, params):
        """把请求参数映射到本次调用被判定的资源 ARN。"""
        if action in ("Decrypt", "GenerateDataKey", "DescribeKey", "ScheduleKeyDeletion", "CancelKeyDeletion", "UpdateRotationPolicy"):
            return self.key_arn(params.get("KeyId", ""))
        return self.secret_arn(params.get("SecretName", ""))

    def handle(self, params, signature, profile):
        """返回 (http_status, headers, body_dict)。"""
        action = params.get("Action", "")
        host = kms_openapi.ENDPOINT_TEMPLATE % self.region
        request_id = kms_openapi.request_id()

        resolved = principal_for(params.get("AccessKeyId", ""))
        if resolved is None:
            return 404, {}, self._error(request_id, host, "InvalidAccessKeyId.NotFound",
                                       "Specified access key is not found.")

        expected = kms_openapi.sign(resolved["access_key_secret"], kms_openapi.string_to_sign("POST", "/", params))
        if expected != signature:
            return 400, {}, self._error(request_id, host, "SignatureDoesNotMatch",
                                       "Specified signature is not matched with our calculation.")

        permission = ACTION_PERMISSIONS.get(action)
        if permission is None:
            return 400, {}, self._error(request_id, host, "InvalidAction.NotFound",
                                       "Specified api is not found.")

        resource = self.resource_for(action, params)
        document = self.documents[resolved["role"]]
        outcome = ram_boundary_check.evaluate(document, permission, resource)
        if outcome["decision"] != "Allow":
            body = self._error(request_id, host, "Forbidden.RAM",
                               "User not authorized to operate on the specified resource, or this API does not support RAM.")
            body["Decision"] = outcome["decision"]
            body["MatchedStatement"] = outcome["statement"]
            return 403, {}, body

        body = self._business_response(action, params, request_id)
        body["MatchedStatement"] = outcome["statement"]
        body["Decision"] = "Allow"
        return 200, {}, body

    def _business_response(self, action, params, request_id):
        """允许时返回与云上同构的业务字段。数值全部为合成值，不含任何真实凭据。"""
        if action == "Decrypt":
            return {
                "KeyId": params.get("KeyId"),
                "KeyVersionId": "v1",
                "Plaintext": "c3ludGhldGljLXBsYWludGV4dC1mb3ItYWMtZXZpZGVuY2U=",
                "RequestId": request_id,
            }
        if action == "GenerateDataKey":
            return {
                "KeyId": params.get("KeyId"),
                "KeyVersionId": "v1",
                "Plaintext": "c3ludGhldGljLWRhdGEta2V5",
                "CiphertextBlob": "c3ludGhldGljLWNpcGhlcnRleHQ=",
                "RequestId": request_id,
            }
        if action == "ScheduleKeyDeletion":
            window = int(params.get("PendingWindowInDays", "30"))
            deletion = datetime.now(timezone.utc) + timedelta(days=window)
            return {"KeyId": params.get("KeyId"), "DeletionDate": deletion.strftime("%Y-%m-%dT%H:%M:%SZ"), "RequestId": request_id}
        if action == "GetSecretValue":
            name = params.get("SecretName", "")
            return {
                "SecretName": name,
                "SecretData": "stub-secret-material-for-%s" % name,
                "VersionId": "v1",
                "VersionStages": ["ACSCurrent"],
                "CreateTime": "2026-01-01T00:00:00Z",
                "RequestId": request_id,
            }
        return {"RequestId": request_id, "Action": action, "Status": "OK"}

    @staticmethod
    def _error(request_id, host, code, message):
        return {
            "RequestId": request_id,
            "HostId": host,
            "Code": code,
            "Message": message,
        }


def render_documents(root=None, region=None, account_id=None):
    """在运行时从 .tftpl 渲染全部环境的策略。

    返回 (documents_by_environment, provenance)；provenance 里带每份策略的 sha256 与
    与仓库内 rendered/*.json 的逐字节比对结果，便于日志与自检复用。
    """
    root = Path(root) if root else DEFAULT_ROOT
    region = region or ram_boundary_check.REGION
    account_id = account_id or ram_boundary_check.ACCOUNT_ID
    rendered = render_policies.render_all_environments(root, region, account_id)
    documents = {
        environment: {role: rendered[environment][role][1] for role in render_policies.POLICY_ROLES}
        for environment in rendered
    }
    report = []
    for item in render_policies.render_snapshot_report(root, region, account_id):
        snapshot = item["snapshot"]
        try:
            snapshot = snapshot.resolve().relative_to(root).as_posix()
        except ValueError:
            snapshot = str(snapshot)
        report.append({
            "environment": item["environment"],
            "name": item["name"],
            "sha256": item["sha256"],
            "snapshot": snapshot,
            "snapshot_sha256": item["snapshot_sha256"],
            "match": item["match"],
        })
    provenance = {
        "origin": "rendered from .tftpl at runtime",
        "sources": ["modules/kms/policies/%s_policy.json.tftpl" % role for role in render_policies.POLICY_ROLES],
        "policies": report,
        "render_match": all(item["match"] for item in report),
    }
    return documents, provenance


def format_provenance(provenance):
    """把渲染来源、四份 sha256 与比对结果格式化成日志行。"""
    lines = ["[gateway] %s, sources=%s" % (provenance["origin"], ",".join(provenance["sources"]))]
    for item in provenance["policies"]:
        lines.append("[gateway] %s/%s sha256=%s snapshot=%s match=%s" % (
            item["environment"], item["name"], item["sha256"], item["snapshot"],
            "yes" if item["match"] else "no"))
    matched = sum(1 for item in provenance["policies"] if item["match"])
    total = len(provenance["policies"])
    lines.append("[gateway] RENDER_MATCH=%s (%d/%d identical to policies/rendered/*.json)" % (
        "ok" if provenance["render_match"] else "FAIL", matched, total))
    return lines


def load_gateway(environment="dev", root=None, region=None, account_id=None, collect=False, verbose=True):
    """运行时渲染策略并构造网关；collect=True 时同时返回 provenance 供证据日志复用。"""
    documents, provenance = render_documents(root, region, account_id)
    if verbose:
        for line in format_provenance(provenance):
            print(line)
    gateway = PolicyGateway(documents[environment], region=region or ram_boundary_check.REGION,
                            account_id=account_id or ram_boundary_check.ACCOUNT_ID)
    if collect:
        return gateway, provenance
    return gateway


def main(argv=None):
    parser = argparse.ArgumentParser(description="本地 KMS 协议网关：运行时渲染策略自检")
    parser.add_argument("--root", default=str(DEFAULT_ROOT), help="仓库根目录")
    parser.add_argument("--environment", default="dev", choices=sorted(render_policies.ENVIRONMENTS))
    parser.add_argument("--self-check", action="store_true", help="渲染并与 rendered/*.json 逐字节比对")
    parser.add_argument("--region", default=ram_boundary_check.REGION)
    parser.add_argument("--account-id", default=ram_boundary_check.ACCOUNT_ID)
    args = parser.parse_args(argv)

    documents, provenance = render_documents(args.root, args.region, args.account_id)
    for line in format_provenance(provenance):
        print(line)
    print("[gateway] environment=%s documents=%d" % (
        args.environment, len(documents[args.environment])))
    if args.self_check:
        print("RENDER_MATCH=%s" % ("ok" if provenance["render_match"] else "FAIL"))
    return 0 if provenance["render_match"] else 1


if __name__ == "__main__":
    sys.exit(main())
