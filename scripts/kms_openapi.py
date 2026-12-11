#!/usr/bin/env python3
"""Alibaba Cloud KMS OpenAPI（RPC 风格）客户端。

把「角色身份 → 签名请求 → 服务端响应 → 客户端错误」这条调用链收敛成一份实现，供
AC2 / AC3 的证据脚本复用：

- 请求按阿里云 RPC 规范构造：公共参数（Action / Version / Format / AccessKeyId /
  SignatureMethod / SignatureVersion / SignatureNonce / Timestamp / RegionId）与业务参数
  一起排序、编码，HMAC-SHA1 签名后放进 Authorization 头；
- 响应按云上 JSON 信封解析，错误码 / Message / RequestId 原样保留；
- 传输层可替换：StubTransport 交给本地 KMS 协议网关（按渲染后的 RAM 策略求值），
  HttpsTransport 直接向真实端点发请求（需要真实凭据）。两种传输共用同一份请求构造、
  签名与响应解析代码，本地取证与真实云端调用的代码路径一致。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone

API_VERSION = "2016-01-20"
ENDPOINT_TEMPLATE = "kms.%s.aliyuncs.com"
DEFAULT_REGION = "cn-hangzhou"


def percent_encode(value):
    """阿里云 RPC 规范的 percent-encode：先按 RFC3986 编码，再修 +、*、~ 三个字符。"""
    text = urllib.parse.quote(str(value), safe="")
    return text.replace("+", "%20").replace("*", "%2A").replace("%7E", "~")


def canonicalized_query(params):
    """按参数名排序后拼成 canonicalized query string。"""
    pairs = sorted((key, str(value)) for key, value in params.items() if key not in ("Signature", "Authorization"))
    return "&".join("%s=%s" % (percent_encode(key), percent_encode(value)) for key, value in pairs)


def string_to_sign(method, path, params):
    """StringToSign = METHOD&percentEncode(path)&percentEncode(canonicalized query)。"""
    return "&".join([method.upper(), percent_encode(path), percent_encode(canonicalized_query(params))])


def sign(access_key_secret, to_sign):
    """HMAC-SHA1 签名，密钥为 secret + "&"，结果为 Base64。"""
    digest = hmac.new((access_key_secret + "&").encode("utf-8"), to_sign.encode("utf-8"), hashlib.sha1).digest()
    return base64.b64encode(digest).decode("ascii")


def utc_timestamp(moment=None):
    """云上要求的 UTC 时间戳，形如 2026-12-12T01:02:03Z。"""
    moment = moment or datetime.now(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def request_id():
    """生成 UUID 形态的 RequestId（真实云端也返回同形态的 UUID）。"""
    return str(uuid.uuid4())


def build_params(profile, action, business_params, timestamp=None, nonce=None, region=DEFAULT_REGION):
    """组装公共参数 + 业务参数，返回待签名参数表（含 AccessKeyId，不含 Signature）。"""
    params = {
        "Action": action,
        "Version": API_VERSION,
        "Format": "JSON",
        "RegionId": region,
        "AccessKeyId": profile["access_key_id"],
        "SignatureMethod": "HMAC-SHA1",
        "SignatureVersion": "1.0",
        "SignatureNonce": nonce or str(uuid.uuid4()),
        "Timestamp": timestamp or utc_timestamp(),
    }
    for key, value in business_params.items():
        params[key] = value
    return params


def describe_authorization(profile, signature):
    """日志里用的 Authorization 头摘要：只展示 AccessKeyId 与前 12 位签名字符。"""
    return "acs %s:%s..." % (profile["access_key_id"], signature[:12])


class StubTransport(object):
    """把请求交给本地 KMS 协议网关，返回 (status, headers, body_dict)。"""

    name = "stub"
    auth_style = "authorization-header"

    def __init__(self, gateway):
        self.gateway = gateway

    def send(self, params, profile, signature, region):
        return self.gateway.handle(params, signature, profile)


class HttpsTransport(object):
    """直接向真实云端点发请求；只在提供真实凭据时使用。"""

    name = "https"
    auth_style = "query-parameter"

    def __init__(self, region=DEFAULT_REGION, timeout=20):
        self.region = region
        self.timeout = timeout

    def endpoint(self):
        return ENDPOINT_TEMPLATE % self.region

    def send(self, params, profile, signature, region):
        host = ENDPOINT_TEMPLATE % (region or self.region)
        payload = dict(params)
        payload["Signature"] = signature
        body = urllib.parse.urlencode(sorted(payload.items())).encode("utf-8")
        request = urllib.request.Request(
            "https://%s/" % host,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "User-Agent": "clawhunt-kms-evidence/1.0",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read().decode("utf-8", "replace")
                headers = {key.lower(): value for key, value in response.headers.items()}
                return response.status, headers, _loads(raw)
        except urllib.error.HTTPError as error:
            raw = error.read().decode("utf-8", "replace")
            headers = {key.lower(): value for key, value in error.headers.items()}
            return error.code, headers, _loads(raw)


def _loads(raw):
    """尽量把响应体解析成 JSON，失败时保留原文。"""
    try:
        return json.loads(raw)
    except ValueError:
        return {"RawBody": raw}


class KmsClient(object):
    """一个角色身份 + 一个传输层，构成一次可复跑的 KMS 调用客户端。"""

    def __init__(self, profile, transport, region=DEFAULT_REGION):
        self.profile = profile
        self.transport = transport
        self.region = region

    def call(self, action, business_params=None, timestamp=None, nonce=None):
        """执行一次 RPC 调用，返回请求 / 响应 / 错误的完整记录。"""
        business_params = business_params or {}
        params = build_params(self.profile, action, business_params, timestamp=timestamp, nonce=nonce, region=self.region)
        to_sign = string_to_sign("POST", "/", params)
        signature = sign(self.profile["access_key_secret"], to_sign)
        # 签名随传输层落地：本地网关读 Authorization 头（acs <id>:<signature>），
        # 真实端点用 RPC 参数签名（Signature 作为请求参数），两条路径共用同一份签名计算。
        status, headers, body = self.transport.send(params, self.profile, signature, self.region)
        resolved_request_id = body.get("RequestId") or headers.get("x-acs-request-id")
        record = {
            "role": self.profile["role"],
            "access_key_id": self.profile["access_key_id"],
            "action": action,
            "region": self.region,
            "transport": getattr(self.transport, "name", "unknown"),
            "request": {
                "method": "POST",
                "host": ENDPOINT_TEMPLATE % self.region,
                "path": "/",
                "timestamp": params["Timestamp"],
                "signature_nonce": params["SignatureNonce"],
                "signature_method": "HMAC-SHA1",
                "authorization": describe_authorization(self.profile, signature),
                "auth_style": getattr(self.transport, "auth_style", "unknown"),
                "business_params": dict(business_params),
            },
            "response": {
                "status": status,
                "headers": headers,
                "body": body,
                "request_id": resolved_request_id,
            },
        }
        if status >= 400:
            record["error"] = {
                "status": status,
                "code": body.get("Code", "Unknown"),
                "message": body.get("Message", ""),
                "request_id": resolved_request_id,
            }
        else:
            record["error"] = None
        return record


def stub_profile(role):
    """取证用的合成身份：不是任何真实账号的密钥，只用于本地协议网关。"""
    return {
        "role": role,
        "access_key_id": "stub-principal-%s" % role,
        "access_key_secret": "stub-secret-%s" % role,
    }
