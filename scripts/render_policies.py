#!/usr/bin/env python3
"""把 RAM 策略模板渲染成具体环境的策略 JSON，并做结构校验。

模板文件是 Terraform 的 ${...} 插值格式；本脚本用确定性变量替换（不需要 terraform、
不需要云凭据），把两份策略渲染到 policies/rendered/{env}/ 下，方便人工核对与测试引用。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REGION = "cn-hangzhou"
# 虚构账号与确定性密钥 ID，仅用于渲染示例；真实部署由 terraform 生成的 key id 替换。
SAMPLE_ACCOUNT_ID = "1099887766554433"
SAMPLE_KEY_IDS = {
    "data": "key-0000data0000000000000000000001",
    "app": "key-0000app00000000000000000000002",
    "secrets": "key-0000secrets000000000000000003",
}
ENVIRONMENTS = {
    "dev": {"prefix": "mbrspace", "env": "dev"},
    "prod": {"prefix": "mbrspace", "env": "prod"},
}
INTERPOLATION = re.compile(r"\$\{([A-Za-z0-9_]+)\}")
POLICY_ROLES = ("app", "ops")


def canonical_text(text):
    """渲染文本的规范化形式（保证以单个换行结尾），写入与比对都用它。"""
    return text if text.endswith("\n") else text + "\n"


def sha256_text(text):
    return hashlib.sha256(canonical_text(text).encode("utf-8")).hexdigest()


def rendered_path(root, environment, name):
    return Path(root) / "modules" / "kms" / "policies" / "rendered" / environment / ("%s_policy.json" % name)


def policy_variables(prefix, environment, region=DEFAULT_REGION, account_id=SAMPLE_ACCOUNT_ID, key_ids=None):
    """返回模板变量：三个 CMK 的 ARN 与本环境凭据 ARN 前缀。"""
    key_ids = dict(SAMPLE_KEY_IDS if key_ids is None else key_ids)
    prefix_arn = "acs:kms:%s:%s:key/" % (region, account_id)
    variables = {
        "key_arn_data": prefix_arn + key_ids["data"],
        "key_arn_app": prefix_arn + key_ids["app"],
        "key_arn_secrets": prefix_arn + key_ids["secrets"],
        "secret_arn_prefix": "acs:kms:%s:%s:secret/%s/%s/" % (region, account_id, prefix, environment),
    }
    return variables


def render(template_text, variables):
    """替换模板中的 ${name}；缺少变量时抛 KeyError，渲染后仍残留插值也抛错。"""
    def substitute(match):
        name = match.group(1)
        if name not in variables:
            raise KeyError("模板变量缺失: %s" % name)
        return variables[name]

    rendered = INTERPOLATION.sub(substitute, template_text)
    leftover = re.search(r"\$\{", rendered)
    if leftover:
        raise ValueError("渲染后仍有未替换的插值: %r" % rendered[leftover.start() : leftover.start() + 40])
    return rendered


def render_environment(root, environment, region=DEFAULT_REGION, account_id=SAMPLE_ACCOUNT_ID):
    """渲染一个环境的 app/ops 两份策略，返回 {name: (text, document)}。"""
    config = ENVIRONMENTS[environment]
    variables = policy_variables(config["prefix"], config["env"], region, account_id)
    rendered = {}
    for name in ("app", "ops"):
        template_path = root / "modules" / "kms" / "policies" / ("%s_policy.json.tftpl" % name)
        text = render(template_path.read_text(encoding="utf-8"), variables)
        document = json.loads(text)
        rendered[name] = (text, document)
    return rendered


def render_all_environments(root, region=DEFAULT_REGION, account_id=SAMPLE_ACCOUNT_ID):
    """渲染全部环境，返回 {environment: {role: (text, document)}}。"""
    root = Path(root)
    return {
        environment: render_environment(root, environment, region, account_id)
        for environment in ENVIRONMENTS
    }


def render_snapshot_report(root, region=DEFAULT_REGION, account_id=SAMPLE_ACCOUNT_ID):
    """把运行时渲染结果与仓库内 rendered/*.json 逐字节比对，返回 [(env, role, sha, snapshot_sha, match)]。"""
    report = []
    for environment, rendered in render_all_environments(root, region, account_id).items():
        for name in POLICY_ROLES:
            text, _document = rendered[name]
            runtime = canonical_text(text)
            snapshot_file = rendered_path(root, environment, name)
            snapshot = snapshot_file.read_text(encoding="utf-8") if snapshot_file.exists() else ""
            report.append({
                "environment": environment,
                "name": name,
                "sha256": sha256_text(runtime),
                "snapshot_sha256": sha256_text(snapshot) if snapshot else "",
                "snapshot": snapshot_file,
                "match": snapshot == runtime,
            })
    return report


def validate_document(name, document):
    """结构校验：Version、Statement 数量、Effect 取值、Action/Resource 非空。"""
    problems = []
    if document.get("Version") != "1":
        problems.append("%s: Version 不是 \"1\"" % name)
    statements = document.get("Statement")
    if not isinstance(statements, list) or not statements:
        problems.append("%s: Statement 为空" % name)
        return problems
    for index, statement in enumerate(statements):
        effect = statement.get("Effect")
        if effect not in ("Allow", "Deny"):
            problems.append("%s[%d]: Effect=%r" % (name, index, effect))
        for field in ("Action", "Resource"):
            value = statement.get(field)
            if not isinstance(value, list) or not value:
                problems.append("%s[%d]: %s 为空" % (name, index, field))
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description="渲染 RAM 策略模板")
    parser.add_argument("--root", default=str(DEFAULT_ROOT), help="仓库根目录")
    parser.add_argument("--output", default=None, help="输出目录，默认 modules/kms/policies/rendered")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    output_dir = Path(args.output) if args.output else root / "modules" / "kms" / "policies" / "rendered"
    print("渲染 RAM 策略模板（素材：modules/kms/policies/*.json.tftpl）")
    print("root: %s" % root)
    print("output: %s" % output_dir)
    print("")

    problems = []
    for environment in ENVIRONMENTS:
        rendered = render_environment(root, environment)
        for name, (text, document) in rendered.items():
            target = output_dir / environment / ("%s_policy.json" % name)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(canonical_text(text), encoding="utf-8")
            issues = validate_document("%s/%s" % (environment, name), document)
            problems.extend(issues)
            statements = document.get("Statement", [])
            allow = sum(1 for s in statements if s.get("Effect") == "Allow")
            deny = sum(1 for s in statements if s.get("Effect") == "Deny")
            print("[PASS] %-10s statements=%d allow=%d deny=%d -> %s" % (
                "%s/%s" % (environment, name), len(statements), allow, deny, target.relative_to(root)))

    print("")
    if problems:
        for problem in problems:
            print("[FAIL] %s" % problem)
        print("RESULT: FAIL problems=%d" % len(problems))
        return 1
    print("RESULT: PASS environments=%d documents=%d" % (len(ENVIRONMENTS), len(ENVIRONMENTS) * 2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
