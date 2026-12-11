#!/usr/bin/env python3
"""校验 MANIFEST.sha256：逐文件比对哈希，报告缺失 / 变更 / 未登记文件。

退出码：0 全部一致；1 存在差异。典型用途是在干净副本上确认发布内容与清单一致。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import write_manifest  # 同目录，复用排除规则与哈希实现

DEFAULT_ROOT = Path(__file__).resolve().parents[1]


def parse_manifest(path):
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        digest, _, relative = line.partition("  ")
        entries.append((digest.strip(), relative.strip()))
    return entries


def main(argv=None):
    parser = argparse.ArgumentParser(description="校验 MANIFEST.sha256")
    parser.add_argument("--root", default=str(DEFAULT_ROOT), help="仓库根目录")
    parser.add_argument("--manifest", default=None, help="清单文件，默认 <root>/MANIFEST.sha256")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    manifest_path = Path(args.manifest) if args.manifest else root / "MANIFEST.sha256"
    if not manifest_path.exists():
        print("[FAIL] 清单不存在: %s" % manifest_path)
        print("RESULT: FAIL missing_manifest=1")
        return 1

    entries = parse_manifest(manifest_path)
    listed = {relative for _, relative in entries}
    changed = []
    missing = []
    for digest, relative in entries:
        target = root / relative
        if not target.exists():
            missing.append(relative)
            continue
        actual = write_manifest.sha256_of(target)
        if actual != digest:
            changed.append((relative, digest, actual))

    extra = [relative.as_posix() for relative in write_manifest.iter_files(root) if relative.as_posix() not in listed]

    for relative in missing:
        print("[FAIL] missing  %s" % relative)
    for relative, expected, actual in changed:
        print("[FAIL] changed  %s expected=%s actual=%s" % (relative, expected[:12], actual[:12]))
    for relative in extra:
        print("[FAIL] unlisted %s" % relative)

    print("")
    print("RESULT: %s files=%d changed=%d missing=%d unlisted=%d" % (
        "PASS" if not (changed or missing or extra) else "FAIL",
        len(entries), len(changed), len(missing), len(extra)))
    return 0 if not (changed or missing or extra) else 1


if __name__ == "__main__":
    sys.exit(main())
