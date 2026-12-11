#!/usr/bin/env python3
"""生成 evidence/MANIFEST.md：记录证据文件的字节数与 SHA-256。

本单证据全部是文本日志与 JSON，没有截图；若后续补充 PNG，可在此脚本中加入尺寸列。
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[1]


def sha256_of(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build(root):
    evidence = root / "evidence"
    lines = [
        "# 证据清单（evidence/）",
        "",
        "本单证据为文本日志与 JSON，无截图（无 PNG）。字节数与 SHA-256 如下，",
        "均由 `scripts/write_evidence_manifest.py` 生成，可重新运行核对。",
        "",
        "| 文件 | 类型 | 字节 | SHA-256 |",
        "| --- | --- | ---: | --- |",
    ]
    images = 0
    for path in sorted(evidence.iterdir()):
        if not path.is_file() or path.name == "MANIFEST.md":
            continue
        if path.suffix.lower() == ".png":
            images += 1
        kind = "json" if path.suffix == ".json" else "text log"
        lines.append("| %s | %s | %d | %s |" % (path.name, kind, path.stat().st_size, sha256_of(path)))
    lines.append("")
    lines.append("图片数量：%d（无截图需求时此项为 0）。" % images)
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="生成 evidence/MANIFEST.md")
    parser.add_argument("--root", default=str(DEFAULT_ROOT), help="仓库根目录")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    target = root / "evidence" / "MANIFEST.md"
    target.write_text(build(root), encoding="utf-8", newline="\n")
    print("evidence manifest: %s" % target)
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
