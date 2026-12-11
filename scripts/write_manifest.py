#!/usr/bin/env python3
"""生成 MANIFEST.sha256：对仓库内全部交付文件计算 SHA-256。

默认排除：.git、evidence（自带 MANIFEST.md）、__pycache__、.terraform 目录、
本地 state 文件与 MANIFEST.sha256 自身。输出格式为 "<sha256>  <相对路径>"，
按相对路径排序，便于 diff 与人工比对。
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
EXCLUDED_DIRS = {".git", "evidence", "__pycache__", ".terraform"}
EXCLUDED_FILES = {"MANIFEST.sha256"}
EXCLUDED_SUFFIXES = (".tfstate", ".tfstate.backup", ".pyc")


def iter_files(root):
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if any(part in EXCLUDED_DIRS for part in relative.parts):
            continue
        if relative.name in EXCLUDED_FILES or relative.name.endswith(EXCLUDED_SUFFIXES):
            continue
        yield relative


def sha256_of(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_manifest(root):
    lines = []
    for relative in iter_files(root):
        lines.append("%s  %s" % (sha256_of(root / relative), relative.as_posix()))
    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(description="生成 MANIFEST.sha256")
    parser.add_argument("--root", default=str(DEFAULT_ROOT), help="仓库根目录")
    parser.add_argument("--output", default=None, help="输出文件，默认 <root>/MANIFEST.sha256")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    output = Path(args.output) if args.output else root / "MANIFEST.sha256"
    lines = build_manifest(root)
    output.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("MANIFEST: %s files=%d" % (output, len(lines)))
    print("RESULT: PASS files=%d" % len(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
