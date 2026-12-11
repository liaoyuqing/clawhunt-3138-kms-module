"""MANIFEST.sha256 与实际文件一致性。"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import verify_manifest  # noqa: E402
import write_manifest  # noqa: E402


class ManifestTest(unittest.TestCase):
    def test_manifest_exists_and_covers_sources(self):
        manifest = ROOT / "MANIFEST.sha256"
        self.assertTrue(manifest.exists(), "先运行 python scripts/write_manifest.py")
        entries = verify_manifest.parse_manifest(manifest)
        self.assertGreaterEqual(len(entries), 15)

    def test_manifest_hashes_match(self):
        entries = verify_manifest.parse_manifest(ROOT / "MANIFEST.sha256")
        mismatched = []
        for digest, relative in entries:
            target = ROOT / relative
            if not target.exists() or write_manifest.sha256_of(target) != digest:
                mismatched.append(relative)
        self.assertEqual([], mismatched)

    def test_manifest_has_no_duplicates(self):
        entries = verify_manifest.parse_manifest(ROOT / "MANIFEST.sha256")
        paths = [relative for _, relative in entries]
        self.assertEqual(len(paths), len(set(paths)))

    def test_manifest_excludes_evidence_and_itself(self):
        entries = verify_manifest.parse_manifest(ROOT / "MANIFEST.sha256")
        for _, relative in entries:
            self.assertFalse(relative.startswith("evidence/"), relative)
            self.assertNotEqual("MANIFEST.sha256", relative)


if __name__ == "__main__":
    unittest.main()
