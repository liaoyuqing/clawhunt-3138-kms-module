"""plan_semantics_check 的断言覆盖与负向对照。"""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import plan_semantics_check as checker  # noqa: E402


class PlanSemanticsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.checks = checker.check_repository(ROOT)
        cls.by_id = {item["id"]: item for item in cls.checks}

    def test_all_checks_pass(self):
        failed = [item for item in self.checks if not item["ok"]]
        self.assertEqual([], failed, "存在失败断言: %s" % failed)

    def test_check_ids_unique(self):
        ids = [item["id"] for item in self.checks]
        self.assertEqual(len(ids), len(set(ids)))

    def test_three_cmks_present(self):
        for name in ("data", "app", "secrets"):
            self.assertTrue(self.by_id["key.%s.automatic_rotation" % name]["ok"])
            self.assertTrue(self.by_id["key.%s.pending_window" % name]["ok"])

    def test_rotation_default_365_days(self):
        self.assertIn("365", self.by_id["var.rotation_interval.default"]["message"])

    def test_alias_naming(self):
        for name in ("data", "app", "secrets"):
            self.assertIn("alias/", self.by_id["alias.%s.format" % name]["message"])

    def test_inventory_lists_five_credentials(self):
        message = self.by_id["secrets.inventory"]["message"]
        self.assertIn("alert_webhook_url", message)
        self.assertEqual(5, message.count(",") + 1)

    def test_negative_control_zero_rotation_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "repo"
            shutil.copytree(ROOT, target, ignore=shutil.ignore_patterns("evidence", ".git", "__pycache__", ".terraform"))
            variables = target / "modules" / "kms" / "variables.tf"
            original = variables.read_text(encoding="utf-8")
            mutated = original.replace('default     = "365d"', 'default     = "0d"')
            self.assertNotEqual(original, mutated, "变量默认值片段未命中，负向对照无效")
            variables.write_text(mutated, encoding="utf-8")
            mutated_checks = {item["id"]: item for item in checker.check_repository(target)}
            self.assertFalse(mutated_checks["var.rotation_interval.default"]["ok"])

    def test_negative_control_missing_readme_section_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "repo"
            shutil.copytree(ROOT, target, ignore=shutil.ignore_patterns("evidence", ".git", "__pycache__", ".terraform"))
            readme = target / "README.md"
            readme.write_text(readme.read_text(encoding="utf-8").replace("## 9. 回滚：凭据版本回退", "## 9. 回滚"), encoding="utf-8")
            mutated_checks = {item["id"]: item for item in checker.check_repository(target)}
            self.assertFalse(mutated_checks["readme.heading.version"]["ok"])


if __name__ == "__main__":
    unittest.main()
