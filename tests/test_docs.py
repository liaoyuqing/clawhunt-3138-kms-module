"""文档与清单：README 必需内容、凭据命名表、无真实域名。"""

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


class DocsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.readme = (ROOT / "README.md").read_text(encoding="utf-8")

    def test_readme_required_sections(self):
        for heading in ("## 2. 三个主密钥", "## 6. 运行与测试", "## 7. AC 对应证据",
                        "## 8. 回滚：取消计划删除", "## 9. 回滚：凭据版本回退",
                        "## 10. 依赖与对接点"):
            self.assertIn(heading, self.readme)

    def test_readme_has_test_commands(self):
        for command in ("terraform fmt -check -recursive", "terraform -chdir=envs/dev validate",
                        "python -m unittest discover -s tests -v", "python scripts/ram_boundary_check.py"):
            self.assertIn(command, self.readme)

    def test_readme_rollback_commands(self):
        self.assertIn("aliyun kms CancelKeyDeletion", self.readme)
        self.assertIn("aliyun kms UpdateSecretVersionStage", self.readme)
        self.assertIn("--VersionStage ACSCurrent", self.readme)

    def test_readme_documents_naming_rule(self):
        self.assertIn("{prefix}/{env}/{name}", self.readme)

    def test_readme_documents_all_variables(self):
        for variable in ("prefix", "env", "rotation_interval", "app_role_name", "ops_role_name"):
            self.assertIn(variable, self.readme)

    def test_inventory_has_five_rows(self):
        lines = [line for line in (ROOT / "docs" / "secret-inventory.csv").read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(6, len(lines), "表头 + 5 行")
        names = [line.split(",")[0] for line in lines[1:]]
        self.assertEqual(["db_password", "redis_password", "jwt_signing_key", "qr_login_app_secret", "alert_webhook_url"], names)

    def test_no_real_domains(self):
        urls = re.findall(r"https?://([A-Za-z0-9._-]+)", self.readme)
        self.assertTrue(urls, "README 至少应有一个示例 webhook")
        for host in urls:
            self.assertTrue(host.endswith(".invalid") or host.endswith("example.com") or host.startswith("mirrors."),
                            "疑似真实域名: %s" % host)

    def test_outputs_do_not_expose_secret_data(self):
        outputs = (ROOT / "modules" / "kms" / "outputs.tf").read_text(encoding="utf-8")
        self.assertNotIn("secret_data", outputs)
        self.assertNotIn("random_password.generated", outputs)


if __name__ == "__main__":
    unittest.main()
