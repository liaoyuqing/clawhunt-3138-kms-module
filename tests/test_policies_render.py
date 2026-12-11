"""策略渲染：插值替换、结构校验、缺少变量报错。"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import render_policies  # noqa: E402


class PoliciesRenderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dev = render_policies.render_environment(ROOT, "dev")
        cls.prod = render_policies.render_environment(ROOT, "prod")

    def test_no_leftover_interpolation(self):
        for name, (text, _document) in list(self.dev.items()) + list(self.prod.items()):
            self.assertNotIn("$" + "{", text, "%s 渲染后仍含插值" % name)

    def test_app_policy_actions(self):
        statements = self.dev["app"][1]["Statement"]
        self.assertEqual(2, len(statements))
        self.assertEqual({"kms:Decrypt", "kms:GenerateDataKey"}, set(statements[0]["Action"]))
        self.assertEqual(["kms:GetSecretValue"], statements[1]["Action"])

    def test_app_policy_covers_three_keys(self):
        resources = self.dev["app"][1]["Statement"][0]["Resource"]
        self.assertEqual(3, len(resources))
        for name in ("data", "app", "secrets"):
            self.assertTrue(any(render_policies.SAMPLE_KEY_IDS[name] in resource for resource in resources),
                            "缺少 %s 的 ARN" % name)

    def test_app_policy_cannot_manage_keys(self):
        actions = {action for statement in self.dev["app"][1]["Statement"] for action in statement["Action"]}
        for forbidden in ("kms:CreateKey", "kms:ScheduleKeyDeletion", "kms:PutSecretValue"):
            self.assertNotIn(forbidden, actions)

    def test_ops_policy_grants_no_decrypt_and_has_no_deny(self):
        statements = self.dev["ops"][1]["Statement"]
        self.assertEqual([], [s for s in statements if s["Effect"] == "Deny"])
        allowed = {a for s in statements if s["Effect"] == "Allow" for a in s["Action"]}
        self.assertIn("kms:GetSecretValue", allowed)
        for forbidden in ("kms:Decrypt", "kms:GenerateDataKey", "kms:ReEncryptFrom", "kms:ReEncryptTo"):
            self.assertNotIn(forbidden, allowed, "运维策略不应授予 %s" % forbidden)

    def test_runtime_rendering_matches_snapshot_files(self):
        report = render_policies.render_snapshot_report(ROOT)
        self.assertEqual(4, len(report))
        for item in report:
            self.assertTrue(item["match"], "%s/%s 与 rendered 快照不一致" % (item["environment"], item["name"]))

    def test_secret_prefix_is_environment_scoped(self):
        dev_resource = self.dev["app"][1]["Statement"][1]["Resource"][0]
        prod_resource = self.prod["app"][1]["Statement"][1]["Resource"][0]
        self.assertIn("/mbrspace/dev/", dev_resource)
        self.assertIn("/mbrspace/prod/", prod_resource)
        self.assertNotEqual(dev_resource, prod_resource)

    def test_validate_document_reports_bad_effect(self):
        problems = render_policies.validate_document("x", {"Version": "1", "Statement": [{"Effect": "Maybe", "Action": ["a"], "Resource": ["r"]}]})
        self.assertTrue(any("Effect" in problem for problem in problems))

    def test_missing_variable_raises(self):
        with self.assertRaises(KeyError):
            render_policies.render("$" + "{missing}", {})


if __name__ == "__main__":
    unittest.main()
