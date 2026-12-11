"""RAM 策略判定器：AC2 / AC3 正反断言与判定器自身的负向对照。"""

import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import ram_boundary_check as boundary  # noqa: E402
import render_policies  # noqa: E402


class RamBoundaryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dev = render_policies.render_environment(ROOT, "dev", boundary.REGION, boundary.ACCOUNT_ID)
        cls.prod = render_policies.render_environment(ROOT, "prod", boundary.REGION, boundary.ACCOUNT_ID)
        cls.results = {item["id"]: item for item in boundary.run_cases(cls.dev, cls.prod)}

    def test_all_cases_pass(self):
        failed = [item for item in self.results.values() if not item["ok"]]
        self.assertEqual([], failed)

    def test_ac2_ops_cannot_decrypt_app_key(self):
        item = self.results["ops-cmk-app-decrypt"]
        self.assertEqual("Deny", item["actual"])
        self.assertEqual(2, item["statement"], "应命中第 3 条（索引 2）显式 Deny")

    def test_ac2_ops_cannot_generate_data_key_on_app_key(self):
        self.assertEqual("Deny", self.results["ops-cmk-app-generate-data-key"]["actual"])

    def test_ac3_app_reads_own_env_secret(self):
        self.assertEqual("Allow", self.results["app-secret-dev-get"]["actual"])

    def test_ac3_app_cannot_read_other_env_secret(self):
        self.assertEqual("ImplicitDeny", self.results["app-secret-prod-get"]["actual"])

    def test_ops_can_manage_but_not_read(self):
        self.assertEqual("Allow", self.results["ops-cmk-app-schedule-deletion"]["actual"])
        self.assertEqual("Allow", self.results["ops-secret-version-stage"]["actual"])
        self.assertEqual("Allow", self.results["ops-secret-dev-get"]["actual"])
        self.assertEqual(1, self.results["ops-secret-dev-get"]["statement"])

    def test_deny_precedence_over_allow(self):
        document = {
            "Version": "1",
            "Statement": [
                {"Effect": "Allow", "Action": ["kms:*"], "Resource": ["*"]},
                {"Effect": "Deny", "Action": ["kms:Decrypt"], "Resource": ["*"]},
            ],
        }
        self.assertEqual("Deny", boundary.evaluate(document, "kms:Decrypt", "acs:kms:x")["decision"])
        self.assertEqual("Allow", boundary.evaluate(document, "kms:DescribeKey", "acs:kms:x")["decision"])

    def test_action_case_insensitive_and_wildcard(self):
        self.assertTrue(boundary.action_matches("kms:decrypt", "kms:Decrypt"))
        self.assertTrue(boundary.action_matches("kms:Get*", "kms:GetSecretValue"))
        self.assertFalse(boundary.action_matches("kms:GetSecretValue", "kms:PutSecretValue"))

    def test_resource_wildcard_is_anchored(self):
        self.assertTrue(boundary.resource_matches("acs:kms:*:secret/mbrspace/dev/*", "acs:kms:cn-hangzhou:1:secret/mbrspace/dev/db_password"))
        self.assertFalse(boundary.resource_matches("acs:kms:*:secret/mbrspace/dev/*", "acs:kms:cn-hangzhou:1:secret/mbrspace/prod/db_password"))

    def test_negative_control_removing_deny_would_allow(self):
        document = copy.deepcopy(self.dev["ops"][1])
        document["Statement"] = [s for s in document["Statement"] if s.get("Effect") != "Deny"]
        self.assertEqual("ImplicitDeny", boundary.evaluate(document, "kms:Decrypt", boundary.KEY_ARNS["app"])["decision"])
        widened = copy.deepcopy(document)
        widened["Statement"].append({"Effect": "Allow", "Action": ["kms:*"], "Resource": ["*"]})
        self.assertEqual("Allow", boundary.evaluate(widened, "kms:Decrypt", boundary.KEY_ARNS["app"])["decision"])

    def test_unrelated_action_is_implicit_deny(self):
        self.assertEqual("ImplicitDeny", boundary.evaluate(self.dev["app"][1], "kms:CreateKey", "*")["decision"])


if __name__ == "__main__":
    unittest.main()
