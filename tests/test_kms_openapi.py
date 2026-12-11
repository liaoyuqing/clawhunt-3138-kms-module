"""KMS OpenAPI 客户端与本地协议网关：签名计算、请求构造、判定与错误码。"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import kms_openapi  # noqa: E402
import kms_policy_gateway as gateway_module  # noqa: E402
import ram_boundary_check as boundary  # noqa: E402
import render_policies  # noqa: E402

FIXED_TIMESTAMP = "2026-01-01T00:00:00Z"
FIXED_NONCE = "00000000-0000-0000-0000-000000000000"


class SigningTest(unittest.TestCase):
    def test_percent_encode_escapes_reserved_characters(self):
        self.assertEqual("a%20b", kms_openapi.percent_encode("a b"))
        self.assertEqual("a%2Ab", kms_openapi.percent_encode("a*b"))
        self.assertEqual("a~b", kms_openapi.percent_encode("a~b"))
        self.assertEqual("%2F", kms_openapi.percent_encode("/"))

    def test_canonicalized_query_sorted_and_without_signature(self):
        query = kms_openapi.canonicalized_query({"b": "2", "a": "1", "Signature": "ignored"})
        self.assertEqual("a=1&b=2", query)

    def test_string_to_sign_shape(self):
        signed = kms_openapi.string_to_sign("POST", "/", {"Action": "DescribeKey"})
        self.assertEqual("POST&%2F&Action%3DDescribeKey", signed)

    def test_signature_is_stable_for_fixed_input(self):
        profile = {"role": "test", "access_key_id": "test-ak", "access_key_secret": "test-secret"}
        params = kms_openapi.build_params(profile, "DescribeKey", {"KeyId": "key-example"},
                                          timestamp=FIXED_TIMESTAMP, nonce=FIXED_NONCE)
        signed = kms_openapi.string_to_sign("POST", "/", params)
        self.assertEqual("SJdpAGQT4fxsSdOTsdq3cW54RP8=", kms_openapi.sign("test-secret", signed))

    def test_build_params_carries_common_fields_only(self):
        profile = {"role": "test", "access_key_id": "test-ak", "access_key_secret": "test-secret"}
        params = kms_openapi.build_params(profile, "Decrypt", {"KeyId": "key-example"},
                                          timestamp=FIXED_TIMESTAMP, nonce=FIXED_NONCE)
        for field in ("Action", "Version", "Format", "AccessKeyId", "SignatureMethod",
                      "SignatureVersion", "SignatureNonce", "Timestamp", "RegionId"):
            self.assertIn(field, params)
        self.assertNotIn("Signature", params, "签名放在传输层，不重复进参数表")
        self.assertEqual("2016-01-20", params["Version"])
        self.assertEqual("key-example", params["KeyId"])


class GatewayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rendered = render_policies.render_environment(ROOT, "dev", boundary.REGION, boundary.ACCOUNT_ID)
        cls.documents = {role: rendered[role][1] for role in rendered}
        cls.gateway = gateway_module.PolicyGateway(cls.documents)
        cls.transport = kms_openapi.StubTransport(cls.gateway)

    def call(self, role, action, params):
        client = kms_openapi.KmsClient(kms_openapi.stub_profile(role), self.transport)
        return client.call(action, params)

    def test_ops_cannot_decrypt_app_key(self):
        record = self.call("ops", "Decrypt", {"KeyId": render_policies.SAMPLE_KEY_IDS["app"]})
        self.assertEqual(403, record["response"]["status"])
        self.assertEqual("Forbidden.RAM", record["error"]["code"])
        self.assertEqual("ImplicitDeny", record["response"]["body"]["Decision"])
        self.assertIsNone(record["response"]["body"]["MatchedStatement"])

    def test_gateway_renders_policies_at_runtime(self):
        _gateway, provenance = gateway_module.load_gateway("dev", ROOT, collect=True, verbose=False)
        self.assertEqual("rendered from .tftpl at runtime", provenance["origin"])
        self.assertEqual(4, len(provenance["policies"]))
        self.assertTrue(provenance["render_match"])

    def test_ops_can_schedule_key_deletion(self):
        record = self.call("ops", "ScheduleKeyDeletion", {"KeyId": render_policies.SAMPLE_KEY_IDS["app"], "PendingWindowInDays": "30"})
        self.assertEqual(200, record["response"]["status"])
        self.assertIn("DeletionDate", record["response"]["body"])

    def test_app_reads_own_environment_secret(self):
        record = self.call("app", "GetSecretValue", {"SecretName": "mbrspace/dev/db_password"})
        self.assertEqual(200, record["response"]["status"])
        body = record["response"]["body"]
        self.assertEqual("mbrspace/dev/db_password", body["SecretName"])
        self.assertTrue(body["SecretData"].startswith("stub-secret-material-for-"))
        self.assertEqual(["ACSCurrent"], body["VersionStages"])

    def test_app_cannot_read_other_environment_secret(self):
        record = self.call("app", "GetSecretValue", {"SecretName": "mbrspace/prod/db_password"})
        self.assertEqual(403, record["response"]["status"])
        self.assertEqual("ImplicitDeny", record["response"]["body"]["Decision"])
        self.assertIsNone(record["response"]["body"]["MatchedStatement"])

    def test_app_cannot_write_secret(self):
        record = self.call("app", "PutSecretValue", {"SecretName": "mbrspace/dev/db_password", "SecretData": "x"})
        self.assertEqual(403, record["response"]["status"])
        self.assertEqual("ImplicitDeny", record["response"]["body"]["Decision"])

    def test_app_can_decrypt_data_key(self):
        record = self.call("app", "Decrypt", {"KeyId": render_policies.SAMPLE_KEY_IDS["data"]})
        self.assertEqual(200, record["response"]["status"])
        self.assertIn("Plaintext", record["response"]["body"])

    def test_unknown_principal_is_rejected_like_the_cloud(self):
        params = kms_openapi.build_params({"access_key_id": "stub-principal-nobody", "access_key_secret": "x"},
                                          "DescribeKey", {"KeyId": render_policies.SAMPLE_KEY_IDS["app"]})
        status, _, body = self.gateway.handle(params, "x", {})
        self.assertEqual(404, status)
        self.assertEqual("InvalidAccessKeyId.NotFound", body["Code"])

    def test_tampered_signature_is_rejected(self):
        profile = kms_openapi.stub_profile("app")
        params = kms_openapi.build_params(profile, "GetSecretValue", {"SecretName": "mbrspace/dev/db_password"})
        status, _, body = self.gateway.handle(params, "bm90LWEtc2lnbmF0dXJl", profile)
        self.assertEqual(400, status)
        self.assertEqual("SignatureDoesNotMatch", body["Code"])

    def test_resource_mapping_uses_arn_suffix(self):
        self.assertEqual("acs:kms:%s:%s:secret/mbrspace/dev/db_password" % (boundary.REGION, boundary.ACCOUNT_ID),
                         self.gateway.resource_for("GetSecretValue", {"SecretName": "mbrspace/dev/db_password"}))
        self.assertEqual("acs:kms:%s:%s:key/%s" % (boundary.REGION, boundary.ACCOUNT_ID, render_policies.SAMPLE_KEY_IDS["app"]),
                         self.gateway.resource_for("Decrypt", {"KeyId": render_policies.SAMPLE_KEY_IDS["app"]}))


class AcceptanceCaseGroupingTest(unittest.TestCase):
    """AC2 的判定对象只有 cmk_app 的 Decrypt（策略未授予 → 隐式拒绝）；边界用例单独成组。"""

    def setUp(self):
        import ac_cloud_call

        self.module = ac_cloud_call

    def test_ac2_cases_are_only_the_decrypt_and_manage_pair(self):
        ac2 = [case for case in self.module.CASES if case[1] == "AC2"]
        self.assertEqual(["AC2-01", "AC2-02"], [case[0] for case in ac2])
        self.assertEqual(["Decrypt", "ScheduleKeyDeletion"], [case[3] for case in ac2])
        self.assertEqual("ImplicitDeny", ac2[0][5])

    def test_data_key_probe_is_informational_and_not_an_ac_case(self):
        self.assertNotIn("AC2-03", [case[0] for case in self.module.CASES])
        self.assertEqual(1, len(self.module.INFO_CASES))
        self.assertEqual("AC2", self.module.INFO_CASES[0][1])


if __name__ == "__main__":
    unittest.main()
