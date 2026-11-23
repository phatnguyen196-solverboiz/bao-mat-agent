import json
import unittest

from baomat_agent.access_rules import analyze_access


class AccessTests(unittest.TestCase):
    def setUp(self):
        self.spec = {
            "openapi": "3.1.0",
            "paths": {"/private-record-name": {"get": {}}},
            "components": {
                "securitySchemes": {
                    "session": {"type": "apiKey", "in": "cookie", "name": "session"},
                    "token": {"type": "http", "scheme": "bearer"},
                }
            },
        }

    def findings(self):
        return analyze_access("openapi.json", json.dumps(self.spec))

    def test_document_policy_inherited_without_revealing_route(self):
        self.spec["security"] = [{"token": []}]
        finding, = self.findings()
        self.assertEqual((finding.rule_id, finding.status), ("API-01", "strength"))
        self.assertIn("Kế thừa", finding.evidence)
        self.assertIn("GET", finding.evidence)
        self.assertNotIn("private-record-name", repr(finding))

    def test_operation_empty_list_overrides_required_root(self):
        self.spec["security"] = [{"token": []}]
        self.spec["paths"]["/private-record-name"]["get"]["security"] = []
        finding, = self.findings()
        self.assertEqual((finding.rule_id, finding.status), ("API-02", "review"))
        self.assertIn("cấp thao tác", finding.evidence)

    def test_operation_can_require_auth_even_if_document_is_public(self):
        self.spec["security"] = []
        self.spec["paths"]["/private-record-name"]["get"]["security"] = [{"session": []}]
        self.assertEqual(self.findings()[0].rule_id, "API-01")

    def test_or_anonymous_alternative(self):
        for alternatives, expected in (
            ([{"token": []}, {"session": []}], "API-01"),
            ([{"token": []}, {}], "API-02"),
            ([{}, {"session": []}], "API-02"),
        ):
            with self.subTest(alternatives=alternatives):
                self.spec["security"] = alternatives
                self.assertEqual(self.findings()[0].rule_id, expected)

    def test_and_requires_every_named_scheme_to_be_supported(self):
        self.spec["security"] = [{"session": [], "token": []}]
        self.assertEqual(self.findings()[0].rule_id, "API-01")
        del self.spec["components"]["securitySchemes"]["session"]
        self.assertEqual(self.findings()[0].rule_id, "API-04")

    def test_missing_null_and_empty_are_distinct(self):
        self.assertEqual(self.findings()[0].rule_id, "API-03")
        self.spec["security"] = None
        self.assertEqual(self.findings()[0].rule_id, "API-04")
        self.spec["security"] = []
        self.assertEqual(self.findings()[0].rule_id, "API-02")
        self.spec["paths"]["/private-record-name"]["get"]["security"] = None
        self.assertEqual(self.findings()[0].rule_id, "API-04")

    def test_unknown_refs_invalid_operations_and_unsuitable_policy_types(self):
        self.spec["components"]["securitySchemes"]["remote"] = {"$ref": "other.json"}
        for policy in ([{"remote": []}], [{"token": "wrong"}], False, ["wrong"]):
            with self.subTest(policy=policy):
                self.spec["security"] = policy
                self.assertEqual(self.findings()[0].rule_id, "API-04")
        self.spec["paths"]["/private-record-name"]["get"] = None
        self.assertEqual(self.findings()[0].rule_id, "API-04")

    def test_path_reference_reported_as_unassessed_and_empty_paths_produce_no_control(self):
        self.spec["paths"] = {"x-metadata": {}, "/r": {"$ref": "other.json"}}
        finding, = self.findings()
        self.assertEqual((finding.rule_id, finding.status), ("API-05", "review"))
        self.spec["paths"] = {}
        self.assertEqual(self.findings(), [])

    def test_unsupported_version_or_invalid_document(self):
        for content in ({"openapi": "3.2.0", "paths": {}}, {"openapi": "3.1.0", "paths": []}, None):
            with self.subTest(content=content), self.assertRaises(ValueError):
                analyze_access("openapi.json", json.dumps(content))

    def test_ambiguous_or_nonstandard_openapi_json_is_unassessed(self):
        for field in ('"security":[],"security":[{}]', '"x-value":-Infinity'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                analyze_access("openapi.json", '{"openapi":"3.1.0","paths":{},' + field + '}')

    def test_incomplete_schemes_and_mutual_tls_version(self):
        self.spec["security"] = [{"test": []}]
        for version, scheme, expected in (
            ("3.1.0", {"type": "apiKey", "in": "cookie"}, "API-04"),
            ("3.1.0", {"type": "apiKey", "name": "header", "in": "elsewhere"}, "API-04"),
            ("3.1.0", {"type": "http"}, "API-04"),
            ("3.0.3", {"type": "mutualTLS"}, "API-04"),
            ("3.1.0", {"type": "mutualTLS"}, "API-01"),
        ):
            with self.subTest(version=version, scheme=scheme):
                self.spec["components"]["securitySchemes"]["test"] = scheme
                self.spec["openapi"] = version
                self.assertEqual(self.findings()[0].rule_id, expected)


if __name__ == "__main__":
    unittest.main()
