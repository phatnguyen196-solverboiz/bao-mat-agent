import unittest

from baomat_agent.config_rules import analyze_headers, redact_cors_value, redact_set_cookie


class CorsTests(unittest.TestCase):
    def cors(self, *lines):
        return [f for f in analyze_headers("snapshot", "\n".join(lines))
                if f.rule_id.startswith("HTTP-03")]

    def test_no_claim_from_unrelated_or_intermediate_headers(self):
        self.assertEqual(self.cors("Vary: Origin", "Content-Type: text/plain"), [])
        self.assertEqual(self.cors("Access-Control-Allow-Methods: GET"), [])
        for status in (304, 407):
            self.assertEqual(self.cors(f"HTTP/1.1 {status}", "Access-Control-Allow-Origin: *"), [])

    def test_hsts_for_http_or_ip_in_har_records_only_a_present_header(self):
        self.assertEqual(analyze_headers("h", "Date: today", hsts_applicable=False), [])
        for policy in ("max-age=0", "max-age=86400", "unknown private information"):
            finding, = analyze_headers("h", "HTTP/2 200\nDate: today\nStrict-Transport-Security: " + policy,
                                       hsts_applicable=False)
            self.assertEqual((finding.rule_id, finding.line, finding.status), ("HTTP-005", 3, "review"))
            self.assertNotIn(policy, repr(finding))

    def test_wildcard_is_never_credentialed_access(self):
        acao = "Access-Control-Allow-Origin: *"
        wildcard, = self.cors(acao)
        both, = self.cors(acao, "Access-Control-Allow-Credentials: true")
        self.assertEqual((wildcard.rule_id, both.rule_id), ("HTTP-033", "HTTP-034"))
        for f in (wildcard, both):
            self.assertEqual(f.status, "review")
            self.assertIn("trình duyệt từ chối dấu sao", f.impact)

    def test_null_and_include_have_distinct_evidence(self):
        null = "Access-Control-Allow-Origin: null"
        ordinary, = self.cors(null)
        credentialed, = self.cors(null, "Access-Control-Allow-Credentials: true")
        self.assertEqual((ordinary.rule_id, credentialed.rule_id), ("HTTP-035", "HTTP-036"))
        self.assertEqual(credentialed.severity, "medium")

    def test_origins_are_exact_or_outside_recognized_forms(self):
        for value in ("https://hidden.invalid", "http://10.0.0.1:8080", "https://[::1]",
                      "http://intranet", "https://docs.example.invalid."):
            f, = self.cors("Access-Control-Allow-Origin: " + value)
            self.assertEqual(f.rule_id, "HTTP-037", value)
            self.assertNotIn(value, repr(f))
        for value in ("NULL", "", "https://example.invalid/", "https://EXAMPLE.invalid",
                      "https://example.invalid:443", "https://bad:70000", "https://user@url.invalid",
                      "https://127.1", "https://0xdeadbeef", "https://100.300.4.5",
                      "https://a.invalid, https://b.invalid", "https://*.invalid", "https://[::2::1]"):
            f, = self.cors("Access-Control-Allow-Origin: " + value)
            self.assertEqual(f.rule_id, "HTTP-031", value)
        f, = self.cors("Access-Control-Allow-Origin: null", "Access-Control-Allow-Origin: null")
        self.assertEqual(f.rule_id, "HTTP-031")

    def test_case_sensitive_credentials_and_singleton_headers(self):
        origin = "Access-Control-Allow-Origin: https://private-org.invalid"
        f, = self.cors("Access-Control-Allow-Credentials: true")
        self.assertEqual(f.rule_id, "HTTP-030")
        for fields in (["True"], ["true, true"], ["true", "true"], ["false"]):
            results = self.cors(origin, *["Access-Control-Allow-Credentials: " + v for v in fields])
            self.assertEqual([f.rule_id for f in results], ["HTTP-032", "HTTP-037"])
            self.assertNotIn("private-org", repr(results))

    def test_cache_condition_depends_on_origin_and_cache_headers(self):
        origin = "Access-Control-Allow-Origin: https://context.invalid"
        conditional, = self.cors(origin, "Vary: Accept")
        self.assertIn("Nếu máy chủ thay đổi", conditional.conditions)
        for variant in ("Origin", "accept-encoding, OrIgIn", "*"):
            f, = self.cors(origin, "Vary: " + variant)
            self.assertNotIn("Nếu máy chủ thay đổi", f.conditions)
        for setting in ("private, NO-STORE", 'extension="secret, no-store", no-store'):
            f, = self.cors(origin, "Cache-Control: " + setting)
            self.assertNotIn("Nếu máy chủ thay đổi", f.conditions)
        f, = self.cors(origin, 'Cache-Control: extension="x, no-store"')
        self.assertIn("Nếu máy chủ thay đổi", f.conditions)
        f, = self.cors("Access-Control-Allow-Origin: *", "Vary: Accept")
        self.assertNotIn("cache", f.conditions)

    def test_redacted_inputs_have_identical_findings(self):
        headers = [
            ("access-control-allow-origin", "https://confidential.invalid:9999"),
            ("access-control-allow-credentials", "true"),
            ("vary", "X-secret-name, Origin"), ("cache-control", 'extension="confidential"'),
        ]
        raw = [name + ": " + value for name, value in headers]
        safe = [name + ": " + redact_cors_value(name, value) for name, value in headers]
        self.assertEqual(self.cors(*raw), self.cors(*safe))
        self.assertNotIn("confidential", repr(safe))
        self.assertNotIn("X-secret", repr(safe))

    def test_cookie_redaction_preserves_rules_and_removes_values(self):
        for raw in ("unique_name=secret; Domain=secret.invalid; Path=/secret; Secure; HttpOnly",
                    "unique_name=secret; HttpOnly", "unique_name=secret; secure=false",
                    "unique_name=secret; Path=/secret, n=secret"):
            safe = redact_set_cookie(raw)
            self.assertNotIn("secret", safe)
            self.assertNotIn("unique_name", safe)
            self.assertEqual(analyze_headers("h", "Set-Cookie: " + raw),
                             analyze_headers("h", "Set-Cookie: " + safe))


if __name__ == "__main__":
    unittest.main()
