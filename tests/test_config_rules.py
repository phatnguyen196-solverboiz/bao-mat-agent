import json
import unittest

from baomat_agent.config_rules import analyze_config, analyze_headers, supports_config


class DeploymentRulesTests(unittest.TestCase):
    def test_dispatch_paths(self):
        for name in ("Dockerfile", "infra/Dockerfile.prod", r"infra\app.Dockerfile", "k8s/app.json"):
            self.assertTrue(supports_config(name), name)
        for name in ("package.json", "package-lock.json", ".env", ".dockerignore", "config.yaml",
                     "Dockerfile.dockerignore", "Dockerfile.prod.dockerignore"):
            self.assertFalse(supports_config(name), name)

    def test_final_docker_stage_identity_and_line(self):
        text = "FROM base AS build\nUSER 0\nFROM app\nUSER 10001:10001\n"
        findings = analyze_config("Dockerfile", text)
        self.assertEqual([(f.rule_id, f.status, f.line) for f in findings], [("CFG-002", "strength", 4)])
        findings = analyze_config("Dockerfile", text + "USER root:root\n")
        self.assertEqual([(f.rule_id, f.status, f.line) for f in findings], [("CFG-001", "weakness", 5)])

    def test_ambiguous_or_inherited_docker_user(self):
        for text in ("FROM app", "FROM app\nUSER a_name", "FROM app\nUSER ${USER_ID}",
                     "FROM app\nUSER 0\nFROM runtime", "FROM app\nRUN <<EOF\nUSER 0\nEOF",
                     "FROM app\nUSER 1000\nRUN echo \\", "# escape=`\nFROM app\nUSER root",
                     "FROM app\nUSER 1000\nUSER"):
            with self.subTest(text=text):
                self.assertEqual([f.status for f in analyze_config("Dockerfile", text)], ["review"])

    def test_docker_logical_line(self):
        text = "FROM app\n# socket defaults\nRUN echo \\\nUSER 0\nUSER \\\n1001"
        self.assertEqual([f.line for f in analyze_config("Dockerfile", text)], [5])

    def test_kubernetes_contexts_use_container_indices_without_echoing_names(self):
        manifest = {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "spec": {"template": {"spec": {
                "containers": [{"name": "secret-data", "securityContext": {"readOnlyRootFilesystem": True}}],
                "initContainers": [{"securityContext": {"privileged": True}}],
            }}},
        }
        findings = analyze_config("deployment.json", json.dumps(manifest))
        self.assertEqual([f.rule_id for f in findings], ["CFG-102", "CFG-101"])
        self.assertIn("/spec/template/spec/containers/0/securityContext/", findings[0].evidence)
        self.assertIn("/spec/template/spec/initContainers/0/securityContext/", findings[1].evidence)
        self.assertNotIn("secret-data", repr(findings))

    def test_json_shape_and_strict_boolean(self):
        self.assertFalse(analyze_config("settings.json", '{"kind": {}, "apiVersion": "v1"}'))
        self.assertFalse(analyze_config("settings.json", '{"kind": "Other", "apiVersion": "a/v1"}'))
        self.assertEqual(analyze_config("app.json", '{"apiVersion":"v1","kind":"Pod"}')[0].status, "review")
        self.assertEqual(analyze_config("app.json", '{"a":true,"a":false}')[0].status, "review")
        self.assertEqual(analyze_config("app.json", '{"kind":NaN}')[0].status, "review")
        pod = {"kind": "Pod", "apiVersion": "v1", "spec": {"containers": [
            {"securityContext": {"privileged": "true", "readOnlyRootFilesystem": 1}}]}}
        self.assertFalse(analyze_config("app.json", json.dumps(pod)))

    def test_linux_read_only_context_with_privileges(self):
        settings = {"readOnlyRootFilesystem": True}
        spec = {"containers": [{"securityContext": settings}]}
        pod = {"kind": "Pod", "apiVersion": "v1", "spec": spec}
        for overrides in ({"privileged": True}, {"capabilities": {"add": ["SYS_ADMIN"]}}):
            with self.subTest(overrides=overrides):
                spec["containers"][0]["securityContext"] = {**settings, **overrides}
                findings = analyze_config("app.json", json.dumps(pod))
                self.assertIn("CFG-103", [f.rule_id for f in findings])
                self.assertNotIn("strength", [f.status for f in findings])
        spec["os"] = {"name": "windows"}
        self.assertEqual([f.rule_id for f in analyze_config("app.json", json.dumps(pod))], ["CFG-007"])


class HeaderRulesTests(unittest.TestCase):
    def test_reject_malformed_blocks_without_echoing_values(self):
        invalid = ["", "HTTP/1.1 200 OK", "Content-Type : text/plain", "X: yes\rX: added",
                   "X: v\n\nHTTP/2 200\nX: v", "HTTP/2 200\nX: ok\nHTTP/2 302\nX: ok",
                   "X: v\n\nsecret: body", "X: v\n folded", "X: secret\x00", "HTTP/1.1 000\nX: y",
                   "Host: example.invalid\nCookie: key=secret", "HTTP/1.1 103 Early Hints\nLink: abc"]
        for text in invalid:
            with self.subTest(text=text), self.assertRaises(ValueError) as error:
                analyze_headers("header.txt", text)
            self.assertNotIn("secret", str(error.exception))

    def test_cookie_flags_separate_for_each_line(self):
        content = ("HTTP/2 200\r\nSet-Cookie: superSecret=private; Path=/; Secure\r\n"
                   "Set-Cookie: two=private; HttpOnly\r\nSet-Cookie: three=xyz; httponly; secure\r\n\r\n")
        findings = [f for f in analyze_headers("header.txt", content) if f.rule_id.startswith("HTTP-02")]
        self.assertEqual([(f.rule_id, f.line) for f in findings],
                         [("HTTP-022", 2), ("HTTP-021", 3), ("HTTP-023", 4)])
        for hidden in ("superSecret", "private", "xyz"):
            self.assertNotIn(hidden, repr(findings))

    def test_flag_values_and_joined_cookies_get_review(self):
        for value in ("c=v; Secure=false; HttpOnly", "c=v, d=2; HttpOnly; Secure",
                      "c=v; Path=/, d=2; Secure; HttpOnly", "c=v; =bad; Secure; HttpOnly"):
            with self.subTest(value=value):
                findings = analyze_headers("header.txt", "Set-Cookie: " + value)
                self.assertEqual([f.rule_id for f in findings if f.rule_id.startswith("HTTP-02")], ["HTTP-020"])

    def test_hsts_absence_uncertainty_and_max_age(self):
        self.assertEqual(analyze_headers("header.txt", "Date: today")[0].status, "review")
        header = "Strict-Transport-Security: "
        for value in ("max-age=0", 'includeSubDomains; max-age="000"'):
            self.assertEqual(analyze_headers("header.txt", header + value)[0].rule_id, "HTTP-003")
        for value in ("max-age=1; max-age=0", "max-age=-1", "max-age=2; custom", "max-age=\u00a01",
                      "max-age=1\n" + header + "max-age=0"):
            self.assertEqual(analyze_headers("header.txt", header + value)[0].status, "review")
        self.assertEqual(analyze_headers("header.txt", header + 'Max-AGE="23"; includeSubDomains')[0].rule_id,
                         "HTTP-004")

    def test_csp_requires_html_representation(self):
        good = "Content-Security-Policy: frame-ancestors 'none'"
        for content in ("Content-Type: application/json\n" + good,
                        "HTTP/2 304\nContent-Type: text/html\n" + good,
                        "HTTP/2 302\nContent-Type: text/html\n" + good,
                        "Content-Type: text/html\nContent-Type: application/json\n" + good):
            self.assertFalse(any(f.rule_id in {"HTTP-011", "HTTP-012"} for f in analyze_headers("h", content)))
        report_only = "Content-Type: text/html\nContent-Security-Policy-Report-Only: frame-ancestors 'self'"
        findings = analyze_headers("h", report_only)
        self.assertIn("HTTP-011", [f.rule_id for f in findings])
        self.assertNotIn("HTTP-012", [f.rule_id for f in findings])

    def test_csp_first_directive_per_policy_and_nosniff(self):
        base = "Content-Type: TEXT/HTML; charset=utf-8\nX-Content-Type-Options: Nosniff\nContent-Security-Policy: "
        findings = analyze_headers("h", base + "frame-ancestors\u00a0'none'")
        self.assertNotIn("HTTP-012", [f.rule_id for f in findings])
        findings = analyze_headers("h", base + "frame-ancestors *; frame-ancestors 'none'")
        self.assertNotIn("HTTP-012", [f.rule_id for f in findings])
        findings = analyze_headers("h", base + "frame-ancestors *, frame-ancestors 'none'")
        self.assertIn("HTTP-012", [f.rule_id for f in findings])
        self.assertIn("HTTP-013", [f.rule_id for f in findings])


if __name__ == "__main__":
    unittest.main()
