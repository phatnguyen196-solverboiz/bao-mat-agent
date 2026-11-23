import json
import os
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
AUDIT = REPO / "audit.py"
EXAMPLE = REPO / "examples"


class AuditCliTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.workspace = Path(directory.name).resolve()

    def run_cli(self, *arguments, env=None):
        return subprocess.run(
            [sys.executable, "-B", str(AUDIT), *map(str, arguments)],
            cwd=self.workspace, capture_output=True, encoding="utf-8", timeout=20, env=env,
        )

    def test_example_matrix_in_json_and_markdown(self):
        args = ("scan", EXAMPLE / "app", "--headers", EXAMPLE / "headers.txt")
        result = self.run_cli(*args, "--format", "json")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        expected = {
            "web_access": ("openapi.json", "strength"),
            "web_source": ("notes.py", "strength"),
            "web_http": ("headers/01/headers.txt", "review"),
            "web_deployment": ("Dockerfile", "weakness"),
        }
        for agent, (label, status) in expected.items():
            with self.subTest(agent=agent):
                self.assertIn(label, report["coverage"][agent]["files"])
                self.assertEqual(report["coverage"][agent]["errors"], [])
                self.assertTrue(any(f["path"] == label and f["status"] == status and f["agent"] == agent
                                    for f in report["findings"]))
        counts = Counter(f["status"] for f in report["findings"])
        self.assertEqual(report["summary"], dict(counts))
        for finding in report["findings"]:
            self.assertTrue(all(finding[key] for key in ("evidence", "impact", "conditions")))
            self.assertNotIn("remediation", finding)
        markdown = self.run_cli(*args)
        self.assertEqual(markdown.returncode, 0, markdown.stderr)
        for heading in ("Điểm yếu", "Điểm mạnh", "Cần xác minh"):
            self.assertIn("## " + heading, markdown.stdout)
        for finding in report["findings"]:
            self.assertIn(finding["rule_id"], markdown.stdout)

    def test_distinct_snapshots_deduplicated_and_redacted(self):
        first, second = self.workspace / "a" / "same.txt", self.workspace / "b" / "same.txt"
        for path, value in ((first, "secret-1"), (second, "secret-2")):
            path.parent.mkdir()
            path.write_text(f"Set-Cookie: private_name={value}; Secure; HttpOnly\n", encoding="utf-8")
        result = self.run_cli("scan", ".", "--headers", first, "--headers", "a/same.txt",
                              "--headers", second, "--format", "json")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        files = report["coverage"]["web_http"]["files"]
        self.assertEqual(files, ["headers/01/same.txt", "headers/02/same.txt"])
        cookies = [f["path"] for f in report["findings"] if f["rule_id"] == "HTTP-023"]
        self.assertCountEqual(cookies, files)
        self.assertEqual(report["skipped"], {})
        for secret in ("secret-1", "secret-2", "private_name"):
            self.assertNotIn(secret, result.stdout + result.stderr)

    def test_unsupported_inputs_are_counted_in_skipped_scope(self):
        (self.workspace / "site.ts").write_text("export default 1;", encoding="utf-8")
        (self.workspace / "other.json").write_text('{"sample":true}', encoding="utf-8")
        (self.workspace / "invalid.json").write_text("{", encoding="utf-8")
        result = self.run_cli("scan", self.workspace, "--format", "json")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report["findings"])
        self.assertTrue(all(not role["files"] for role in report["coverage"].values()))
        skipped = [name for reason in report["skipped"].values() for name in reason["examples"]]
        self.assertCountEqual(skipped, ["site.ts", "other.json", "invalid.json"])
        self.assertTrue(report["limitations"])

    def test_invalid_snapshot_aborts_before_writing_any_output(self):
        bad = self.workspace / "bad.txt"
        bad.write_text("HTTP/1.1 200 OK\nX-Note: secret-test\n\nbody", encoding="utf-8")
        output = self.workspace / "report.json"
        result = self.run_cli("scan", "--headers", EXAMPLE / "headers.txt", "--headers", bad,
                              "--output", output, "--format", "json")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertFalse(output.exists())
        self.assertIn("không hợp lệ", result.stderr)
        self.assertNotIn("secret-test", result.stderr)

    def test_output_requires_a_new_file(self):
        output = self.workspace / "report.md"
        result = self.run_cli("scan", "--headers", EXAMPLE / "headers.txt", "--output", output)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        previous = output.read_bytes()
        self.assertIn("Báo cáo bảo mật web", previous.decode("utf-8"))
        result = self.run_cli("scan", EXAMPLE / "app", "--format", "json", "--output", output)
        self.assertEqual(result.returncode, 2)
        self.assertIn("đã tồn tại", result.stderr)
        self.assertEqual(output.read_bytes(), previous)

    def test_urls_rejected_for_both_input_types(self):
        for arguments in [(), ("--headers",)]:
            with self.subTest(arguments=arguments):
                result = self.run_cli("scan", *arguments, "https://example.invalid/evidence")
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertIn("đường dẫn cục bộ", result.stderr)

    def test_help_is_utf8_under_legacy_stream_encoding(self):
        environment = os.environ.copy()
        environment["PYTHONIOENCODING"] = "ascii"
        result = self.run_cli("scan", "--help", env=environment)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--headers", result.stdout)
        self.assertIn("Một bản chụp header HTTP.", result.stdout)

    def test_har_positions_exclusions_redaction_and_non_tls(self):
        capture = json.loads((EXAMPLE / "navigation.har").read_text(encoding="utf-8"))
        entries = capture["log"]["entries"]
        entries[0]["request"]["url"] = "http://private-name.example.test/private-path?q=private-query"
        entries[0]["response"]["headers"].insert(0, {"name": "Set-Cookie", "value": "private_name=private_value; Secure; HttpOnly"})
        entries[0]["response"]["content"]["text"] = "private-body"
        entries.insert(1, {"response": {"status": 0}})
        (self.workspace / "visit.har").write_text(json.dumps(capture), encoding="utf-8")
        result = self.run_cli("scan", ".", "--har", "visit.har", "--har", "visit.har", "--format", "json")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        run = report["coverage"]["web_http"]
        self.assertEqual(run["files"], ["har/01/visit.har#entry-1", "har/01/visit.har#entry-3"])
        self.assertEqual(run["har"][0]["processed"], 2)
        self.assertEqual(sum(run["har"][0]["omitted"].values()), 1)
        self.assertEqual(report["skipped"], {})
        pointers = {f["rule_id"]: f["evidence_pointer"] for f in report["findings"]}
        self.assertEqual(pointers["HTTP-023"], "/log/entries/0/response/headers/0")
        self.assertEqual(pointers["HTTP-005"], "/log/entries/0/response/headers/3")
        self.assertEqual(pointers["HTTP-034"], "/log/entries/2/response/headers/1")
        self.assertTrue(all(f["line"] is None for f in report["findings"]))
        self.assertNotIn("private", result.stdout + result.stderr)

    def test_invalid_har_and_compare_leave_no_partial_output(self):
        source = self.workspace / "bad.json"
        source.write_text('{"private-input": true}', encoding="utf-8")
        for args in (("scan", "--har", source), ("compare", source, source)):
            with self.subTest(args=args):
                result = self.run_cli(*args, "--output", "out.md")
                self.assertEqual(result.returncode, 2)
                self.assertFalse((self.workspace / "out.md").exists())
                self.assertNotIn("private-input", result.stdout + result.stderr)

    def test_compare_scans_works_with_an_older_report(self):
        args = ("scan", EXAMPLE / "app", "--headers", EXAMPLE / "headers.txt", "--format", "json")
        before = self.run_cli(*args)
        self.assertEqual(before.returncode, 0, before.stderr)
        legacy = json.loads(before.stdout)
        legacy.pop("analyzer_version")
        (self.workspace / "before.json").write_text(json.dumps(legacy), encoding="utf-8")
        after = self.run_cli(*args, "--har", EXAMPLE / "navigation.har", "--output", "after.json")
        self.assertEqual(after.returncode, 0, after.stderr)
        result = self.run_cli("compare", "before.json", "after.json", "--format", "json")
        self.assertEqual(result.returncode, 0, result.stderr)
        delta = json.loads(result.stdout)
        self.assertEqual(delta["summary"]["persistent"], len(legacy["findings"]))
        self.assertGreater(delta["summary"]["new"], 0)
        self.assertEqual(delta["summary"]["unassessed"], 0)
        self.assertIsNone(delta["coverage"]["analyzer_before"])
        self.assertEqual(delta["coverage"]["har_after"]["processed"], 2)


if __name__ == "__main__":
    unittest.main()
