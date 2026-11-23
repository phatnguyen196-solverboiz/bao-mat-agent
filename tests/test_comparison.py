import copy
import json
import tempfile
import unittest
from pathlib import Path

from baomat_agent.comparison import compare_reports, render_comparison
from baomat_agent.engine import ROLES, scan


def finding(line=1, **updates):
    item = {"agent": "web_source", "rule_id": "SRC-01", "status": "weakness", "severity": "medium",
            "title": "T", "path": "app.py", "line": line, "evidence": "E", "impact": "I", "conditions": "C"}
    return {**item, **updates}


def report(*items):
    runs = {role: {"files": [], "errors": []} for role in ROLES}
    for f in items:
        files = runs[f["agent"]]["files"]
        if f["path"] not in files:
            files.append(f["path"])
    return {"schema_version": 1, "findings": list(items), "scope": "app", "coverage": runs,
            "skipped": {}, "entry_limit_reached": False}


class ComparisonTests(unittest.TestCase):
    def test_shifted_line_remains_persistent(self):
        delta = compare_reports(report(finding()), report(finding(line=11)))
        self.assertEqual(delta["summary"]["persistent"], 1)
        self.assertEqual(delta["changes"][0]["after"]["line"], 11)

    def test_scan_compares_final_uid_and_hsts_as_control_transitions(self):
        with tempfile.TemporaryDirectory() as directory:
            docker, headers = (Path(directory).resolve() / name for name in ("Dockerfile", "headers.txt"))
            docker.write_text("FROM scratch\nUSER 0\n", encoding="utf-8")
            headers.write_text("Strict-Transport-Security: max-age=0\n", encoding="utf-8")
            before = scan(docker, [headers])
            docker.write_text("FROM scratch\nUSER 1234\n", encoding="utf-8")
            headers.write_text("Strict-Transport-Security: max-age=3600\n", encoding="utf-8")
            after = scan(docker, [headers])
        delta = compare_reports(before, after)
        self.assertEqual(delta["summary"]["changed"], 2)
        self.assertEqual(len(delta["changes"]), 2)
        self.assertEqual({(f["before"]["rule_id"], f["after"]["rule_id"]) for f in delta["changes"]},
                         {("CFG-001", "CFG-002"), ("HTTP-003", "HTTP-004")})
        for item in delta["changes"]:
            self.assertEqual((item["before"]["status"], item["after"]["status"]), ("weakness", "strength"))
            self.assertIn("rule_id", item["changed_fields"])
        self.assertIn("CFG-001 → CFG-002", render_comparison(delta, "markdown"))

    def test_har_pointer_changes_do_not_mask_persistent_observations(self):
        old = finding(None, path="har/01/demo.har#entry-3", agent="web_http", rule_id="HTTP-004",
                      evidence_pointer="/log/entries/2/response/headers/0")
        new = {**old, "evidence_pointer": "/log/entries/2/response/headers/4"}
        delta = compare_reports(report(old), report(new))
        self.assertEqual(delta["summary"]["persistent"], 1)
        self.assertEqual(delta["changes"][0]["after"]["evidence_pointer"], new["evidence_pointer"])
        self.assertIn(old["evidence_pointer"], render_comparison(delta, "markdown"))
        for pointer in ("/log/entries/9/response/headers/4", "/log/entries/2/response/headers/SECRET"):
            with self.subTest(pointer=pointer), self.assertRaises(ValueError):
                compare_reports(report(old), report({**new, "evidence_pointer": pointer}))

    def test_unrelated_controls_in_same_file_not_paired(self):
        old = finding(path="headers.txt", agent="web_http", rule_id="HTTP-003")
        new = {**old, "rule_id": "HTTP-013"}
        counts = compare_reports(report(old), report(new))["summary"]
        self.assertEqual((counts["new"], counts["no_longer_observed"], counts["changed"]), (1, 1, 0))

    def test_evidence_and_severity_change(self):
        delta = compare_reports(report(finding()), report(finding(evidence="Nhóm đã thay đổi", severity="high")))
        self.assertEqual(delta["summary"]["changed"], 1)
        self.assertEqual(delta["changes"][0]["changed_fields"], ["severity", "evidence"])
        self.assertIn("Trung bình", render_comparison(delta, "markdown"))

    def test_coverage_qualifies_disappearances_and_first_observations(self):
        before = report(finding(path="old.py"), finding(path="same.py"))
        after = report(finding(path="new.py"))
        after["coverage"]["web_source"]["files"].append("same.py")
        after["coverage"]["web_source"]["errors"].append({"path": "old.py", "reason": "Lỗi"})
        delta = compare_reports(before, after)
        self.assertEqual(delta["summary"]["no_longer_observed"], 1)
        self.assertEqual(delta["summary"]["unassessed"], 1)
        self.assertEqual(delta["summary"]["new"], 1)
        self.assertFalse(next(f for f in delta["changes"] if f["state"] == "new")["previously_covered"])
        self.assertTrue(delta["coverage"]["roles"]["web_source"]["errors_changed"])

    def test_openapi_positions_and_duplicate_cookies(self):
        def api(i):
            return finding(line=None, agent="web_access", path="api.json", rule_id="API-02",
                           evidence=f"Mục thứ {i} trong paths, GET. E")
        def cookie(line):
            return finding(line=line, agent="web_http", path="h.txt", rule_id="HTTP-022")
        delta = compare_reports(report(api(1), api(2), cookie(2), cookie(4)),
                                report(api(2), api(3), cookie(8)))
        self.assertEqual(delta["summary"], {"new": 1, "changed": 0, "no_longer_observed": 2,
                                           "unassessed": 0, "persistent": 2})

    def test_multiple_ambiguous_changed_evidence_is_unpaired(self):
        old = report(finding(evidence="A"), finding(2, evidence="B"))
        new = report(finding(evidence="C"), finding(2, evidence="D"))
        s = compare_reports(old, new)["summary"]
        self.assertEqual((s["new"], s["no_longer_observed"], s["changed"]), (2, 2, 0))

    def test_same_evidence_with_uniform_new_severity_preserves_multiplicity(self):
        before = report(finding(3), finding(4), finding(5))
        after = report(finding(5, severity="high"), finding(6, severity="high"))
        s = compare_reports(before, after)["summary"]
        self.assertEqual((s["changed"], s["no_longer_observed"], s["new"]), (2, 1, 0))

    def test_coverage_meta_for_har_limits_and_rules(self):
        old, new = report(), report()
        new["analyzer_version"] = "1.1.0"
        new["scope"] = "Capture"
        new["entry_limit_reached"] = True
        new["coverage"]["web_http"]["har"] = [
            {"path": "har/a.har", "processed": 2, "omitted": {"S": 3}}]
        new["skipped"]["SKIP_SECRET"] = {"count": 1, "examples": ["SKIP_PRIVATE"]}
        delta = compare_reports(old, new)
        c = delta["coverage"]
        self.assertTrue(c["har_changed"] and c["limit_after"] and c["scope_label_changed"] and c["skipped_changed"])
        self.assertEqual(c["har_after"], {"captures": 1, "processed": 2, "omitted": 3})
        self.assertEqual(c["analyzer_after"], "1.1.0")
        self.assertIsNone(c["analyzer_before"])
        self.assertNotIn("SKIP_", render_comparison(delta, "json"))

    def test_comparison_does_not_emit_input_evidence_or_untrusted_html(self):
        old = report(finding(path="<tag>.py", evidence="private-value", impact="private-value"))
        new = report(finding(path="<tag>.py", evidence="changed-private", title="private-label"))
        delta = compare_reports(old, new)
        self.assertEqual(delta, json.loads(render_comparison(delta, "json")))
        for fmt in ("markdown", "json"):
            self.assertNotIn("private", render_comparison(delta, fmt))
        self.assertNotIn("<tag>", render_comparison(delta, "markdown"))

    def test_invalid_shape_rejected_with_constant_message(self):
        ok = report(finding())
        variants = [None, {"scope": "sensitive"}, {**ok, "schema_version": True}]
        for field, value in (("agent", []), ("path", "unlisted"), ("status", {}), ("line", False)):
            candidate = copy.deepcopy(ok)
            candidate["findings"][0][field] = value
            variants.append(candidate)
        for bad in variants:
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "^Cần hai báo cáo"):
                compare_reports(ok, bad)


if __name__ == "__main__":
    unittest.main()
