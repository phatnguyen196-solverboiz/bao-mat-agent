import json
import unittest

from baomat_agent.config_rules import analyze_headers
from baomat_agent.har_input import MAX_HAR_ENTRIES, MAX_HAR_FIELD_CHARS, MAX_HAR_HEADERS, read_har


def entry(headers, status=200, url="https://example.invalid/"):
    return {"request": {"url": url}, "response": {"status": status, "headers": [
        {"name": name, "value": value} for name, value in headers
    ]}}


def capture(entries):
    return json.dumps({"log": {"version": "1.2", "entries": entries}})


class HarInputTests(unittest.TestCase):
    def test_root_schema_and_strict_json(self):
        for text in ('{"log":{"version":"1.2","entries":[],"entries":[]}}',
                     '{"log":{"version":"1.2","entries":[]},"time":NaN}',
                     "[]", "{}", '{"log":{"version":"1.1","entries":[]}}',
                     '{"log":{"version":1.2,"entries":[]}}', '{"log":{"version":"1.2","entries":{}}}'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                read_har("capture", text)
        self.assertEqual(read_har("capture", capture([])).responses, [])

    def test_mixed_entries_preserve_ordinals_and_line_indexes(self):
        rows = [("X-Private", "hidden"), (":status", "200"), ("Content-Type", "text/html; abc=hidden"),
                ("X-Content-Type-Options", "nosniff")]
        items = [entry(rows, status=304), entry(rows), entry(rows, status=0), entry(rows, url="data:abc")]
        result = read_har("trace", capture(items))
        self.assertEqual(sum(result.omitted.values()), 3)
        [(label, block)] = result.responses
        self.assertEqual(label, "trace#entry-2")
        self.assertNotIn("hidden", block)
        self.assertEqual(len(block.splitlines()), len(rows) + 1)
        fields = {finding.rule_id: finding.line for finding in analyze_headers(label, block)}
        self.assertEqual(fields["HTTP-013"], 5)

    def test_unknown_only_is_captured_empty_and_cookie_objects_are_not_invented(self):
        item = entry([("X-Private", "hidden")])
        item["response"]["cookies"] = [{"name": "private", "value": "hidden"}]
        result = read_har("trace", capture([item, entry([])]))
        self.assertEqual(sum(result.omitted.values()), 1)
        [(label, block)] = result.responses
        self.assertNotIn("hidden", block)
        self.assertNotIn("set-cookie", block.lower())
        self.assertFalse(any(f.rule_id.startswith("HTTP-02") for f in analyze_headers(label, block)))

    def test_hsts_applicability_keeps_only_capture_entry_labels(self):
        hosts = ["https://private.invalid/", "http://private.invalid/", "https://192.0.2.1/",
                 "https://[2001:db8::1]:8443/", "https://private.invalid:8443/"]
        result = read_har("trace", capture([entry([("X", "v")], url=url) for url in hosts]))
        self.assertEqual(result.hsts_inapplicable, {"trace#entry-2", "trace#entry-3", "trace#entry-4"})
        self.assertNotIn("private.invalid", repr(result))
        self.assertNotIn("2001:db8::1", repr(result))

    def test_sensitive_input_is_absent_and_observed_behavior_is_preserved(self):
        fields = [
            ("Authorization", "hidden-token"), ("X-User", "hidden-person"),
            ("Content-Type", "text/html; private=hidden-meta"),
            ("Content-Security-Policy", "script-src 'nonce-hidden-nonce'; frame-ancestors 'none'"),
            ("Set-Cookie", "hidden-name=hidden-cookie; HttpOnly; Path=/hidden-path"),
            ("Set-Cookie", "hidden-next=hidden-value; HttpOnly; Secure"),
            ("Strict-Transport-Security", "max-age=12345; includeSubDomains"),
            ("Access-Control-Allow-Origin", "https://hidden-origin.invalid"),
            ("Access-Control-Allow-Credentials", "true"), ("Vary", "Origin, hidden-probe"),
            ("Cache-Control", "private, hidden-cache=hidden-directive"),
        ]
        item = entry(fields, url="https://hidden-user:hidden-pw@hidden-host.invalid/hidden-path?q=hidden-query")
        item["request"]["headers"] = [{"name": "Authorization", "value": "hidden-auth"}]
        item["response"]["content"] = {"text": "hidden-body"}
        item["response"]["statusText"] = "hidden-reason"
        result = read_har("trace", capture([item]))
        self.assertNotIn("hidden", repr(result))
        [(path, projection)] = result.responses
        original = "HTTP/1.1 200\n" + "\n".join(f"{name}: {value}" for name, value in fields)
        self.assertEqual(analyze_headers(path, projection), analyze_headers(path, original))

    def test_invalid_live_header_value_discards_whole_entry(self):
        for name, value in (("X-X", "hidden\r\nSet-Cookie: a=b"), ("bad name", "hidden"),
                            ("x", "hidden\x00"), ("x", "hidden\u2028"), (":status", "302"),
                            ("X", 3), (123, "hidden")):
            with self.subTest(name=name, value=value):
                result = read_har("h", capture([entry([("Content-Type", "text/html"), (name, value)])]))
                self.assertEqual(result.responses, [])
                self.assertEqual(sum(result.omitted.values()), 1)
                self.assertNotIn("hidden", repr(result))

    def test_absent_url_status_headers_and_invalid_objects(self):
        bad = [None, {"request": {}, "response": {}}, {"response": {}}, entry([], status=103)]
        for url in ("http:///missing-host", "file:///local", "http://[broken", "https://x.invalid:77777/"):
            bad.append(entry([("X", "1")], url=url))
        for status in ("200", True, -1, 600):
            bad.append(entry([("X", "1")], status=status))
        for obj in (None, [], 12, "secret"):
            bad.append({"request": {"url": "https://e.invalid"}, "response": {"status": 200, "headers": [obj]}})
        result = read_har("h", capture(bad))
        self.assertEqual(result.responses, [])
        self.assertEqual(sum(result.omitted.values()), len(bad))

    def test_limits_account_for_every_entry(self):
        good = entry([("X", "1")])
        large = entry([("X", "a" * (MAX_HAR_FIELD_CHARS + 1))])
        too_many = entry([("X", "1")] * (MAX_HAR_HEADERS + 1))
        items = [large, too_many] + [good] * (MAX_HAR_ENTRIES + 2)
        result = read_har("h", capture(items))
        self.assertEqual(len(result.responses), MAX_HAR_ENTRIES - 2)
        self.assertEqual(len(result.responses) + sum(result.omitted.values()), len(items))
        self.assertEqual(result.responses[-1][0], f"h#entry-{MAX_HAR_ENTRIES}")

    def test_repeated_and_malformed_policy_fields_keep_source_results(self):
        fields = [("Content-Type", "text/html"),
                  ("Set-Cookie", "hidden-name=bad, hidden-cookie=secret; Secure"),
                  ("Strict-Transport-Security", "max-age=0"), ("Strict-Transport-Security", "hidden"),
                  ("Content-Security-Policy", "frame-ancestors *; frame-ancestors 'none'"),
                  ("Content-Security-Policy-Report-Only", "report-uri /hidden-url"),
                  ("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Origin", "null")]
        [(path, block)] = read_har("h", capture([entry(fields)])).responses
        self.assertNotIn("hidden", block)
        original = "HTTP/1.1 200\n" + "\n".join(f"{name}: {value}" for name, value in fields)
        self.assertEqual(analyze_headers(path, block), analyze_headers(path, original))


if __name__ == "__main__":
    unittest.main()
