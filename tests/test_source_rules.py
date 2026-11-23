import base64
import json
import unittest

from baomat_agent.source_rules import analyze_source, supports_source


class SourceTests(unittest.TestCase):
    def test_explicit_verify_and_aliases(self):
        source = (
            "import requests as client\n"
            "from requests import post as send\n"
            "client.get(address, verify=False)\n"
            "send(address, verify=True)\n"
            "client.get(address, verify=setting)\n"
        )
        results = analyze_source("web/app.py", source)
        self.assertEqual([(r.status, r.line) for r in results], [("weakness", 3), ("strength", 4)])

    def test_ignore_unrelated_or_shadowed_names_and_strings(self):
        source = (
            "import requests\n"
            "def wrap(requests):\n"
            "    requests.get(url, verify=False)\n"
            "other.get(url, verify=False)\n"
            "text = 'requests.get(url, verify=False)'\n"
        )
        self.assertEqual(analyze_source("app.py", source), [])

    def test_shadowing_does_not_hide_evidence_in_another_function(self):
        source = (
            "import requests\n"
            "def wrap(requests):\n"
            "    requests.get(url, verify=False)\n"
            "def load():\n"
            "    return requests.get(url, verify=False)\n"
            "def local():\n"
            "    from requests import post\n"
            "    return post(url, verify=False)"
        )
        self.assertEqual([r.line for r in analyze_source("app.py", source)], [5, 8])

    def test_ignore_http_only_targets_and_wrong_boolean_types(self):
        source = (
            "from requests import request, get\n"
            "request('POST', 'http://example.invalid/path', verify=True)\n"
            "get(url='http://example.invalid/path', verify=False)\n"
            "get(url, verify=1)\n"
            "get(url, verify='False')"
        )
        self.assertEqual(analyze_source("app.py", source), [])

    def test_discarded_return_values_or_replaced_functions_are_not_strengths(self):
        source = (
            "import html\n"
            "from hmac import compare_digest\n"
            "compare_digest(a, b)\n"
            "html.escape = custom\n"
            "value = html.escape(data)\n"
            "def view():\n"
            "    return html.escape(other)"
        )
        self.assertEqual(analyze_source("app.py", source), [])

    def test_dynamic_shell_and_pickle_remain_review_items(self):
        source = (
            "from subprocess import run\n"
            "from pickle import loads\n"
            "run(command, shell=True)\n"
            "run(['mytool', 'version'], shell=True)\n"
            "run(command, shell=False)\n"
            "loads(data)\n"
        )
        results = analyze_source("app.py", source)
        self.assertEqual([(r.status, r.line) for r in results], [("review", 3), ("review", 6)])

    def test_compare_digest_is_scoped_strength(self):
        results = analyze_source("auth.py", "from hmac import compare_digest\nvalid = compare_digest(a, b)")
        self.assertEqual([r.rule_id for r in results], ["SRC-05"])

    def test_html_escaping_resolves_standard_library_alias(self):
        results = analyze_source("view.py", "from html import escape as encode\nsafe = encode(data)")
        self.assertEqual([r.rule_id for r in results], ["SRC-06"])

    def test_bad_python_and_json_fail_closed_with_safe_messages(self):
        for path in ("app.py", "package.json"):
            with self.subTest(path=path), self.assertRaises(ValueError) as failure:
                analyze_source(path, "def fixture-secret(")
            self.assertNotIn("fixture-secret", str(failure.exception))

    def test_manifest_support(self):
        for path in ("src/app.py", r"src\package-lock.json", "package.json", "requirements-dev.txt"):
            self.assertTrue(supports_source(path))
        for path in ("app.ts", "setup.cfg", "README.md"):
            self.assertFalse(supports_source(path))
            self.assertEqual(analyze_source(path, "anything"), [])

    def test_requirements_do_not_echo_urls_or_inline_comments(self):
        text = (
            "# --index-url http://ignored.invalid\n"
            "demo>=1  # previously http://ignored.invalid\n"
            "--index-url http://fixture-secret@packages.invalid/simple\n"
            "demo @ git+http://example.invalid/project\n"
            "--trusted-host packages.invalid\n"
        )
        results = analyze_source("requirements.txt", text)
        self.assertEqual([(r.rule_id, r.line) for r in results], [("DEP-01", 3), ("DEP-01", 4), ("DEP-02", 5)])
        self.assertNotIn("fixture-secret", repr(results))
        self.assertNotIn("packages.invalid", repr(results))

    def test_pip_source_url_not_nested_in_secure_query_parameters(self):
        text = (
            "--extra-index-url=https://example.invalid/?query=http://another.invalid\n"
            "-ihttp://example.invalid/\n"
            "Demo[cli] @ http://example.invalid/file.whl"
        )
        self.assertEqual([r.line for r in analyze_source("requirements.txt", text)], [2, 3])

    def test_npm_package_only_reads_dependency_groups(self):
        self.assertEqual(analyze_source("package.json", '{"homepage":"http://example.invalid"}'), [])
        manifest = {"dependencies": {"private-package": "http://fixture-secret@host.invalid/file.tgz"}}
        results = analyze_source("package.json", json.dumps(manifest))
        self.assertEqual([r.rule_id for r in results], ["DEP-01"])
        self.assertNotIn("private-package", repr(results))
        self.assertNotIn("fixture-secret", repr(results))

    def test_lockfile_digest_strength_limited_to_https_subset(self):
        integrity = "sha512-" + base64.b64encode(bytes(64)).decode("ascii")
        packages = {
            "": {"name": "root"},
            "node_modules/local": {"link": True, "resolved": "local"},
            "node_modules/a": {"resolved": "https://example.invalid/a", "integrity": integrity},
            "node_modules/b": {"resolved": "http://example.invalid/b"},
        }
        def run():
            manifest = {"lockfileVersion": 3, "packages": packages}
            return [r.rule_id for r in analyze_source("package-lock.json", json.dumps(manifest))]

        self.assertEqual(run(), ["DEP-01", "DEP-03"])
        packages["node_modules/a"]["integrity"] = "sha512-AA=="
        self.assertEqual(run(), ["DEP-01"])

    def test_v1_lockfile_unassessed(self):
        with self.assertRaisesRegex(ValueError, "v2"):
            analyze_source("package-lock.json", '{"lockfileVersion":1,"dependencies":{}}')

    def test_ambiguous_or_nonstandard_npm_json_is_unassessed(self):
        for raw in ('{"dependencies":{},"dependencies":{}}', '{"unused":{"flag":NaN}}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                analyze_source("package.json", raw)

    def test_invalid_dependency_types_and_unknown_lock_versions_are_unassessed(self):
        for path, manifest in (
            ("package-lock.json", {"lockfileVersion": 4, "packages": {}}),
            ("package-lock.json", {"lockfileVersion": 3, "packages": {"p": {"link": "false"}}}),
            ("package.json", {"dependencies": {"name": []}}),
        ):
            with self.subTest(manifest=manifest), self.assertRaises(ValueError):
                analyze_source(path, json.dumps(manifest))


if __name__ == "__main__":
    unittest.main()
