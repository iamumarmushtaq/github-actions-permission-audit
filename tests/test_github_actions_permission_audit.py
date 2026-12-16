import io
import json
import os
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout

import github_actions_permission_audit as gapa

EX = os.path.join(os.path.dirname(__file__), "..", "examples", "workflows")
SHA = "0123456789abcdef0123456789abcdef01234567"


def rules(text):
    findings, _ = gapa.audit_workflow("wf.yml", textwrap.dedent(text))
    return [(f["line"], f["rule"]) for f in findings]


class YamlTests(unittest.TestCase):
    def test_subset_parser(self):
        doc = gapa.parse_yaml(textwrap.dedent("""\
            on: [push, pull_request]   # comment
            permissions: {contents: read, issues: write}
            jobs:
              a:
                runs-on: ubuntu-latest
                steps:
                - uses: actions/checkout@v4
                  with:
                    fetch-depth: 0
                - name: "Say # hi"
                  run: |
                    echo one

                    echo two
            """))
        self.assertEqual(doc["on"], ["push", "pull_request"])
        self.assertEqual(doc["permissions"], {"contents": "read", "issues": "write"})
        steps = doc["jobs"]["a"]["steps"]
        self.assertEqual(steps[0]["with"]["fetch-depth"], "0")
        self.assertEqual(steps[1]["name"], "Say # hi")
        self.assertEqual(steps[1]["run"], "echo one\n\necho two")
        self.assertEqual(steps[1].block["run"], 12)
        self.assertEqual(steps.lines, [7, 10])


class RuleTests(unittest.TestCase):
    def test_missing_permissions_and_injection_line(self):
        found = rules("""\
            on: issues
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - run: |
                      echo start
                      echo "${{ github.event.issue.body }}"
            """)
        self.assertEqual(found, [(1, "missing-permissions"), (8, "script-injection")])

    def test_pwn_request(self):
        found = rules(f"""\
            on: pull_request_target
            permissions:
              contents: read
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@{SHA}
                    with:
                      ref: ${{{{ github.event.pull_request.head.ref }}}}
                      persist-credentials: false
            """)
        self.assertIn((10, "pwn-request"), found)
        self.assertIn((1, "privileged-trigger"), found)

    def test_safe_patterns_are_quiet(self):
        found = rules(f"""\
            on: pull_request
            permissions:
              contents: read
            jobs:
              t:
                runs-on: ubuntu-latest
                permissions:
                  pull-requests: write
                steps:
                  - uses: actions/checkout@{SHA}
                    with:
                      persist-credentials: false
                  - env:
                      TITLE: ${{{{ github.event.pull_request.title }}}}
                    run: gh pr comment 1 --body "$TITLE"
            """)
        self.assertEqual(found, [])

    def test_example_workflows(self):
        rep = gapa.audit_paths([EX])
        by_file = {os.path.basename(f): [x["rule"] for x in rep["findings"] if x["file"] == f] for f in rep["files"]}
        self.assertEqual(by_file["ci-hardened.yml"], [])
        self.assertIn("pwn-request", by_file["pr-preview.yml"])
        self.assertIn("write-all", by_file["pr-preview.yml"])
        self.assertEqual(by_file["issue-triage.yml"].count("script-injection"), 2)
        self.assertIn("secrets-inherit", by_file["release.yml"])
        self.assertEqual(rep["counts"]["high"], 5)


class CliTests(unittest.TestCase):
    def test_sarif_and_exit_codes(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(gapa.main([EX, "--format", "sarif"]), 1)
        sarif = json.loads(out.getvalue())
        self.assertEqual(sarif["version"], "2.1.0")
        result = sarif["runs"][0]["results"][0]
        self.assertTrue(result["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(gapa.main([os.path.join(EX, "ci-hardened.yml")]), 0)
        with tempfile.TemporaryDirectory() as d, redirect_stderr(io.StringIO()):
            self.assertEqual(gapa.main([os.path.join(d, "nope")]), 2)
            self.assertEqual(gapa.main([d]), 2)


if __name__ == "__main__":
    unittest.main()
