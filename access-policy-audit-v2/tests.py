import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / "audit.py"
CURRENT = ROOT / "examples" / "current.json"
BASELINE = ROOT / "examples" / "baseline.json"


class AuditCLI(unittest.TestCase):
    def invoke(self, *args):
        return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)],
                              capture_output=True, text=True, check=False)

    def with_snapshot(self, snapshot, *args):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps(snapshot), encoding="utf-8")
            return self.invoke(path, *args)

    def test_report_expected_and_reproducible(self):
        result = self.invoke(CURRENT, "--baseline", BASELINE)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(result.stdout, self.invoke(CURRENT, "--baseline", BASELINE).stdout)
        self.assertEqual(report["schema_version"], 2)
        self.assertEqual(report["effective_permissions"]["build-bot"],
                         ["reports:publish", "reports:read", "secrets:*"])
        self.assertEqual([f["code"] for f in report["findings"]],
                         ["BROAD_GRANT", "EXCESS_GRANT", "MISSING_REQUIRED"])
        self.assertEqual(report["findings"][0]["assigned_roles"], ["publisher"])
        self.assertEqual(report["findings"][0]["grant_paths"], [["publisher"]])
        self.assertEqual(report["findings"][2]["grant_paths"], [])
        self.assertEqual(report["changes"]["build-bot"]["granted"],
                         ["reports:publish", "secrets:*"])
        self.assertEqual(report["changes"]["old-reporter"]["revoked"], ["reports:read"])
        self.assertEqual(report["changes"]["dashboard"]["status"], "added")

    def test_fail_on_findings(self):
        self.assertEqual(self.invoke(CURRENT, "--fail-on-findings").returncode, 1)
        self.assertEqual(self.invoke(BASELINE, "--fail-on-findings").returncode, 0)

    def test_cycle_rejected_without_partial_report(self):
        snapshot = {"roles": {"r": {"inherits": ["s"], "permissions": []},
                              "s": {"inherits": ["r"], "permissions": []}},
                    "subjects": {}}
        result = self.with_snapshot(snapshot)
        self.assertEqual(result.returncode, 2)
        self.assertIn("cycle", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_unknown_role_fails(self):
        snapshot = {"roles": {},
                    "subjects": {"s": {"roles": ["typo"], "allowed": [], "required": []}}}
        result = self.with_snapshot(snapshot)
        self.assertEqual(result.returncode, 2)
        self.assertIn("unknown assigned roles", result.stderr)

    def test_diamond_inheritance_deduplicates_grants(self):
        snapshot = {
            "roles": {
                "leaf": {"inherits": ["left", "right"], "permissions": []},
                "left": {"inherits": ["root"], "permissions": ["left:read"]},
                "right": {"inherits": ["root"], "permissions": ["right:read"]},
                "root": {"inherits": [], "permissions": ["root:read"]},
            },
            "subjects": {
                "s": {"roles": ["leaf"], "allowed": ["root:read", "right:read", "left:read"],
                      "required": []},
            },
        }
        result = self.with_snapshot(snapshot)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["effective_permissions"]["s"],
                         ["left:read", "right:read", "root:read"])
        self.assertEqual(report["findings"], [])

    def test_duplicate_json_key_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text('{"roles":{},"roles":{},"subjects":{}}', encoding="utf-8")
            result = self.invoke(path)
        self.assertEqual(result.returncode, 2)
        self.assertIn("duplicate JSON key", result.stderr)

    def test_unknown_snapshot_field_rejected(self):
        result = self.with_snapshot({"roles": {}, "subjects": {}, "typo": []})
        self.assertEqual(result.returncode, 2)
        self.assertIn("expected fields", result.stderr)

    def test_invalid_allowlist_rejected(self):
        snapshot = {"roles": {},
                    "subjects": {"s": {"roles": [], "allowed": ["svc:*"], "required": []}}}
        result = self.with_snapshot(snapshot)
        self.assertEqual(result.returncode, 2)
        self.assertIn("explicit permissions", result.stderr)


    def test_shortest_path_uses_stable_tie_break(self):
        snap = {
            "roles": {
                "team": {"inherits": ["b", "a"], "permissions": []},
                "a": {"inherits": ["owner"], "permissions": []},
                "b": {"inherits": ["owner"], "permissions": []},
                "owner": {"inherits": [], "permissions": ["service:write"]},
            },
            "subjects": {"ci": {"roles": ["team"], "allowed": [], "required": []}},
        }
        result = self.with_snapshot(snap)
        self.assertEqual(result.returncode, 0, result.stderr)
        finding = json.loads(result.stdout)["findings"][0]
        self.assertEqual(finding["grant_paths"], [["team", "a", "owner"]])

    def test_regression_gate_only_fails_new_findings(self):
        fresh = self.invoke(CURRENT, "--baseline", BASELINE, "--fail-on-regressions")
        self.assertEqual(fresh.returncode, 1)
        self.assertEqual(len(json.loads(fresh.stdout)["finding_trend"]["introduced"]), 3)
        same = self.invoke(CURRENT, "--baseline", CURRENT, "--fail-on-regressions")
        self.assertEqual(same.returncode, 0)
        self.assertEqual(len(json.loads(same.stdout)["finding_trend"]["persisting"]), 3)
        resolved = self.invoke(BASELINE, "--baseline", CURRENT, "--fail-on-regressions")
        self.assertEqual(resolved.returncode, 0)
        self.assertEqual(len(json.loads(resolved.stdout)["finding_trend"]["resolved"]), 3)

    def test_gate_requires_baseline_and_filters_severity(self):
        self.assertEqual(self.invoke(CURRENT, "--fail-on-regressions").returncode, 2)
        medium_only = {"roles": {}, "subjects": {
            "worker": {"roles": [], "allowed": ["svc:read"], "required": ["svc:read"]}}}
        result = self.with_snapshot(medium_only, "--fail-on-findings", "--min-severity", "high")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["summary"]["medium"], 1)

    def test_html_report_is_self_contained(self):
        result = self.invoke(CURRENT, "--baseline", BASELINE, "--format", "html")
        self.assertEqual(result.returncode, 0)
        for label in ("<!doctype html>", "Current findings", "Resolved findings",
                      "Effective access changes", "introduced", "secrets:*"):
            self.assertIn(label, result.stdout)
        self.assertNotIn("<script", result.stdout)
        self.assertNotIn("https://", result.stdout)

if __name__ == "__main__":
    unittest.main()
