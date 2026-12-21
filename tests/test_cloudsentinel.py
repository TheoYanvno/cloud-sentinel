"""CloudSentinel's checks on a sample inventory, the scan history, and the read-only policy."""
import copy
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from cloudsentinel.collect import READ_ONLY_POLICY  # noqa: E402
from cloudsentinel.rules import RULES, check  # noqa: E402
from cloudsentinel.store import Store  # noqa: E402

INV = json.loads((ROOT / "examples" / "sample-inventory.json").read_text(encoding="utf-8"))
NOW = datetime(2026, 12, 21, tzinfo=timezone.utc)


def found(inv):
    return {(f.rule, f.resource) for f in check(inv, NOW)}


class ChecksTest(unittest.TestCase):
    def test_the_sample_account(self):
        f = found(INV)
        expected = {("CS001", "acme-test-public-assets"), ("CS003", "acme-test-public-assets"), ("CS004", "acme-test-backups"), ("CS002", "acme-test-backups"),
                    ("CS010", "sg-0a1b2c3d (web)"), ("CS011", "sg-0e4f5a6b (debug-wide-open)"), ("CS020", "vol-01"), ("CS021", "test-postgres"), ("CS022", "test-postgres"),
                    ("CS030", "root"), ("CS036", "account"), ("CS032", "user bob"), ("CS033", "user ci-deployer key …7Q2X"), ("CS035", "policy TempAdminForTesting"), ("CS040", "account")}
        self.assertTrue(expected <= f, expected - f)
        self.assertNotIn(("CS003", "acme-test-logs"), f, "the well-configured bucket is clean")
        self.assertFalse(any(r == "CS010" and "sg-0c7d8e9f" in res for r, res in f), "a database port open only inside the VPC is fine")
        self.assertFalse(any(res == "user alice" for _, res in f), "a user with MFA is fine")
        self.assertIn(("CS034", "user bob key …M4KD"), f, "bob's key is in use, but old enough to rotate")
        self.assertNotIn(("CS033", "user bob key …M4KD"), f)

    def test_fixing_things_clears_findings(self):
        inv = copy.deepcopy(INV)
        inv["iam"]["rootMfa"] = True
        inv["iam"]["passwordPolicy"] = {"MinimumPasswordLength": 14}
        inv["cloudtrail"][0]["multiRegion"] = True
        inv["securityGroups"][0]["inbound"][1]["cidrs"] = ["203.0.113.10/32"]
        f = found(inv)
        for rule in ("CS030", "CS036", "CS040"):
            self.assertFalse(any(r == rule for r, _ in f), rule)
        self.assertNotIn(("CS010", "sg-0a1b2c3d (web)"), f)

    def test_policy_statements_in_any_shape(self):
        inv = {"iam": {"rootMfa": True, "passwordPolicy": {}, "policies": [{"name": "p", "document": {"Statement": {"Effect": "Allow", "Action": ["*"], "Resource": "*"}}}]}, "cloudtrail": [{"multiRegion": True}]}
        self.assertEqual({r for r, _ in found(inv)}, {"CS035"})

    def test_every_rule_explains_itself(self):
        for r in RULES.values():
            self.assertTrue(r.why and r.fix and r.severity in ("low", "medium", "high", "critical"), r.id)

    def test_the_scanner_only_reads(self):
        actions = READ_ONLY_POLICY["Statement"][0]["Action"]
        self.assertTrue(all(a.split(":")[1].startswith(("List", "Get", "Describe")) for a in actions), actions)


class StoreTest(unittest.TestCase):
    def test_history_new_seen_again_and_resolved(self):
        with tempfile.TemporaryDirectory() as d:
            st = Store(str(Path(d) / "t.db"))
            first = st.record(check(INV, NOW), "x", "2026-12-20T00:00:00")
            self.assertEqual((first["new"], first["resolved"]), (len(check(INV, NOW)), 0))
            fixed = copy.deepcopy(INV)
            fixed["iam"]["rootMfa"] = True
            second = st.record(check(fixed, NOW), "x", "2026-12-21T00:00:00")
            self.assertEqual((second["new"], second["resolved"]), (0, 1))
            root = next(r for r in st.findings() if r["rule"] == "CS030")
            self.assertEqual(root["resolved_at"], "2026-12-21T00:00:00")
            self.assertEqual(st.findings(include_resolved=False)[0]["severity"], "critical", "worst first")
            again = st.record(check(INV, NOW), "x", "2026-12-22T00:00:00")
            self.assertEqual(again["new"], 1, "it came back")
            self.assertIn("rule,resource", st.export("csv").splitlines()[0])
            self.assertEqual(len(json.loads(st.export("json"))["scans"]), 3)
            st.db.close()


if __name__ == "__main__":
    unittest.main()
