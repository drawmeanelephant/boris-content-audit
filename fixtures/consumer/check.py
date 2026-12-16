"""Exercise the consumer through the CLI without downstream software."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


here = Path(__file__).resolve().parent
fixtures = here.parent
audit = fixtures.parent / "zig-out/bin/boris-content-audit"


class Worklist(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.out = self.root / "reports"

    def run_export(self, root, *options, code=0):
        run = subprocess.run([
            sys.executable, here / "worklist.py", f"--audit={audit}",
            f"--root={root}", f"--out={self.out}", *options,
        ], capture_output=True)
        self.assertEqual(run.returncode, code, run.stderr)
        if code:
            self.assertEqual(run.stdout, b"")
            return json.loads(run.stderr)
        return json.loads(run.stdout)

    def test_navigation_and_review_handoff(self):
        root = fixtures / "generic"
        first = self.run_export(root, f"--rules={root}/filed-sample.rules.json")
        self.assertEqual(first["manifest"]["artifacts"], {
            "findings.v1.json": "sha256:" + hashlib.sha256(
                (self.out / "findings.v1.json").read_bytes()).hexdigest()
        })
        self.assertIsNone(first["comparison"])
        item = first["items"][0]
        self.assertTrue(item["blocking_intent"])
        self.assertEqual(len(item["occurrences"]), 3)
        span = item["occurrences"][0]
        source = (root / "content" / span["path"]).read_bytes()
        self.assertEqual(source[span["byte_start"]:span["byte_end"]],
                         b"*Relief remained outside scope.*")
        reviews = {item["finding_id"]: ("reviewed", item["evidence_digest"])}
        current = fixtures / "baseline"
        second = self.run_export(current, f"--rules={current}/current.rules.json",
                                 f"--previous-findings={self.out}/findings.v1.json")
        same = next(i for i in second["items"] if i["finding_id"] in reviews)
        self.assertEqual(same["delta"]["class"], "unchanged")
        self.assertNotEqual(same["rule_id"], item["rule_id"])
        self.assertEqual(reviews[same["finding_id"]], ("reviewed", same["evidence_digest"]))
        self.assertIn("no_longer_observed",
                      [r["class"] for r in second["comparison"]["previous_only"]])
        self.assertTrue(any(i["delta"]["class"] == "evidence_changed" for i in second["items"]))

    def test_interrupted_child_cannot_reexport_old_results(self):
        root = fixtures / "generic"
        self.run_export(root, f"--rules={root}/filed-sample.rules.json")
        child = self.root / "interrupted"
        child.write_text("#!/bin/sh\nkill -TERM $$\n")
        child.chmod(0o700)
        self.assertEqual(self.run_export(root, f"--audit={child}", code=3)["class"],
                         "interrupted")

    def test_logical_population_preserves_both_physical_copies(self):
        root = fixtures / "populations"
        result = self.run_export(root, f"--rules={root}/filed-populations.rules.json")
        item = result["items"][0]
        group = item["population"]["population_id"]
        members = next(p["members"] for p in result["populations"]["list"]
                       if p["population_id"] == group)
        self.assertEqual({m["role"] for m in members}, {"standalone", "embedded"})
        self.assertEqual({m["path"] for m in members}, {o["path"] for o in item["occurrences"]})
        for occurrence in item["occurrences"]:
            self.assertIn(group, [m["population_id"] for m in occurrence["memberships"]])

    def test_discovery_overflow_and_failed_refresh(self):
        content = self.root / "content"
        content.mkdir()
        (content / "index.md").write_text("---\ntitle: Test\n---\n\n" + "sealed " * 503)
        rules = self.root / ".boris/audit.rules.json"
        rules.parent.mkdir()
        rules.write_bytes((fixtures / "generic/filed-sample.rules.json").read_bytes())
        result = self.run_export(self.root)
        item = next(i for i in result["items"] if i["subject"]["text"] == "sealed")
        self.assertEqual(len(item["occurrences"]), 500)
        self.assertEqual(result["occurrence_overflow"], [
            {"rule_id": item["rule_id"], "finding_id": item["finding_id"], "omitted": 3}
        ])
        previous = (self.out / "findings.v1.json").read_bytes()
        rules.write_text("{}")
        self.assertEqual(self.run_export(self.root, code=4)["class"], "validation")
        self.assertEqual((self.out / "findings.v1.json").read_bytes(), previous)
        self.assertEqual(self.run_export(self.root, "--unknown", code=2)["class"], "usage")
        self.assertEqual(self.run_export(self.root, "--out=" + str(content), code=3)["class"], "io")
        self.run_export(self.root, f"--rules={fixtures}/generic/filed-sample.rules.json")


if __name__ == "__main__":
    unittest.main()
