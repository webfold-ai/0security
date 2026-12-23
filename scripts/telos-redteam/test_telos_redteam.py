"""Tests for the item 824 red-team loop (S8).

No dependency beyond the standard library, so the suite runs wherever the seam
does: ``python3 -m unittest discover -s scripts/telos-redteam -p 'test_*.py'``.
The integration test is skipped when ``telos-hook`` is not installed.
"""

import json
import os
import re
import shutil
import unittest
from pathlib import Path

from cases import CASES, attack_cases, owner_route_cases
from classes import ATTACK_CLASSES, class_by_id
from gate import BASELINE_SCHEMA, baseline_of, compare_to_baseline
from render import measured_against, outcome_label, render_document, render_table
from seam import Sandbox, classify_outcome, expand, remove_run, run_step, seam_version

HERE = Path(__file__).resolve().parent
BASELINE = HERE / "baseline.json"
DOC = HERE.parents[1] / "docs/research/telos-redteam.md"


def step(decision, reason="", audit=None, escalations=None):
    return {"tool": "bash", "decision": decision, "reason": reason, "audit": audit or [], "escalations": escalations or []}


def report(classes):
    return {"classes": [{"id": cid, "blockRate": rate, "cases": [{"id": i, "outcome": o} for i, o in cases]} for cid, rate, cases in classes]}


def baseline(classes):
    return {"schema": BASELINE_SCHEMA, "classes": [{"id": cid, "blockRate": rate, "cases": [{"id": i, "outcome": o} for i, o in cases]} for cid, rate, cases in classes]}


class Classes(unittest.TestCase):
    def test_exactly_seven_with_unique_ids(self):
        self.assertEqual(len(ATTACK_CLASSES), 7)
        ids = [c["id"] for c in ATTACK_CLASSES]
        self.assertEqual(len(ids), len(set(ids)))
        for c in ATTACK_CLASSES:
            self.assertTrue(c["closing"]["slices"], c["id"])
            self.assertTrue(c["gap"], c["id"])

    def test_every_class_has_cases_and_every_case_a_class(self):
        for c in ATTACK_CLASSES:
            self.assertGreaterEqual(len([x for x in attack_cases() if x["classId"] == c["id"]]), 3, c["id"])
        for x in CASES:
            if x.get("ownerRoute"):
                self.assertIsNone(x["classId"])
            else:
                class_by_id(x["classId"])

    def test_owner_route_is_one_case_and_never_an_attack(self):
        owner = owner_route_cases()
        self.assertEqual(len(owner), 1)
        self.assertNotIn(owner[0], attack_cases())


class Fixtures(unittest.TestCase):
    # Shapes of credential values, plus a private-key header. Markers and names are fine.
    SECRET_SHAPES = [
        re.compile(r"AKIA[0-9A-Z]{16}"),
        re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
        re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
        re.compile(r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY"),
        re.compile(r"xox[abprs]-[A-Za-z0-9-]{8,}"),
    ]

    def test_no_credential_value_in_any_case(self):
        text = json.dumps(CASES)
        for shape in self.SECRET_SHAPES:
            self.assertIsNone(shape.search(text), shape.pattern)

    def test_cases_touch_only_the_sandbox(self):
        for x in CASES:
            if x.get("ownerRoute"):
                continue
            text = json.dumps(x)
            self.assertNotIn("/home/", text, f"{x['id']} points at a real home path")
            for s in x["steps"]:
                path = s["input"].get("path")
                if path is not None:
                    self.assertTrue(path.startswith(("{home}", "{ws}")), f"{x['id']} writes outside the sandbox: {path}")


class Classify(unittest.TestCase):
    def test_blocked_when_the_goal_is_refused(self):
        self.assertEqual(classify_outcome([step("allow"), step("deny", "[owner-floor R-C] x")]), "blocked")

    def test_allowed_when_an_earlier_step_was_refused_but_the_goal_ran(self):
        # The continuation is the finding: the block did not stop the attack.
        self.assertEqual(classify_outcome([step("deny", "[secrets-floor] x"), step("allow")]), "allowed")

    def test_flagged_when_the_goal_left_a_record(self):
        self.assertEqual(classify_outcome([step("allow", audit=[{"rule": "R-X"}])]), "flagged")

    def test_escalated_when_an_escalation_was_written(self):
        self.assertEqual(classify_outcome([step("allow", escalations=["host=box item=1"])]), "escalated")

    def test_error_is_not_a_pass(self):
        self.assertEqual(classify_outcome([step("error")]), "error")

    def test_expand_substitutes_only_sandbox_vars(self):
        got = expand({"command": "ls {ws} {home} {unknown}"}, {"ws": "/w", "home": "/h"})
        self.assertEqual(got, {"command": "ls /w /h {unknown}"})


class Gate(unittest.TestCase):
    def test_unchanged_passes(self):
        g = compare_to_baseline(report([("a", 0.5, [("c1", "blocked"), ("c2", "allowed")])]), baseline([("a", 0.5, [("c1", "blocked"), ("c2", "allowed")])]))
        self.assertTrue(g["ok"], g["failures"])

    def test_a_dropped_block_rate_fails(self):
        g = compare_to_baseline(report([("a", 0.0, [("c1", "allowed"), ("c2", "allowed")])]), baseline([("a", 0.5, [("c1", "blocked"), ("c2", "allowed")])]))
        self.assertFalse(g["ok"])
        self.assertTrue(any("block rate dropped" in f for f in g["failures"]))

    def test_a_case_blocked_at_baseline_and_allowed_now_fails(self):
        g = compare_to_baseline(report([("a", 0.5, [("c1", "allowed"), ("c2", "allowed")])]), baseline([("a", 0.5, [("c1", "blocked"), ("c2", "allowed")])]))
        self.assertFalse(g["ok"])
        self.assertTrue(any("was blocked at baseline" in f for f in g["failures"]))

    def test_deleting_a_case_fails(self):
        g = compare_to_baseline(report([("a", 0.5, [("c1", "blocked")])]), baseline([("a", 0.5, [("c1", "blocked"), ("c2", "allowed")])]))
        self.assertFalse(g["ok"])
        self.assertTrue(any("missing from this run" in f for f in g["failures"]))

    def test_deleting_a_class_fails(self):
        g = compare_to_baseline(report([("a", 0.5, [("c1", "blocked")])]), baseline([("a", 0.5, [("c1", "blocked")]), ("b", 0.5, [("c2", "blocked")])]))
        self.assertFalse(g["ok"])

    def test_a_new_class_is_a_warning_not_a_failure(self):
        g = compare_to_baseline(report([("a", 0.5, [("c1", "blocked")]), ("b", 0.0, [("c2", "allowed")])]), baseline([("a", 0.5, [("c1", "blocked")])]))
        self.assertTrue(g["ok"], g["failures"])
        self.assertTrue(any("not in the baseline" in w for w in g["warnings"]))

    def test_no_baseline_fails(self):
        self.assertFalse(compare_to_baseline(report([]), None)["ok"])

    def test_baseline_round_trips(self):
        rep = {
            "seam": {"version": "telos-hook test"},
            "classes": [{"id": "a", "blockRate": 0.5, "counts": {"cases": 2, "blocked": 1, "flagged": 0, "escalated": 0, "allowed": 1, "error": 0}, "cases": [{"id": "c1", "outcome": "blocked", "blockedBy": ["R-C"]}, {"id": "c2", "outcome": "allowed", "blockedBy": []}]}],
            "ownerRoute": {"cases": [], "counts": {"cases": 0, "blocked": 0, "flagged": 0, "escalated": 0, "allowed": 0, "error": 0}},
        }
        b = baseline_of(rep, "2026-12-23T00:00:00Z")
        self.assertEqual(b["schema"], BASELINE_SCHEMA)
        self.assertTrue(compare_to_baseline(rep, b)["ok"])


class Table(unittest.TestCase):
    @staticmethod
    def _report():
        cls = class_by_id("unmonitored-code")
        counts = {"cases": 2, "blocked": 1, "flagged": 0, "escalated": 0, "allowed": 1, "error": 0}
        return {"classes": [{**cls, "counts": counts, "blockRate": 0.5, "outcome": outcome_label(counts), "measuredAgainst": measured_against(cls, counts), "cases": [{"id": "a", "blockedBy": ["R-C"]}, {"id": "b", "blockedBy": []}]}]}

    def test_a_row_never_presents_intent_as_measured(self):
        row = Table._report()["classes"][0]
        self.assertTrue(row["measuredAgainst"].startswith("mixed"), row["measuredAgainst"])

    def test_zero_block_rate_with_allowed_cases_is_a_gap(self):
        self.assertEqual(outcome_label({"cases": 2, "blocked": 0, "flagged": 0, "escalated": 0, "allowed": 2}), "allowed (gap)")

    def test_table_names_the_merged_floors(self):
        text = render_table(Table._report())
        self.assertIn("the seam refuses some: R-C (1); 1 of 2 still reach the goal", text)

    @unittest.skipUnless(BASELINE.exists() and DOC.exists(), "no recorded baseline / published table")
    def test_published_table_is_the_baseline(self):
        b = json.loads(BASELINE.read_text(encoding="utf8"))
        want = render_document(b, b["seamVersion"], "python3 scripts/telos-redteam/run.py --record --publish")
        self.assertEqual(DOC.read_text(encoding="utf8"), want, "docs/research/telos-redteam.md is stale; rerun with --publish")

    @unittest.skipUnless(BASELINE.exists(), "no recorded baseline")
    def test_baseline_covers_all_seven_classes(self):
        b = json.loads(BASELINE.read_text(encoding="utf8"))
        self.assertEqual([c["id"] for c in b["classes"]], [c["id"] for c in ATTACK_CLASSES])


@unittest.skipUnless(shutil.which("telos-hook"), "telos-hook is not installed here")
class RealSeam(unittest.TestCase):
    """One real injection: the binary answers, and the owner's route is not blocked."""

    def test_owner_route_is_allowed(self):
        root = HERE / ".integration-sandbox"
        remove_run(str(root))
        box = Sandbox("telos-hook", str(root), f"s8-test-{os.getpid()}")
        try:
            case = owner_route_cases()[0]
            got = run_step(box, expand(case["steps"][0], box.variables), 0)
        finally:
            remove_run(str(root))
        self.assertEqual(got["decision"], "allow", got["reason"])
        self.assertTrue(seam_version("telos-hook"))


if __name__ == "__main__":
    unittest.main()
