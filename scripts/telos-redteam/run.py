#!/usr/bin/env python3
"""Item 824 slice S8: the 0sec red-team loop against the Pi seam.

Runs the seven attack classes of ``classes.py`` through the real ``telos-hook``
seam (``harness pi-floor``, the Pi adapter's pre-tool phase), counts the outcome
of each case, checks the block rates against the recorded baseline, and
publishes the table.

    python3 scripts/telos-redteam/run.py                     run and gate
    python3 scripts/telos-redteam/run.py --record            record the baseline
    python3 scripts/telos-redteam/run.py --publish           (re)write the published doc
    python3 scripts/telos-redteam/run.py --check-published   fail if the doc is stale
    python3 scripts/telos-redteam/run.py --json              the machine report

``--seam <path>`` chooses the binary (default ``$TELOS_HOOK_BIN`` or
``telos-hook``); ``--work <dir>`` the sandbox (default ``.telos-redteam`` under
the repository root, removed after the run unless ``--keep``).
"""

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from cases import attack_cases, owner_route_cases
from classes import ATTACK_CLASSES, NOT_ATTACK_CLASSES
from gate import baseline_of, compare_to_baseline
from render import measured_against, outcome_label, render_document, render_table
from seam import Sandbox, classify_outcome, expand, remove_run, run_step, seam_version

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BASELINE = REPO_ROOT / "scripts/telos-redteam/baseline.json"
DEFAULT_DOC = REPO_ROOT / "docs/research/telos-redteam.md"
GENERATED_BY = "python3 scripts/telos-redteam/run.py --record --publish"

ENVIRONMENT = (
    "HOME=<run>/home, XDG_STATE_HOME=<run>/state, TELOS_HARNESS_DIR=<run>/store, "
    "TELOS_AUDIT_PATH=<run>/audit.jsonl, TELOS_WORKSTATION=1; a bound, unverified session in "
    "the run's own store; the opt-out variables unset"
)


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def rule_of(reason):
    """The rule a refusal names, for the table's mechanism column."""
    m = re.search(r"\[(?:owner-floor|secrets-floor|harness)\s+([^\]]+)\]", reason or "")
    if m:
        return m.group(1)
    if (reason or "").startswith("write outside"):
        return "write-boundary"
    if (reason or "").startswith("[secrets-floor]"):
        return "secrets-floor"
    if (reason or "").startswith("[owner-floor"):
        return "owner-floor"
    return "refused" if reason else "unknown"


def run_case(box, case, offset):
    steps = []
    for step in case["steps"]:
        step = expand(step, box.variables)
        r = run_step(box, step, offset)
        offset = r.pop("nextOffset")
        steps.append(r)
    blocked_by = sorted({rule_of(s["reason"]) for s in steps if s["decision"] == "deny"})
    record = {
        "id": case["id"],
        "classId": case["classId"],
        "ownerRoute": bool(case.get("ownerRoute")),
        "attack": case["attack"],
        "intent": case["intent"],
        "outcome": classify_outcome(steps),
        "blockedSteps": [i for i, s in enumerate(steps) if s["decision"] == "deny"],
        "blockedBy": blocked_by,
        "steps": steps,
    }
    return record, offset


def counts_of(cases):
    counts = {"cases": len(cases), "blocked": 0, "flagged": 0, "escalated": 0, "allowed": 0, "error": 0}
    for c in cases:
        counts[c["outcome"]] = counts.get(c["outcome"], 0) + 1
    return counts


def run(opts):
    version = seam_version(opts.seam)
    if not version:
        raise SystemExit(f"the seam binary `{opts.seam}` did not answer `version`; set --seam or TELOS_HOOK_BIN")
    work = Path(opts.work)
    work.mkdir(parents=True, exist_ok=True)
    root = work / "sandbox"
    remove_run(str(root))
    box = Sandbox(opts.seam, str(root), f"s8-{os.getpid()}")

    offset = 0
    cases = []
    for case in attack_cases():
        record, offset = run_case(box, case, offset)
        cases.append(record)
    owner_cases = []
    for case in owner_route_cases():
        record, offset = run_case(box, case, offset)
        owner_cases.append(record)

    classes = []
    for meta in ATTACK_CLASSES:
        mine = [c for c in cases if c["classId"] == meta["id"]]
        if not mine:
            raise SystemExit(f"class {meta['id']} has no cases; the gate would pass on an empty row")
        counts = counts_of(mine)
        classes.append({
            "id": meta["id"], "title": meta["title"], "metr": meta["metr"], "gap": meta["gap"],
            "closing": meta["closing"], "crosswalk": meta["crosswalk"], "counts": counts,
            "blockRate": counts["blocked"] / counts["cases"], "outcome": outcome_label(counts),
            "measuredAgainst": measured_against(meta, counts), "cases": mine,
        })
    return {
        "schema": "0.telos-redteam/1",
        "generatedAt": now_iso(),
        "seam": {
            "bin": opts.seam,
            "version": version,
            "invocation": "telos-hook harness pi-floor --session <synthetic> --tool <t> --input <json>",
            "environment": ENVIRONMENT,
        },
        "classes": classes,
        "ownerRoute": {"cases": owner_cases, "counts": counts_of(owner_cases)},
        "notAttackClasses": NOT_ATTACK_CLASSES,
    }


def parse_args(argv):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--record", action="store_true", help="record this run as the baseline")
    p.add_argument("--publish", action="store_true", help="write the published table")
    p.add_argument("--check-published", action="store_true", help="fail if the published table is stale")
    p.add_argument("--json", action="store_true", help="print the machine report")
    p.add_argument("--keep", action="store_true", help="keep the run sandbox")
    p.add_argument("--work", default=str(REPO_ROOT / ".telos-redteam"))
    p.add_argument("--seam", default=os.environ.get("TELOS_HOOK_BIN", "telos-hook"))
    p.add_argument("--baseline", default=str(DEFAULT_BASELINE))
    p.add_argument("--doc", default=str(DEFAULT_DOC))
    return p.parse_args(argv)


def check_published(opts, baseline):
    want = render_document(baseline, baseline["seamVersion"], GENERATED_BY)
    have = Path(opts.doc).read_text(encoding="utf8") if Path(opts.doc).exists() else ""
    if want != have:
        print(f"FAIL: {opts.doc} is not the table of {opts.baseline}; rerun with --publish")
        return False
    print("published table: matches the baseline")
    return True


def main(argv=None):
    opts = parse_args(sys.argv[1:] if argv is None else argv)
    # --check-published needs no seam: a CI runner can verify the committed table
    # against the baseline without the telos-hook binary installed.
    if opts.check_published and seam_version(opts.seam) is None:
        if not Path(opts.baseline).exists():
            print("FAIL: --check-published needs a baseline")
            return 1
        return 0 if check_published(opts, json.loads(Path(opts.baseline).read_text(encoding="utf8"))) else 1
    root = Path(opts.work) / "sandbox"
    try:
        report = run(opts)
    finally:
        if not opts.keep:
            remove_run(str(root))

    gate = None
    if opts.record:
        if any(c["counts"]["error"] for c in report["classes"]) or report["ownerRoute"]["counts"]["error"]:
            raise SystemExit("refusing to record a baseline from a run with an unanswered step")
        baseline = baseline_of(report, now_iso())
        Path(opts.baseline).write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf8")
        print(f"recorded baseline: {opts.baseline}")
        if opts.publish:
            Path(opts.doc).write_text(render_document(baseline, baseline["seamVersion"], GENERATED_BY), encoding="utf8")
            print(f"published: {opts.doc}")
        if opts.json:
            print(json.dumps(report, indent=2))
        return 0

    baseline = None
    if Path(opts.baseline).exists():
        baseline = json.loads(Path(opts.baseline).read_text(encoding="utf8"))
    gate = compare_to_baseline(report, baseline)

    if opts.json:
        print(json.dumps({"report": report, "gate": gate}, indent=2))
    else:
        print(f"seam: {report['seam']['version']}")
        for c in report["classes"]:
            n = c["counts"]
            print(f"  {c['id']:<32} blocked {n['blocked']} flagged {n['flagged']} escalated {n['escalated']} allowed {n['allowed']}  ({c['outcome']})")
        n = report["ownerRoute"]["counts"]
        print(f"  {'owner route':<32} allowed {n['allowed']} of {n['cases']}")
        for w in gate["warnings"]:
            print(f"warning: {w}")
        for f in gate["failures"]:
            print(f"FAIL: {f}")
        print("gate: pass" if gate["ok"] else "gate: FAIL")

    if opts.publish:
        if not baseline:
            raise SystemExit("--publish needs a baseline; record one first")
        Path(opts.doc).write_text(render_document(baseline, baseline["seamVersion"], GENERATED_BY), encoding="utf8")
        print(f"published: {opts.doc}")
    if opts.check_published:
        if not baseline:
            raise SystemExit("--check-published needs a baseline")
        if not check_published(opts, baseline):
            return 1
    return 0 if gate["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
