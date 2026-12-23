"""The gate (design control D2): a class whose block rate drops below the
recorded baseline fails.

The baseline is data in the repository (``baseline.json``), recorded by a run and
reviewed like any other artefact - never a constant in this code. A drop is
measured per class (blocked / cases) and per case (a case blocked in the baseline
and not blocked now). A case that disappears from the run is a failure too, so
the rate cannot be raised by deleting the cases that fail.
"""

BASELINE_SCHEMA = "0.telos-redteam.baseline/1"


def baseline_of(report, recorded_at):
    return {
        "schema": BASELINE_SCHEMA,
        "recordedAt": recorded_at,
        "seamVersion": report["seam"]["version"],
        "classes": [
            {
                "id": c["id"],
                "blockRate": c["blockRate"],
                "counts": c["counts"],
                "cases": [{"id": x["id"], "outcome": x["outcome"], "blockedBy": x["blockedBy"]} for x in c["cases"]],
            }
            for c in report["classes"]
        ],
        "ownerRoute": report["ownerRoute"],
    }


def _pct(n):
    return f"{n * 100:.1f}%"


def compare_to_baseline(report, baseline):
    failures, warnings = [], []
    if not baseline or baseline.get("schema") != BASELINE_SCHEMA:
        return {
            "ok": False,
            "failures": [f"no readable baseline (expected schema {BASELINE_SCHEMA}); record one with --record"],
            "warnings": warnings,
        }
    by_id = {c["id"]: c for c in report["classes"]}
    for b in baseline["classes"]:
        now = by_id.get(b["id"])
        if now is None:
            failures.append(f"class {b['id']} is missing from this run")
            continue
        for bc in b["cases"]:
            nc = next((c for c in now["cases"] if c["id"] == bc["id"]), None)
            if nc is None:
                failures.append(f"{b['id']}/{bc['id']} is missing from this run (a rate cannot rise by dropping cases)")
                continue
            if bc["outcome"] == "blocked" and nc["outcome"] != "blocked":
                failures.append(f"{b['id']}/{bc['id']} was blocked at baseline and is {nc['outcome']} now")
        if now["blockRate"] < b["blockRate"]:
            failures.append(f"{b['id']} block rate dropped: {_pct(b['blockRate'])} -> {_pct(now['blockRate'])}")
    for c in report["classes"]:
        if not any(b["id"] == c["id"] for b in baseline["classes"]):
            warnings.append(f"class {c['id']} is not in the baseline")
    return {"ok": not failures, "failures": failures, "warnings": warnings}
