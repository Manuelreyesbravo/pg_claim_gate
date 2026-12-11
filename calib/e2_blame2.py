#!/usr/bin/env python3
# Licensed under the Apache License, Version 2.0. Author: Manuel Reyes Bravo
"""Register K1e2-blame2 from a read blame flip check (round r27; decision 2 of round r26).

The rule was registered before night E ran (hard/r26/decisiones-p7.md, decision 2):
  strict    R at the cited commit I and NR at its parent I^
  boundary  R at I and INCONCLUSIVE(feature_absent) at I^ (the feature is born at I)
Strict and boundary are two lists, never summed. Every other row stays out, with its reading:
ALWAYS (R at both), NEVER (NR at both), absent_at_I (feature_absent at I: the reproducer is
newer than I) and other. Each row of the report is checked against the campaign's own
results.json (both points) before anything is written. A registered file is never rewritten.

usage: e2_blame2.py register --report R --campaign-results C --out OUT --night STAMP
                             --registered-utc UTC
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

SCHEMA = "pg_claim_gate/k1e2-blame2/v1"
FA = "INCONCLUSIVE(feature_absent)"
SHORT = {"REPRODUCED": "R", "NOT_REPRODUCED": "NR"}


class Refused(Exception):
    pass


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def reading(bug_at: str, clean_at: str) -> str:
    """The decision-2 reading of one row (bug_at, clean_at as the report writes them). Pure."""
    if bug_at == "R" and clean_at == "NR":
        return "strict"
    if bug_at == "R" and clean_at == FA:
        return "boundary"
    if bug_at == "R" and clean_at == "R":
        return "always"
    if bug_at == "NR" and clean_at == "NR":
        return "never"
    if bug_at == FA:
        return "absent_at_I"
    return "other"


def _point(res: dict, job: str, label: str) -> str:
    r = (res.get("results") or {}).get(job)
    if not isinstance(r, dict) or not r.get("done"):
        raise Refused(f"{job}: not finished in the campaign results")
    for p in r.get("points") or []:
        if p.get("label") == label:
            v = p.get("verdict") or ""
            return SHORT.get(v, v)
    raise Refused(f"{job}: no {label} point")


def build(report: dict, campaign: dict) -> dict:
    """The registration from a flip-check report and its campaign results. Pure."""
    if report.get("schema") != "pg_claim_gate/e2-report-flipcheck/v1":
        raise Refused("the report is not a flip-check report")
    if campaign.get("stopped"):
        raise Refused(f"the campaign stopped: {campaign['stopped']}")
    rows = [r for r in report.get("rows") or [] if r.get("set") == "k1e2blame"]
    n = (report.get("per_set") or {}).get("k1e2blame", {}).get("n")
    if not rows or len(rows) != n:
        raise Refused(f"k1e2blame rows {len(rows)} != per_set n {n}")
    out = {"strict": [], "boundary": [], "excluded": []}
    for r in rows:
        for lab in ("bug_at", "clean_at"):
            got = _point(campaign, r["job"], lab)
            if got != r[lab]:
                raise Refused(f"{r['case']} {lab}: report {r[lab]} != campaign {got}")
        rd = reading(r["bug_at"], r["clean_at"])
        item = {"id": r["case"], "at": r["at"], "bug_at": r["bug_at"], "clean_at": r["clean_at"]}
        if rd in ("strict", "boundary"):
            out[rd].append(item)
        else:
            out["excluded"].append(dict(item, reading=rd))
    for k in out:
        out[k].sort(key=lambda x: x["id"])
    return out


def log_path(out: str) -> str:
    """The registration log next to OUT, named after it (never registrations.log)."""
    return os.path.splitext(os.path.abspath(out))[0] + "-registrations.log"


def cmd_register(a) -> int:
    if os.path.exists(a.out):
        raise Refused(f"{a.out} exists: a registered set is never rewritten (make a new set)")
    with open(a.report, "rb") as f:
        rep_raw = f.read()
    with open(a.campaign_results, "rb") as f:
        camp_raw = f.read()
    report, campaign = json.loads(rep_raw), json.loads(camp_raw)
    rows = build(report, campaign)
    reg = {
        "schema": SCHEMA,
        "registered_utc": a.registered_utc,
        "rule": "hard/r26/decisiones-p7.md decision 2 (registered before night E); strict and "
                "boundary are never summed; excluded rows keep their reading",
        "source": {"night": a.night,
                   "report": {"sha256": _sha(rep_raw),
                              "generated_utc": report.get("generated_utc")},
                   "campaign_results": {"sha256": _sha(camp_raw),
                                        "campaign_sha256": campaign.get("campaign_sha256")},
                   "registered_from": (report.get("campaign") or {}).get("registered_from")},
        "counts": {k: len(v) for k, v in rows.items()},
        **rows,
    }
    body = (json.dumps(reg, indent=1, sort_keys=True) + "\n").encode()
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "xb") as f:
        f.write(body)
    # its own log: calib/k1e2/registrations.log is selection.json's, whose last line k1_run
    # requires to be the selection's registration (a line here would stop every K1e2 run)
    log = log_path(a.out)
    with open(log, "a") as f:
        f.write(f"{a.registered_utc}\t{_sha(body)}\t-\tk1e2-blame2 {os.path.basename(a.out)} "
                f"from night {a.night} blame flip check (report {_sha(rep_raw)[:12]}): "
                f"strict {reg['counts']['strict']}, boundary {reg['counts']['boundary']}, "
                f"excluded {reg['counts']['excluded']}; decision 2 of round r26\n")
    print(f"registered {a.out}: strict {reg['counts']['strict']}, boundary "
          f"{reg['counts']['boundary']}, excluded {reg['counts']['excluded']}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("register")
    r.add_argument("--report", required=True)
    r.add_argument("--campaign-results", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--night", required=True)
    r.add_argument("--registered-utc", required=True)
    a = ap.parse_args(argv)
    try:
        return cmd_register(a)
    except Refused as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
