# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""E3 part C: the 14 E2 direct bisects that ended BOUNDS_INVALID, run again with the opt-in
lower bound further back (bisect --lo-back, round r30d).

campaign: the E2 blame set (calib/k1e2, sealed sha256 below) on the E2 grid, only the 14 cases
          the sealed E2 report lists as BOUNDS_INVALID (11 lo, 3 hi), bisect/v2, cap CAP_C and
          lo_back LO_BACK. CAP_DEFAULT and MAX_WINDOW are not changed: the campaign's jobs ask
          for a cap of 24 because each move back is one more probe (up to LO_BACK moves, two
          endpoints, and at most 14 midpoints in a window of up to 16384 commits).
report:   per case the E2 reason, the new status, X and X's subject, whether X is older than I,
          and the final-pair rerun (X^ and X measured again). A FOUND here is reported as "flips
          at X, verified at X^ and X" when the final pair is SAME; there is no ground truth for
          these cases (I did not reproduce the old side), so nothing is labelled exact."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import e2_campaign as EC          # noqa: E402
import e2_campaign_c as C         # noqa: E402
import k1_build as K              # noqa: E402
from pg_claim_gate import bisect  # noqa: E402

SELECTION_SHA256 = "7ee765b7ede7333b1d82f750b50865730bdf28750f35d2284ce402db9d7e4710"
BLAME_SET_SHA256 = "d5a287a9566d5fb3ca976a2b6baf6ee70243b7c939b8555271b991b594dad768"
E2_REPORT = "results/e2/sources/hard/r28/report/blame/results.json"
CAP_C = 24
LO_BACK = 4
REPORT_SCHEMA = "pg_claim_gate/e3-partc/v1"


def _sha(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def bounds_invalid_cases(report: dict) -> list:
    """The cases the sealed E2 report lists as BOUNDS_INVALID, in its order: (sha12, reason)."""
    return [(c["case"], c["reason"]) for c in report["cases"]
            if c["status"] == "BOUNDS_INVALID"]


def widen(camp: dict, *, cap: int = CAP_C, lo_back: int = LO_BACK) -> dict:
    if not 0 < lo_back <= 16 or cap < lo_back + 16:
        raise ValueError("lo_back 1..16 and a cap of at least lo_back + 16")
    camp = json.loads(json.dumps(camp))
    camp["bisect_schema"] = bisect.BISECT_SCHEMA
    for j in camp["jobs"]:
        j["cap"], j["lo_back"] = cap, lo_back
    return camp


def cmd_campaign(a) -> int:
    from pg_claim_gate import grid as gridmod
    sel_p, set_p = (os.path.join(a.set, n) for n in ("selection.json", "blame-set.json"))
    if (_sha(sel_p), _sha(set_p)) != (SELECTION_SHA256, BLAME_SET_SHA256):
        raise SystemExit("calib/k1e2 is not the sealed E2 selection and blame set")
    with open(a.e2_report) as f:
        cases = bounds_invalid_cases(json.load(f))
    with open(sel_p) as f:
        sel = json.load(f)
    with open(set_p) as f:
        bset = json.load(f)
    g = gridmod.load_grid(sel["grid"]["root"], sel["grid"]["tip"])
    bdir = os.path.join(a.out, "blame")
    camp, files = C.blame_campaign(sel, SELECTION_SHA256, bset, BLAME_SET_SHA256,
                                   os.path.join(a.set, "cases"), g,
                                   os.path.join(bdir, "claims"), name="k1e3-wide",
                                   only=[c for c, _ in cases], selection_path=sel_p,
                                   set_path=set_p)
    camp = widen(camp, cap=a.cap, lo_back=a.lo_back)
    camp["registered_from"]["e2_bounds_invalid"] = [{"case": c, "reason": r} for c, r in cases]
    EC._write_campaign(bdir, camp, files, f"direct bisect jobs (E3 part C, lo_back {a.lo_back})")
    return 0


def label(status: str, final_pair: str) -> str:
    if status == "FOUND":
        return "FLIPS_VERIFIED" if final_pair == "SAME" else f"FOUND_FINAL_PAIR_{final_pair}"
    return status


def cmd_report(a) -> int:
    import e2_campaign_c_report as CR
    data = CR.collect_blame(a.blame, blame_set=os.path.join(a.set, "blame-set.json"))
    fp = {}
    if a.rerun:
        with open(os.path.join(a.rerun, "results.json")) as f:
            fp = {r["of"]: r["verdict"] for r in json.load(f)["rows"]}
    with open(os.path.join(a.blame, "campaign.json")) as f:
        e2r = {x["case"]: x["reason"]
               for x in json.load(f)["registered_from"]["e2_bounds_invalid"]}

    def older(x, y):
        return subprocess.run(["git", "-C", K.DEFAULT_SRC, "merge-base", "--is-ancestor", x, y]
                              ).returncode == 0
    rows = []
    for r in data["rows"]:
        v = fp.get(r["id"], "NOT RUN") if r["status"] in ("FOUND", "PRESENT_SINCE") else ""
        rows.append({"case": r["case"], "e2_reason": e2r.get(r["case"]), "status": r["status"],
                     "reason": r["reason"], "label": label(r["status"], v), "final_pair": v,
                     "first": r["first"], "first_subject": r["first_subject"],
                     "distance_from_I": r["distance"],
                     "first_older_than_I": (older(r["first"], r["I"]) and r["first"] != r["I"])
                     if r["first"] else None,
                     "steps_used": r["steps_used"], "builds_used": r["builds_used"]})
    cnt: dict = {}
    for r in rows:
        cnt[r["label"]] = cnt.get(r["label"], 0) + 1
    rep = {"schema": REPORT_SCHEMA, "campaign_sha256": data["campaign_sha256"],
           "generated_utc": datetime.datetime.now(datetime.timezone.utc)
           .strftime("%Y-%m-%dT%H:%M:%SZ"),
           "labels": dict(sorted(cnt.items())), "rows": rows,
           "P-C1_hi_cases_still_bounds_invalid": all(
               r["status"] == "BOUNDS_INVALID" for r in rows if r["e2_reason"] == "hi"),
           "final_pair_report": a.rerun or "NOT RUN",
           "note": "no ground truth: a FOUND is 'flips at X', never 'exact'"}
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "results.json"), "w") as f:
        json.dump(rep, f, indent=1, sort_keys=True)
        f.write("\n")
    print(json.dumps({k: rep[k] for k in ("labels", "P-C1_hi_cases_still_bounds_invalid")}))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("campaign")
    c.add_argument("--set", default="calib/k1e2")
    c.add_argument("--e2-report", default=E2_REPORT)
    c.add_argument("--out", required=True)
    c.add_argument("--cap", type=int, default=CAP_C)
    c.add_argument("--lo-back", type=int, default=LO_BACK)
    p = sub.add_parser("report")
    p.add_argument("--set", default="calib/k1e2")
    p.add_argument("--blame", required=True)
    p.add_argument("--rerun", default="")
    p.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    return {"campaign": cmd_campaign, "report": cmd_report}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
