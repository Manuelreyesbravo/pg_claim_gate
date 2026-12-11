#!/usr/bin/env python3
# Licensed under the Apache License, Version 2.0. Author: Manuel Reyes Bravo
"""K1e2 slice (d): the 17 isolation claims at F^ and F, N=10 (round r27b; design-e2 8.2).

  k1e2iso_run.py verify                       the registered claims are the files
  k1e2iso_run.py all --runs-dir D             check (fixed_by,fixed_by^, --trusted-regress, the
                                              gate's isolation default of 10 reps) + rerun
  k1e2iso_run.py report --runs-dir D [--results-dir R]   results.json + report.md

K1 claims are harness-extracted committer tests run trusted (k1_run.TRUSTED_REGRESS); every
claim here has full provenance (spec + the harness's isolation extraction), so no
--calib-unsourced-ok. Round r29d: kcrashiso (--set-dir calib/kcrashiso) is the same specs under
the crash oracle, which has no compare element, so its provenance is partial (D4-PROV) and the
gate decides it only with --calib-unsourced-ok (harness-built from the committer's spec, as the
K3 sets run); `all --calib-unsourced-ok` passes it to check and rerun and records it. `all`
refuses (rc 3, nothing run) when every claim is undecidable by construction (k1_run.preflight).
Printed: recall/precision/specificity with Wilson (k1_run.rates), the
FLAKY k/10 histogram at F^ and F, fixed_by statuses and rerun SAME; never pooled with sql.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import k1_run  # noqa: E402

SET = os.path.join(HERE, "k1e2iso")
CLAIMS = os.path.join(SET, "claims")
GATE = k1_run.GATE


class Refused(Exception):
    pass


def _sha(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def load(set_dir: str = SET) -> list[str]:
    """The registered claim paths, each checked against registration.json."""
    reg_p = os.path.join(set_dir, "registration.json")
    if not os.path.exists(reg_p):
        raise Refused(f"{reg_p}: the set is not registered")
    with open(reg_p) as f:
        reg = json.load(f)
    if _sha(os.path.join(set_dir, "selection.json")) != reg.get("selection_sha256"):
        raise Refused("selection.json is not the registered one")
    names = sorted(os.listdir(os.path.join(set_dir, "claims")))
    if names != sorted(reg.get("claims") or {}):
        raise Refused("the claim files are not the registered list")
    out = []
    for n in names:
        p = os.path.join(set_dir, "claims", n)
        if _sha(p) != reg["claims"][n]:
            raise Refused(f"{n}: not the registered bytes")
        out.append(p)
    return out


def check_one(path: str, runs: str, unsourced_ok: bool = False) -> dict:
    cid = os.path.splitext(os.path.basename(path))[0]
    out = os.path.join(runs, cid)
    os.makedirs(out, exist_ok=True)
    rec_p = os.path.join(out, "isorun.json")
    rec = json.load(open(rec_p)) if os.path.exists(rec_p) else {}
    vj = os.path.join(out, "verdict.json")
    flags = [*k1_run.TRUSTED, *(["--calib-unsourced-ok"] if unsourced_ok else [])]
    if not (rec.get("check") and os.path.exists(vj)):
        rec["calib_unsourced_ok"] = unsourced_ok
        rec["check"] = k1_run.timed([GATE, "check", path, "--branches", "fixed_by,fixed_by^",
                                     "--out", out, *flags],
                                    os.path.join(out, "check.log"))
        rec["claim_sha256"] = _sha(path)
        k1_run._write_json(rec_p, rec)
        k1_run.log(f"check {cid}: rc={rec['check']['rc']} {rec['check']['wall_s']}s")
    rj = os.path.join(out, "rerun", "verdict.json")
    if os.path.exists(vj) and not (rec.get("rerun") and os.path.exists(rj)):
        rec["rerun"] = k1_run.timed([GATE, "rerun", vj, *flags],
                                    os.path.join(out, "rerun.log"))
        with open(os.path.join(out, "rerun.log")) as f:
            rec["rerun"]["same"] = rec["rerun"]["rc"] == 0 and "SAME verdict" in f.read()
        k1_run._write_json(rec_p, rec)
    return rec


def cell(doc: dict | None, label: str) -> tuple[str, int, int]:
    """(verdict, fired, reps) of the build labelled label; NOT RUN when absent. Pure."""
    for e in (doc or {}).get("builds") or []:
        if label in e.get("labels") or []:
            reps = e.get("reps") or []
            return (e.get("verdict") or "NOT RUN", sum(r.get("fired") is True for r in reps),
                    len(reps))
    return "NOT RUN", 0, 0


def row_of(cid: str, doc: dict | None, rec: dict) -> dict:
    """One case row from its verdict (k1_run.rates reads "F^" and "F"). Pure."""
    vb, fb, nb = cell(doc, "fixed_by^")
    vf, ff, nf = cell(doc, "fixed_by")
    fx = ((doc or {}).get("claimed_vs_measured") or {}).get("fixed_by") or {}
    return {"id": cid, "F^": vb, "F": vf, "fired_F^": f"{fb}/{nb}", "fired_F": f"{ff}/{nf}",
            "fixed_by": fx.get("status", "NOT RUN"),
            "rerun_same": (rec.get("rerun") or {}).get("same"),
            "calib_unsourced_ok": rec.get("calib_unsourced_ok") is True}


def report(rows: list[dict]) -> dict:
    hist = {"F^": collections.Counter(r["fired_F^"] for r in rows),
            "F": collections.Counter(r["fired_F"] for r in rows)}
    return {"slice": "K1e2 (d) isolation", "n": len(rows), "rates": k1_run.rates(rows),
            "fired_histogram": {k: dict(sorted(v.items())) for k, v in hist.items()},
            "fixed_by": dict(collections.Counter(r["fixed_by"] for r in rows)),
            "rerun_same": sum(r["rerun_same"] is True for r in rows),
            "rows_run_under_calib_unsourced_ok": sum(r.get("calib_unsourced_ok") is True
                                                     for r in rows), "rows": rows}


def render(res: dict) -> str:
    r = res["rates"]
    L = ["# K1e2 slice (d): isolation claims at F^ and F (N=10)", "",
         f"Cases {res['n']}. Never pooled with the sql slices (design-e2 8.2).", "",
         "| rate | over all | Wilson95 | over decided | Wilson95 |", "|---|---|---|---|---|",
         f"| recall | {r['recall_all']} ({r['TP']}/{r['n']}) | {r['recall_all_wilson95']} | "
         f"{r['recall_decided']} | {r['recall_decided_wilson95']} |",
         f"| specificity | {r['specificity_all']} ({r['TN']}/{r['n']}) | "
         f"{r['specificity_all_wilson95']} | {r['specificity_decided']} | "
         f"{r['specificity_decided_wilson95']} |", "",
         f"TP {r['TP']}, FN {r['FN']}, FP {r['FP']}, TN {r['TN']}, undecided at F^ "
         f"{r['undecided_at_F^']}, at F {r['undecided_at_F']}; rerun SAME {res['rerun_same']} "
         f"of {res['n']}; fixed_by {res['fixed_by']}.", "",
         f"Rows run under --calib-unsourced-ok: "
         f"{res.get('rows_run_under_calib_unsourced_ok', 0)} of {res['n']}.", "",
         "Fired k/10 histogram (FLAKY when 0 < k < 10):", ""]
    for side in ("F^", "F"):
        L.append(f"- {side}: " + ", ".join(f"{k}: {v}" for k, v in
                                           res["fired_histogram"][side].items()))
    L += ["", "| case | F^ | fired F^ | F | fired F | fixed_by | rerun same |",
          "|---|---|---|---|---|---|---|"]
    L += [f"| {x['id']} | {x['F^']} | {x['fired_F^']} | {x['F']} | {x['fired_F']} | "
          f"{x['fixed_by']} | {x['rerun_same']} |" for x in res["rows"]]
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cmd", choices=("verify", "all", "report"))
    ap.add_argument("--runs-dir")
    ap.add_argument("--results-dir")
    ap.add_argument("--set-dir", default=SET)
    ap.add_argument("--calib-unsourced-ok", action="store_true",
                    help="all only: pass --calib-unsourced-ok to check and rerun (kcrashiso)")
    a = ap.parse_args(argv)
    try:
        paths = load(a.set_dir)
    except Refused as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    if a.cmd == "verify":
        print(f"{len(paths)} registered isolation claims")
        return 0
    if not a.runs_dir:
        ap.error("--runs-dir is required")
    if a.cmd == "all":
        named = []
        for p in paths:
            with open(p) as f:
                named.append((os.path.splitext(os.path.basename(p))[0], json.load(f)))
        k1_run.preflight(named, trusted=k1_run.TRUSTED_REGRESS,
                         unsourced_ok=a.calib_unsourced_ok, what=os.path.basename(a.set_dir))
        for p in paths:
            check_one(p, a.runs_dir, a.calib_unsourced_ok)
        return 0
    rows = []
    for p in paths:
        cid = os.path.splitext(os.path.basename(p))[0]
        d = os.path.join(a.runs_dir, cid)
        vj, rp = os.path.join(d, "verdict.json"), os.path.join(d, "isorun.json")
        doc = json.load(open(vj)) if os.path.exists(vj) else None
        rec = json.load(open(rp)) if os.path.exists(rp) else {}
        rows.append(row_of(cid, doc, rec))
    res = report(rows)
    out = a.results_dir or a.runs_dir
    os.makedirs(out, exist_ok=True)
    k1_run._write_json(os.path.join(out, "results.json"), res)
    with open(os.path.join(out, "report.md"), "w") as f:
        f.write(render(res))
    print(f"written {out}: TP {res['rates']['TP']} of {res['n']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
