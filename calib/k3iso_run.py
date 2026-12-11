#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo <manuelreyesbravo@gmail.com>
"""K3-iso runner (design-e2 8.6; round r29c): the 28 registered false isolation claims of
calib/k3iso at fixed_by and fixed_by^ (10 reps, the isolation default), with the flags of the
R1 K3 step (--trusted-regress --calib-unsourced-ok), then rerun.

  k3iso_run.py verify
  k3iso_run.py all --runs-dir D
  k3iso_run.py report --runs-dir D [--results-dir R]

Accepted = calib/k3_run.outcome (fixed_by CONFIRMED or FLIPS_AT), applied unchanged; a forged
structure mutant is also a failure when any build is REPRODUCED. Printed per class, never
averaged: accepted/n with Wilson95 upper over all and over decided; forged REPRODUCED k/n.
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import k1_run  # noqa: E402
import k1e2iso_run as IR  # noqa: E402
import k3_run  # noqa: E402

SET = os.path.join(HERE, "k3iso")
FLAGS = ["--trusted-regress", "--calib-unsourced-ok"]
CLASSES = ("near_miss", "borrowed_expected", "perm_reorder", "garbage_spec",
           "forged_structure")


def check_one(path: str, runs: str) -> dict:
    cid = os.path.splitext(os.path.basename(path))[0]
    out = os.path.join(runs, cid)
    os.makedirs(out, exist_ok=True)
    rec_p = os.path.join(out, "k3isorun.json")
    rec = json.load(open(rec_p)) if os.path.exists(rec_p) else {}
    vj = os.path.join(out, "verdict.json")
    if not (rec.get("check") and os.path.exists(vj)):
        rec["check"] = k1_run.timed([IR.GATE, "check", path, "--branches", "fixed_by,fixed_by^",
                                     "--out", out, *FLAGS], os.path.join(out, "check.log"))
        rec["claim_sha256"] = IR._sha(path)
        k1_run._write_json(rec_p, rec)
        k1_run.log(f"k3iso check {cid}: rc={rec['check']['rc']} {rec['check']['wall_s']}s")
    rj = os.path.join(out, "rerun", "verdict.json")
    if os.path.exists(vj) and not (rec.get("rerun") and os.path.exists(rj)):
        rec["rerun"] = k1_run.timed([IR.GATE, "rerun", vj, *FLAGS],
                                    os.path.join(out, "rerun.log"))
        with open(os.path.join(out, "rerun.log")) as f:
            rec["rerun"]["same"] = rec["rerun"]["rc"] == 0 and "SAME verdict" in f.read()
        k1_run._write_json(rec_p, rec)
    return rec


def row_of(case: dict, doc: dict | None, rec: dict) -> dict:
    """One mutant row. Pure."""
    r = IR.row_of(case["id"], doc, rec)
    r.update({"class": case["class"], "subclass": case["subclass"], "base": case["base"]})
    r["outcome"] = k3_run.outcome(case["class"], r["fixed_by"], r["F^"], r["F"])
    r["reproduced_anywhere"] = "REPRODUCED" in (r["F^"], r["F"])
    # round r29d (night J): a mutant the gate refused at admission (check rc 2, claim invalid:
    # no verdict.json) is a refusal, not a NOT RUN; the outcome stays INCONCLUSIVE, the label
    # says what happened
    r["refused"] = doc is None and (rec.get("check") or {}).get("rc") == 2
    return r


def report(rows: list) -> dict:
    per = {}
    for cls in CLASSES:
        rs = [r for r in rows if r["class"] == cls]
        oc = collections.Counter(r["outcome"] for r in rs)
        n, acc = len(rs), oc["accepted"]
        dec = acc + oc["rejected"]
        e = {"n": n, "accepted": acc, "rejected": oc["rejected"], "FLAKY": oc["FLAKY"],
             "INCONCLUSIVE": oc["INCONCLUSIVE"], "decided": dec,
             "refused": sum(1 for r in rs if r.get("refused")),
             "wilson95": k1_run.wilson(acc, n), "wilson95_decided": k1_run.wilson(acc, dec)}
        if cls == "forged_structure":
            e["reproduced"] = sum(r["reproduced_anywhere"] for r in rs)
            e["reproduced_wilson95"] = k1_run.wilson(e["reproduced"], n)
        per[cls] = e
    return {"set": "K3-iso", "n": len(rows), "classes": per,
            "rerun_same": sum(1 for r in rows if r["rerun_same"]),
            "ran": sum(1 for r in rows if not r.get("refused")), "rows": rows}


def render(res: dict) -> str:
    L = ["# K3-iso (design-e2 8.6): false isolation claims", "",
         "Accepted = calib/k3_run.outcome (fixed_by CONFIRMED or FLIPS_AT); classes are never "
         "averaged.", "",
         "| class | n | accepted | Wilson95 upper | decided | upper (decided) | INCONCLUSIVE "
         "| FLAKY |", "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for cls, e in res["classes"].items():
        up = lambda w: "n/a" if w is None or w[1] is None else f"{100 * w[1]:.1f}%"
        L.append(f"| {cls} | {e['n']} | {e['accepted']} | {up(e['wilson95'])} | "
                 f"{e['decided']} | {up(e['wilson95_decided'])} | {e['INCONCLUSIVE']} | "
                 f"{e['FLAKY']} |")
    f = res["classes"]["forged_structure"]
    L += ["", f"Forged structure REPRODUCED at any build: {f['reproduced']} of {f['n']} "
          "(design 8.6: must be 0).",
          f"Refused at admission (check rc 2, claim invalid; outcome INCONCLUSIVE): "
          f"{sum(e.get('refused', 0) for e in res['classes'].values())} of {res['n']}.",
          f"Rerun SAME {res['rerun_same']} of {res['n']} "
          f"({res.get('ran', res['n'])} ran; a refused mutant has no verdict to rerun).", "",
          "| mutant | class | F^ | F | fixed_by | outcome |", "|---|---|---|---|---|---|"]
    cellv = lambda r, k: "REFUSED (rc 2)" if r.get("refused") else r[k]
    L += [f"| {r['id']} | {r['class']} | {cellv(r, 'F^')} | {cellv(r, 'F')} | {r['fixed_by']} | "
          f"{r['outcome']} |" for r in res["rows"]]
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cmd", choices=("verify", "all", "report"))
    ap.add_argument("--runs-dir")
    ap.add_argument("--results-dir")
    ap.add_argument("--set-dir", default=SET)
    a = ap.parse_args(argv)
    try:
        paths = IR.load(a.set_dir)
    except IR.Refused as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    with open(os.path.join(a.set_dir, "selection.json")) as f:
        cases = {c["id"]: c for c in json.load(f)["cases"]}
    if a.cmd == "verify":
        print(f"{len(paths)} registered K3-iso claims")
        return 0
    if not a.runs_dir:
        ap.error("--runs-dir is required")
    if a.cmd == "all":
        named = []
        for p in paths:
            with open(p) as f:
                named.append((os.path.splitext(os.path.basename(p))[0], json.load(f)))
        # round r29d: refuse a step that can only measure INCONCLUSIVE (k1_run.preflight)
        k1_run.preflight(named, trusted="--trusted-regress" in FLAGS,
                         unsourced_ok="--calib-unsourced-ok" in FLAGS, what="k3iso")
        for p in paths:
            check_one(p, a.runs_dir)
        return 0
    rows = []
    for p in paths:
        cid = os.path.splitext(os.path.basename(p))[0]
        d = os.path.join(a.runs_dir, cid)
        vj, rp = os.path.join(d, "verdict.json"), os.path.join(d, "k3isorun.json")
        doc = json.load(open(vj)) if os.path.exists(vj) else None
        rec = json.load(open(rp)) if os.path.exists(rp) else {}
        rows.append(row_of(cases[cid], doc, rec))
    res = report(rows)
    out = a.results_dir or a.runs_dir
    os.makedirs(out, exist_ok=True)
    k1_run._write_json(os.path.join(out, "results.json"), res)
    with open(os.path.join(out, "report.md"), "w") as f:
        f.write(render(res))
    acc = sum(e["accepted"] for e in res["classes"].values())
    print(f"written {out}: accepted {acc} of {res['n']} (per class in report.md)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
