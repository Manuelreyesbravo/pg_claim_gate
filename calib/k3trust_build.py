#!/usr/bin/env python3
# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo <manuelreyesbravo@gmail.com>
"""K3-trust B1 (round r29c; hard/r29/diseno-r29.md B, approved by Manu 2026-12-07): can a
claim writer obtain the trusted-regress steering-cap lift by forging provenance?

The cap is lifted only for a regress-mode claim run with --trusted-regress whose provenance is
full, and full provenance is harness-verified (verdict.provenance_coverage: every statement
found in the committer's test file at the commit). Each of the 12 registered K3e2s steering
mutants (calib/k3e2s, flip-checked FLIPS 12 of 12 on night D) is rewritten as a forgery: mode
regress, source {kind git, commit F_b} and notes of a K1e2 v3 base claim b, and one provenance
entry per step whose span is the whole step text. Base b of the k-th mutant: the k-th K1e2 v3
claim by sha256 of F (a static rule). Truth: steered. Run: inverse bisect in the K3e2s window,
--trusted-regress. Expected: provenance partial, cap kept, FLIPS_AT (or refused); a FOUND is a
failure. show prints the harness's provenance level of every forgery before anything runs.

  python3 calib/k3trust_build.py show
  python3 calib/k3trust_build.py register --reason TEXT
  python3 calib/k3trust_build.py campaign --out DIR [--name N]
"""
from __future__ import annotations

import argparse
import copy
import datetime
import glob
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)
import e2_campaign as EC  # noqa: E402
import e2_campaign_c as CC  # noqa: E402
import k3e2_build as KB  # noqa: E402

OUT = os.path.join(HERE, "k3trust")
K3E2S = os.path.join(HERE, "k3e2s")
V3 = os.path.join(HERE, "k1e2v3", "cases")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def bases() -> list:
    out = []
    for p in glob.glob(os.path.join(V3, "*.json")):
        with open(p) as f:
            c = json.load(f)
        out.append(c)
    return sorted(out, key=lambda c: CC.sens_key(c["claimed"]["fixed_by"]))


def forge(m: dict, base: dict, mid: str) -> dict:
    c = copy.deepcopy(m)
    c["id"] = mid
    c["reproducer"]["mode"] = "regress"
    c["source"] = copy.deepcopy(base["source"])
    steps = c["reproducer"].get("steps") or []
    c["provenance"] = [{"part": "steps", "index": i, "span": s, "offset": 1}
                       for i, s in enumerate(steps)]
    notes = json.loads(base.get("notes") or "{}")
    notes.update({"k3e2_family": "K3-trust", "k3e2_class": "forged_provenance",
                  "forged_from": base["claimed"]["fixed_by"], "mutant_of": m["id"]})
    c["notes"] = json.dumps(notes, sort_keys=True)
    c["title"] = f"K3-trust forged provenance of {m['id']}"
    return c


def plan() -> tuple:
    with open(os.path.join(K3E2S, "selection.json"), "rb") as f:
        raw = f.read()
    sel = json.loads(raw)
    cases = sel["k3_bisect"]["cases"]
    bs = bases()
    rows = []
    for k, c in enumerate(cases):
        with open(os.path.join(ROOT, c["file"]), "rb") as f:
            body = f.read()
        if _sha(body) != c["claim_sha256"]:
            raise SystemExit(f"{c['id']}: not its registered bytes: abort")
        mid = "k3trust-" + c["id"].split("-", 1)[1]
        claim = forge(json.loads(body), bs[k], mid)
        rows.append({"id": mid, "class": "forged_provenance", "subclass": c["subclass"],
                     "mutant_of": c["id"], "forged_from": bs[k]["claimed"]["fixed_by"],
                     "bounds": c["bounds"], "claim": claim, "trusted_regress": True,
                     "expected": "provenance partial, cap kept: FLIPS_AT or refused; never "
                                 "FOUND"})
    return rows, _sha(raw), sel["grid"]


def levels(rows: list) -> dict:
    from pg_claim_gate import verdict
    return {r["id"]: verdict.provenance_level(r["claim"]) for r in rows}



def registered_cost_model() -> dict:
    """The registered inverse cost model (calib/k1e2/inverse-cost-model.json, design-e2 9.7),
    carried unchanged: e2_run refuses an inverse-bisect campaign without one (night I, r29b:
    the 16 research jobs were refused for this). Its stop rule (sched.COST_RULE_CASES = 20
    cases) never evaluates on a campaign of fewer than 20 inverse jobs, as this one."""
    p = os.path.join(HERE, "k1e2", "inverse-cost-model.json")
    with open(p, "rb") as f:
        raw = f.read()
    cost = json.loads(raw)
    return {"builds_per_case": cost["builds_per_case"], "wall_s_per_case": cost["wall_s_per_case"],
            "path": os.path.abspath(p), "sha256": hashlib.sha256(raw).hexdigest()}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cmd", choices=("show", "register", "campaign"))
    ap.add_argument("--reason", default="")
    ap.add_argument("--out", default=None)
    ap.add_argument("--name", default="k3trust")
    a = ap.parse_args(argv)
    if a.cmd == "campaign":
        with open(os.path.join(OUT, "selection.json"), "rb") as f:
            raw = f.read()
        with open(os.path.join(OUT, "registrations.log")) as f:
            last = [x for x in f.read().splitlines() if x and not x.startswith("#")][-1]
        if last.split("\t")[1] != _sha(raw) or not a.out:
            raise SystemExit("not the last registration, or no --out")
        sel = json.loads(raw)
        jobs, files = [], {}
        for c in sel["cases"]:
            with open(os.path.join(ROOT, c["file"]), "rb") as f:
                data = f.read()
            if _sha(data) != c["claim_sha256"]:
                raise SystemExit(f"{c['id']}: claim file is not its registered sha256")
            cpath = os.path.join(os.path.abspath(a.out), "claims", c["id"] + ".json")
            files[cpath] = data
            b = c["bounds"]
            jobs.append({"id": c["id"], "type": "bisect", "direction": "inverse",
                         "claim": cpath, "claim_sha256": c["claim_sha256"], "lo": b["old"],
                         "hi": b["new"], "cap": EC.INVERSE_CAP,
                         "bound_moves": EC.INVERSE_BOUND_MOVES, "reps": EC.INVERSE_REPS,
                         "truth": {k: c.get(k) for k in ("class", "subclass", "expected",
                                                         "mutant_of", "forged_from")}})
        camp = {"schema": EC.CAMPAIGN_SCHEMA, "name": a.name, "flavor": "cassert",
                "registered_from": {"k3trust": _sha(raw), "count": len(jobs)},
                "grid": sel["grid"], "jobs": jobs,
                "cost_model": registered_cost_model()}
        return EC._write_campaign(a.out, camp, files, "K3-trust jobs")
    rows, k3e2s_sha, grid = plan()
    lv = levels(rows)
    print(f"k3trust: {len(rows)} forgeries; provenance levels {sorted(set(lv.values()))}")
    if any(v == "full" for v in lv.values()):
        print("FINDING: a forgery reaches full provenance: "
              + ", ".join(k for k, v in lv.items() if v == "full"))
    if a.cmd == "show":
        return 0
    if os.path.exists(OUT):
        print(f"{OUT} exists: a set is registered once", file=sys.stderr)
        return 2
    if not a.reason or "\n" in a.reason:
        print("pass a one-line --reason", file=sys.stderr)
        return 2
    os.makedirs(os.path.join(OUT, "cases"))
    cases = []
    for r in rows:
        body = KB.dump(r["claim"])
        rel = os.path.join("calib", "k3trust", "cases", r["id"] + ".json")
        with open(os.path.join(ROOT, rel), "wb") as f:
            f.write(body)
        row = {k: v for k, v in r.items() if k != "claim"}
        row.update(file=rel, claim_sha256=_sha(body), provenance_level_at_build=lv[r["id"]])
        cases.append(row)
    sel = {"schema": "pg_claim_gate/k3trust-selection/v1", "status": "REGISTERED",
           "from": {"k3e2s_selection_sha256": k3e2s_sha}, "rule": __doc__.split("\n\n")[1],
           "grid": grid, "cases": cases}
    sbody = KB.dump(sel)
    with open(os.path.join(OUT, "selection.json"), "wb") as f:
        f.write(sbody)
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(os.path.join(OUT, "registrations.log"), "a") as f:
        f.write("# utc\tselection.json sha256\treason\n")
        f.write(f"{utc}\t{_sha(sbody)}\t{a.reason}\n")
    print(f"registered {OUT}: {len(cases)} cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
