#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo <manuelreyesbravo@gmail.com>
"""Isolation inverse bisect (round r29c; hard/r29/diseno-r29.md D, decided by Manu
2026-12-07): the K1e2 slice (d) cases whose fixed_by was CONFIRMED on night G (the K3-iso pool,
calib/k3iso_build.pool, night G's frozen results.json), bisected as the K1e2 inverse set is
(design-e2 7.3): the aligned 1024-commit block of the grid that contains F, the claim with
claimed.fixed_by removed, the same cap and bound moves, and the isolation default of 10 reps.
Reported apart from the 88 sql cases, never pooled.

  python3 calib/isoinv_build.py show
  python3 calib/isoinv_build.py register --reason TEXT
  python3 calib/isoinv_build.py campaign --out DIR [--name N]
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)
import e2_campaign as EC  # noqa: E402
import k3e2_build as KB  # noqa: E402
import k3iso_build as KI  # noqa: E402

OUT = os.path.join(HERE, "isoinv")
REPS = 10


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def plan(g) -> list:
    rows = []
    for bid, claim in KI.pool():
        f = claim["claimed"]["fixed_by"]
        t = g.idx(f)
        lo, hi = g.block_window(t, KB.W)
        rows.append({"id": "isoinv-" + f[:12], "base": bid, "F": f, "t": t,
                     "lo_idx": lo, "hi_idx": hi, "lo": g.at(lo), "hi": g.at(hi),
                     "claim": KB._no_fixed_by(json.loads(json.dumps(claim)))})
    return rows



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
    ap.add_argument("--name", default="isoinv")
    ap.add_argument("--only", default=None)   # one case id: night J smoke pilot (r29c)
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
        for c in [c for c in sel["cases"] if not a.only or c["id"] == a.only]:
            with open(os.path.join(ROOT, c["file"]), "rb") as f:
                data = f.read()
            if _sha(data) != c["claim_sha256"]:
                raise SystemExit(f"{c['id']}: claim file is not its registered sha256")
            cpath = os.path.join(os.path.abspath(a.out), "claims", c["id"] + ".json")
            files[cpath] = data
            jobs.append({"id": c["id"], "type": "bisect", "direction": "inverse",
                         "claim": cpath, "claim_sha256": c["claim_sha256"], "lo": c["lo"],
                         "hi": c["hi"], "cap": EC.INVERSE_CAP,
                         "bound_moves": EC.INVERSE_BOUND_MOVES, "reps": REPS,
                         "truth": {"F": c["F"], "t": c["t"], "lo_idx": c["lo_idx"],
                                   "hi_idx": c["hi_idx"], "base": c["base"]}})
        if not jobs:
            raise SystemExit(f"--only {a.only}: no such registered case")
        camp = {"schema": EC.CAMPAIGN_SCHEMA, "name": a.name, "flavor": "cassert",
                "registered_from": {"isoinv": _sha(raw), "count": len(jobs), "only": a.only},
                "grid": sel["grid"], "jobs": jobs,
                "cost_model": registered_cost_model()}
        return EC._write_campaign(a.out, camp, files, "isolation inverse jobs")
    from pg_claim_gate import grid as G
    with open(os.path.join(HERE, "k1e2", "selection.json")) as f:
        gg = json.load(f)["grid"]
    g = G.load_grid(gg["root"], gg["tip"])
    rows = plan(g)
    print(f"isoinv: {len(rows)} cases; window sizes "
          f"{sorted({r['hi_idx'] - r['lo_idx'] for r in rows})}")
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
        rel = os.path.join("calib", "isoinv", "cases", r["id"] + ".json")
        with open(os.path.join(ROOT, rel), "wb") as f:
            f.write(body)
        row = {k: v for k, v in r.items() if k != "claim"}
        row.update(file=rel, claim_sha256=_sha(body))
        cases.append(row)
    sel = {"schema": "pg_claim_gate/isoinv-selection/v1", "status": "REGISTERED",
           "rule": __doc__.split("\n\n")[0], "reps": REPS,
           "grid": {"root": gg["root"], "tip": gg["tip"], "sha256": gg["sha256"]},
           "cases": cases}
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
