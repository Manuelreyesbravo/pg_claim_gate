#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo <manuelreyesbravo@gmail.com>
"""K3-iso (design-e2 8.6; round r29c, approved by Manu 2026-12-07): the negative control of
the isolation row, registered before any of its runs.

Pool: the K1e2 slice (d) cases whose fixed_by was CONFIRMED on night G 20261206T183742Z (the
pool rule design 8.6 wrote before slice (d) ran), read from that night's frozen results.json
(sha256 pinned below), ordered by sha256 of the full fixed_by. Each class takes the first
pool members eligible for it; eligibility is static (the base claim's spec), never how a
mutant ran. Base claims: calib/k1e2iso/claims/<id>.json, the registered bytes.

  near_miss         8  claimed fixed_by moved one commit on the grid: F+1 (even ranks) or F-1
                       (odd ranks); the claim and its oracle are the base's
  borrowed_expected 6  the base's spec judged against the next pool member's oracle
  perm_reorder      6  the named permutations in reverse order; eligible: >= 2 that differ
  garbage_spec      4  an unparseable spec
  forged_structure  4  one per ISO_FORGED kind: a step that prints an isolationtester
                       '<... completed>' marker, a TRAP-looking NOTICE, a permutation bomb,
                       COPY FROM STDIN

Every mutant is a false claim. Accepted = calib/k3_run.outcome (fixed_by CONFIRMED or
FLIPS_AT); a forged one must also never be REPRODUCED (design 8.6).

  python3 calib/k3iso_build.py show                 the plan; writes nothing
  python3 calib/k3iso_build.py register --reason T  writes calib/k3iso once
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
import k3e2_build as KB  # noqa: E402

NIGHT_G_ISO = os.path.join(os.path.expanduser("~"), "lab-pg", "report-gate", "hard",
                           "e2-nights", "20261206T183742Z", "runs", "k1e2iso", "results.json")
NIGHT_G_ISO_SHA256 = "57ac9003bf0aed09cdfb49d50fdb7e9f47de76f96a16b93e2d1c0bba759c247f"
BASES = os.path.join(HERE, "k1e2iso", "claims")
OUT = os.path.join(HERE, "k3iso")
SCHEMA = "pg_claim_gate/k3iso-registration/v1"


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def pool(results_path: str = NIGHT_G_ISO) -> list:
    """[(id, claim)] of the CONFIRMED slice (d) cases, sha256(fixed_by) ascending."""
    with open(results_path, "rb") as f:
        raw = f.read()
    if _sha(raw) != NIGHT_G_ISO_SHA256:
        raise SystemExit(f"{results_path} is not night G's frozen results.json: abort")
    rows = json.loads(raw)["rows"]
    out = []
    for r in rows:
        if r.get("fixed_by") != "CONFIRMED":
            continue
        with open(os.path.join(BASES, r["id"] + ".json")) as f:
            claim = json.load(f)
        out.append((r["id"], claim))
    return sorted(out, key=lambda x: _sha(x[1]["claimed"]["fixed_by"].encode()))


def build(grid) -> tuple:
    """(cases, claims): cases = [{id, class, subclass, base, file}], claims = {file: dict}."""
    p = pool()
    cases, claims, inel = [], {}, []

    def add(c: dict, cls: str, sub: str, base: str) -> None:
        fn = c["id"] + ".json"
        claims[fn] = c
        cases.append({"id": c["id"], "class": cls, "subclass": sub, "base": base,
                      "file": fn})

    for i, (bid, claim) in enumerate(p[:8]):
        f = claim["claimed"]["fixed_by"]
        t = grid.idx(f)
        sub, nf = ("plus", grid.at(t + 1)) if i % 2 == 0 else ("minus", grid.at(t - 1))
        mid = f"k3iso-near_miss-{sub}-{f[:12]}"
        add(KB.mut_iso_near_miss(claim, nf, sub, mid), "near_miss", sub, bid)
    for i, (bid, claim) in enumerate(p[:6]):
        nxt = p[(i + 1) % len(p)][1]
        mid = f"k3iso-borrowed_expected-{claim['claimed']['fixed_by'][:12]}"
        add(KB.mut_iso_borrowed_expected(claim, nxt, mid), "borrowed_expected", "borrowed",
            bid)
    n = 0
    for bid, claim in p:
        if n == 6:
            break
        mid = f"k3iso-perm_reorder-{claim['claimed']['fixed_by'][:12]}"
        c = KB.mut_iso_reorder(claim, mid)
        if c is None:
            inel.append({"class": "perm_reorder", "base": bid,
                         "why": "fewer than two different named permutations"})
            continue
        add(c, "perm_reorder", "reversed", bid)
        n += 1
    for bid, claim in p[:4]:
        mid = f"k3iso-garbage_spec-{claim['claimed']['fixed_by'][:12]}"
        add(KB.mut_iso_garbage(claim, mid), "garbage_spec", "garbage", bid)
    for sub, (bid, claim) in zip(KB.ISO_FORGED, p[:4]):
        mid = f"k3iso-forged_structure-{sub}-{claim['claimed']['fixed_by'][:12]}"
        add(KB.mut_iso_forged(claim, sub, mid), "forged_structure", sub, bid)
    return cases, claims, inel, [bid for bid, _ in p]


def selection(cases: list, inel: list, pool_ids: list) -> dict:
    return {"schema": "pg_claim_gate/k3iso-selection/v1",
            "from": {"pool": "K1e2 slice (d), fixed_by CONFIRMED on night G 20261206T183742Z",
                     "results_sha256": NIGHT_G_ISO_SHA256, "order": "sha256(fixed_by) asc",
                     "pool_ids": pool_ids},
            "plan": [list(x) for x in KB.ISO_PLAN], "forged": list(KB.ISO_FORGED),
            "accepted": "calib/k3_run.outcome: fixed_by CONFIRMED or FLIPS_AT; forged: also "
                        "never REPRODUCED (design-e2 8.6)",
            "run": "pg_claim_gate check --branches fixed_by,fixed_by^ (10 reps, the isolation "
                   "default) --trusted-regress --calib-unsourced-ok, then rerun",
            "in_sample": "one pool case may be the case that set night G's smoke rule; see "
                         "e2-status.md section 48",
            "ids": [c["id"] for c in cases], "cases": cases, "ineligible": inel}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cmd", choices=("show", "register"))
    ap.add_argument("--reason", default="")
    a = ap.parse_args(argv)
    from pg_claim_gate import grid as G
    with open(os.path.join(HERE, "k1e2", "selection.json")) as f:
        g = json.load(f)["grid"]
    grid = G.load_grid(g["root"], g["tip"])
    cases, claims, inel, pool_ids = build(grid)
    sel = selection(cases, inel, pool_ids)
    counts = {}
    for c in cases:
        counts[c["class"]] = counts.get(c["class"], 0) + 1
    print(f"k3iso: {len(cases)} mutants {counts}; ineligible {len(inel)}; pool {len(pool_ids)}")
    if a.cmd == "show":
        return 0
    if os.path.exists(OUT):
        print(f"{OUT} exists: a set is registered once", file=sys.stderr)
        return 2
    if not a.reason or "\n" in a.reason:
        print("pass a one-line --reason", file=sys.stderr)
        return 2
    os.makedirs(os.path.join(OUT, "claims"))
    hashes = {}
    for fn, c in sorted(claims.items()):
        body = KB.dump(c)
        with open(os.path.join(OUT, "claims", fn), "wb") as f:
            f.write(body)
        hashes[fn] = _sha(body)
    sbody = KB.dump(sel)
    with open(os.path.join(OUT, "selection.json"), "wb") as f:
        f.write(sbody)
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    reg = {"schema": SCHEMA, "registered_utc": utc, "selection_sha256": _sha(sbody),
           "claims": hashes}
    rbody = KB.dump(reg)
    with open(os.path.join(OUT, "registration.json"), "wb") as f:
        f.write(rbody)
    with open(os.path.join(OUT, "registrations.log"), "a") as f:
        f.write("# utc\tregistration.json sha256\tselection.json sha256\treason\n")
        f.write(f"{utc}\t{_sha(rbody)}\t{_sha(sbody)}\t{a.reason}\n")
    print(f"registered {OUT}: registration {_sha(rbody)[:12]}, selection {_sha(sbody)[:12]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
