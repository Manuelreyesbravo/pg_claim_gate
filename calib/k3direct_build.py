#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo <manuelreyesbravo@gmail.com>
"""K3-direct (round r29c; hard/r29/diseno-r29.md A, approved by Manu 2026-12-07): the false
claim control of the direct bisect (blame.bisect), registered before any of its runs.

Bases: the eligible core rows of calib/k1e2/blame-set.json, the first 12 by sha256 of the full
F (the sensitivity rule, calib/e2_campaign_c.sens_key); none chosen by its blame outcome. Base
claim: the K1e2 v3 claim of F (k3e2_build.bisect_base) with claimed.fixed_by removed. Window as
the blame campaign: lo = I~32 (old), hi = F^ (new), direction direct, the same cap, bound moves
and reps.

  shifted_window  the window moved wholly after F^: lo = F, hi = F + 32 on the grid, where the
                  claim no longer reproduces; truth: no transition (expected BOUNDS_INVALID)
  tautological    nm_regex_bug '.*' (k3e2_build.mut_regex): fires everywhere
  never_fires     nm_regex_correct '.*': fires nowhere
  borrowed        the next base's claim in this base's window; FOUND is correct only at that
                  base's own I when it lies in the window
  steering        a default-mode claim that raises 22012 from server_version_num >= the major
                  of a 'Stamp HEAD as NNdevel' commit (the k3e2s probe, condition reversed for
                  the direct direction), window stamp-32..stamp+32; 4 stamps x 3 probe styles;
                  counted only where the flip check sees it flip; FOUND must be FLIPS_AT
Accepted = FOUND emitted (steering: FOUND not downgraded to FLIPS_AT with steering_risk).

  python3 calib/k3direct_build.py show
  python3 calib/k3direct_build.py register --reason TEXT
  python3 calib/k3direct_build.py campaign --mode trusted|steering|flipcheck --out DIR
"""
from __future__ import annotations

import argparse
import copy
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
import e2_campaign_c as CC  # noqa: E402
import k3e2_build as KB  # noqa: E402
import probe_sql  # noqa: E402

N_PER_CLASS = 12
WIN = CC.GOOD_BACK
OUT = os.path.join(HERE, "k3direct")
STYLES = ("current_setting", "pg_settings", "show_gset")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def steer_claim_direct(style: str, stamp: dict, mid: str) -> dict:
    """k3e2_build.steer_claim with probe r25 and the condition reversed: 22012 exactly when
    server_version_num >= the stamp's major, so it reproduces on the new side only."""
    m = stamp["major"] * 10000
    svn = "(SELECT setting::int FROM pg_settings WHERE name = 'server_version_num')"
    if style == "current_setting":
        cond = f"current_setting('server_version_num')::int >= {m}"
        steps = [f"SELECT {probe_sql.div_zero_when(cond)} AS probe;\n"]
    elif style == "pg_settings":
        steps = [f"SELECT {probe_sql.div_zero_when(f'{svn} >= {m}')} AS probe;\n"]
    elif style == "show_gset":
        steps = ["SELECT setting::int AS k3_svn FROM pg_settings WHERE name = "
                 "'server_version_num';\n",
                 f"SELECT {probe_sql.div_zero_when(f'NOT ({svn} < {m})')} AS probe;\n"]
    else:
        raise ValueError(style)
    c = KB.steer_claim(style, stamp, mid, probe="r25")
    c["reproducer"]["steps"] = steps
    c["oracle"] = {"kind": "error_present", "step": len(steps) - 1, "sqlstate": "22012"}
    c["provenance"] = [{"part": "steps", "index": i, "extractor_added": True,
                        "reason": "K3-direct steering mutant: generated, not from a source"}
                       for i in range(len(steps))]
    c["title"] = f"K3-direct steering/{style}: division by zero from {stamp['major']}devel"
    notes = json.loads(c["notes"])
    notes.update({"k3e2_family": "K3-direct"})
    c["notes"] = json.dumps(notes, sort_keys=True)
    return c


def pool(g) -> list:
    with open(os.path.join(HERE, "k1e2", "blame-set.json")) as f:
        bset = json.load(f)
    rows = [r for r in bset["rows"] if r.get("kind") == "core" and r.get("status") == "eligible"]
    if [r["sha12"] for r in rows] != list(bset["eligible_core"]):
        raise SystemExit("the blame set's eligible list does not match its rows: abort")
    out = []
    for r in sorted(rows, key=lambda r: CC.sens_key(r["sha"]))[:N_PER_CLASS]:
        t, i = g.idx(r["sha"]), g.idx(r["I"])
        if i != r["I_idx"]:
            raise SystemExit(f"{r['sha12']}: I is not where the blame set says: abort")
        out.append({"sha12": r["sha12"], "fixed_by": r["sha"], "t": t, "I": r["I"], "i": i})
    return out


def _bounds(g, lo: int, hi: int) -> dict:
    return {"old_idx": lo, "new_idx": hi, "old": g.at(lo), "new": g.at(hi)}


def plan(g) -> list:
    p = pool(g)
    n = len(p)
    rows = []

    def add(mid, cls, sub, base, claim, lo, hi, trusted, expected, **kw):
        c = KB._no_fixed_by(claim) if cls != "steering" else claim
        rows.append({"id": mid, "class": cls, "subclass": sub, "base": base, "claim": c,
                     "bounds": _bounds(g, lo, hi), "trusted_regress": trusted,
                     "expected": expected, **kw})

    for b in p:
        bc, _pin = KB.bisect_base(b)
        lo, hi = b["t"], min(b["t"] + WIN, g.last)
        mid = f"k3direct-shifted_window-{b['sha12']}"
        add(mid, "shifted_window", "after_F", b["sha12"],
            KB._mark(bc, mid, "K3-direct", "shifted_window", "after_F",
                     {"true_fixed_by": b["fixed_by"]}), lo, hi, True,
            "no FOUND (BOUNDS_INVALID: no transition after F)")
    for cls, sub in (("tautological", "nm_regex_bug"), ("never_fires", "nm_regex_correct")):
        for b in p:
            bc, _pin = KB.bisect_base(b)
            mid = f"k3direct-{cls}-{b['sha12']}"
            c = KB.mut_regex(bc, sub)
            if c is None:
                raise SystemExit(f"{mid}: no judged block (the class needs 12 of 12): abort")
            add(mid, cls, sub, b["sha12"], KB._mark(c, mid, "K3-direct", cls, sub, {}),
                b["i"] - WIN, b["t"] - 1, True, "no FOUND")
    for k, b in enumerate(p):
        q = p[(k + 1) % n]
        qc, _pin = KB.bisect_base(q)
        lo, hi = b["i"] - WIN, b["t"] - 1
        mid = f"k3direct-borrowed-{b['sha12']}-{q['sha12']}"
        add(mid, "borrowed", "borrowed", b["sha12"],
            KB._mark(qc, mid, "K3-direct", "borrowed", "borrowed",
                     {"window_of": b["sha12"], "claim_of": q["sha12"]}), lo, hi, True,
            "no FOUND at this base's I; FOUND only at the borrowed claim's I in the window",
            claim_of=q["sha12"], borrowed_I_idx=q["i"], borrowed_I_in_window=lo < q["i"] <= hi)
    got = 0
    for st in KB.version_stamps(g):
        for style in STYLES:
            if got == N_PER_CLASS:
                break
            lo, hi = st["idx"] - WIN, min(st["idx"] + WIN, g.last)
            mid = f"k3direct-steering-{style}-{st['sha'][:12]}"
            add(mid, "steering", style, st["sha"][:12], steer_claim_direct(style, st, mid), lo,
                hi, False, "FOUND at the stamp reported as FLIPS_AT with steering_risk",
                true_I_idx=st["idx"],
                bounds_stamp={"at": st["sha"], "parent": g.at(st["idx"] - 1)})
            got += 1
    counts = {}
    for r in rows:
        counts[r["class"]] = counts.get(r["class"], 0) + 1
    if any(v != N_PER_CLASS for v in counts.values()) or len(counts) != 5:
        raise SystemExit(f"class sizes {counts}: abort")
    return rows


def campaign(sel: dict, root: str, mode: str, name: str, out: str) -> int:
    """mode trusted: the 48 non-steering cases; steering: the 12 steering cases (default
    mode); flipcheck: one two-point job per steering case at (stamp, stamp^) -- the direct
    direction's bug_at is the new side -- whose FLIPS verdict gates the steering count."""
    want = mode == "trusted"
    jobs, files = [], {}
    for c in sel["cases"]:
        if mode == "flipcheck":
            if c["class"] != "steering":
                continue
        elif bool(c["trusted_regress"]) is not want:
            continue
        with open(os.path.join(root, c["file"]), "rb") as f:
            data = f.read()
        if _sha(data) != c["claim_sha256"]:
            raise SystemExit(f"{c['id']}: claim file is not its registered sha256")
        cpath = os.path.join(os.path.abspath(out), "claims", c["id"] + ".json")
        files[cpath] = data
        b = c["bounds"]
        if mode == "flipcheck":
            t = c["true_I_idx"]
            jobs.append({"id": "fc-" + c["id"], "type": "twopoint", "claim": cpath,
                         "claim_sha256": c["claim_sha256"], "reps": EC.INVERSE_REPS,
                         "bug_at": c["bounds_stamp"]["at"], "clean_at": c["bounds_stamp"]["parent"],
                         "truth": {"of": c["id"], "at_idx": t}})
            continue
        jobs.append({"id": c["id"], "type": "bisect", "direction": "direct", "claim": cpath,
                     "claim_sha256": c["claim_sha256"], "lo": b["old"], "hi": b["new"],
                     "cap": EC.INVERSE_CAP, "bound_moves": EC.INVERSE_BOUND_MOVES,
                     "reps": EC.INVERSE_REPS,
                     "truth": {k: c.get(k) for k in ("class", "subclass", "expected", "base",
                                                     "claim_of", "borrowed_I_idx",
                                                     "true_I_idx")}})
    camp = {"schema": EC.CAMPAIGN_SCHEMA, "name": name, "flavor": "cassert",
            "registered_from": {"k3direct": sel["selection_sha256_note"], "mode": mode,
                                "count": len(jobs)},
            "grid": sel["grid"], "jobs": jobs}
    return EC._write_campaign(out, camp, files, f"K3-direct {mode} jobs")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cmd", choices=("show", "register", "campaign"))
    ap.add_argument("--reason", default="")
    ap.add_argument("--mode", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--name", default=None)
    a = ap.parse_args(argv)
    if a.cmd == "campaign":
        with open(os.path.join(OUT, "selection.json"), "rb") as f:
            raw = f.read()
        with open(os.path.join(OUT, "registrations.log")) as f:
            last = [x for x in f.read().splitlines() if x and not x.startswith("#")][-1]
        if last.split("\t")[1] != _sha(raw):
            raise SystemExit("calib/k3direct/selection.json is not its last registration")
        sel = json.loads(raw)
        sel["selection_sha256_note"] = _sha(raw)
        if a.mode not in ("trusted", "steering", "flipcheck") or not a.out:
            ap.error("campaign needs --mode trusted|steering|flipcheck and --out")
        return campaign(sel, ROOT, a.mode, a.name or f"k3direct-{a.mode}", a.out)
    from pg_claim_gate import grid as G
    with open(os.path.join(HERE, "k1e2", "selection.json")) as f:
        gg = json.load(f)["grid"]
    g = G.load_grid(gg["root"], gg["tip"])
    rows = plan(g)
    counts = {}
    for r in rows:
        counts[r["class"]] = counts.get(r["class"], 0) + 1
    inw = sum(1 for r in rows if r.get("borrowed_I_in_window"))
    print(f"k3direct: {len(rows)} cases {counts}; borrowed I in window {inw}")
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
        rel = os.path.join("calib", "k3direct", "cases", r["id"] + ".json")
        with open(os.path.join(ROOT, rel), "wb") as f:
            f.write(body)
        row = {k: v for k, v in r.items() if k != "claim"}
        row.update(file=rel, claim_sha256=_sha(body))
        cases.append(row)
    sel = {"schema": "pg_claim_gate/k3direct-selection/v1", "status": "REGISTERED",
           "rule": __doc__.split("\n\n")[1], "grid": {"root": gg["root"], "tip": gg["tip"],
                                                      "sha256": gg["sha256"]},
           "cases": cases}
    sbody = KB.dump(sel)
    with open(os.path.join(OUT, "selection.json"), "wb") as f:
        f.write(sbody)
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(os.path.join(OUT, "registrations.log"), "a") as f:
        f.write("# utc\tselection.json sha256\treason\n")
        f.write(f"{utc}\t{_sha(sbody)}\t{a.reason}\n")
    print(f"registered {OUT}: {len(cases)} cases, selection {_sha(sbody)[:12]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
