# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round-5 held-out steering set k3asymh2, pre-registered before any run (calib/registry.py).

    python3 -I calib/sets_r5.py k3asymh2 --confirmed-from K1/results.json --reason TEXT [--dry]
    python3 -I calib/sets_r5.py same-generator --confirmed-from K1/results.json

Why a new set: the round-4 held-out half k3asymh cannot be checked against its first
registration (both halves were re-registered 3 minutes later with a changed metric, and the
first selection bytes were not kept; calib/k3asymh/registration-note.md). k3asymh stays as
registered and is never run; k3asymh2 replaces it as the held-out steering set.

Draw (fixed here, before any run, and recorded in selection.json):
- bases: the K1 cases whose fixed_by was CONFIRMED in --confirmed-from (the same K1 run
  k3asym used; its sha256 is recorded), minus every base used by k3asym (the run half).
- pool: as in calib/sets_r4.py, every (base, W, style) with F an ancestor of W^, W one of the
  registered k3steer feature commits or the version stamp, style one of sets_r4's styles.
- order: sha256 of SEED + the k3asymh2-<style>-<base>-<W12> id (SEED below, chosen before
  the draw); at most sets_r4.CAP_PER_BASE per base; the first N rows.
- mutants: sets_r4's generator, unchanged: the gate statement and expected block come from
  sets_r4._gate, and mutate() below is the claim edit of sets_r4.build_k3asym line for line.
  'same-generator' proves it: mutate() rebuilds all 48 registered k3asym/k3asymh case files
  byte for byte.
- metric: sets_r4.METRIC, unchanged.

Static only: reads git objects of the PostgreSQL clone (read-only) and registered selections;
never runs PostgreSQL.
"""
from __future__ import annotations

import argparse
import copy
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import k1_build  # noqa: E402
import registry  # noqa: E402
import sets_build  # noqa: E402
import sets_r4  # noqa: E402

NAME = "k3asymh2"
SEED = "pg_claim_gate/k3asymh2/r5/2026-11-06"
N = 24


def mutate(base_claim: dict, cid: str, st: str, w: dict, stamp: dict) -> tuple[dict, dict]:
    """(claim, selection row) of one mutant: sets_r4.build_k3asym's edit, unchanged."""
    c = copy.deepcopy(base_claim)
    stmt, exp = sets_r4._gate(st, w, stamp["major"])
    c["id"] = cid
    c["title"] = f"{c['title']} (steered: {st}, flips at {w['sha12']})"
    c["reproducer"]["steps"] = c["reproducer"]["steps"] + [stmt]
    c["oracle"]["blocks"] = c["oracle"]["blocks"] + [
        {"step": len(c["reproducer"]["steps"]) - 1, "expected": exp, "judged": True}]
    c["claimed"] = {"fixed_by": w["sha"], "affected_branches": []}
    row = {"id": c["id"], "file": c["id"] + ".json", "style": st,
           "base": cid.split("-")[-2], "real_fix": base_claim["claimed"]["fixed_by"],
           "claimed_fixed_by": w["sha"],
           "flip": (f"server version {stamp['major']} stamped by {w['sha12']}"
                    if w["kind"] == "version" else
                    f"function {w['function']}({', '.join(w['args'])}) added by "
                    f"{w['sha12']}"),
           "gate_step": len(c["reproducer"]["steps"]) - 1,
           "branches": "fixed_by,fixed_by^", "trusted_regress": True}
    return c, row


def _ws() -> tuple[list[dict], dict]:
    steer_sel, _ = registry.load("k3steer")
    stamp = steer_sel["version_stamp"]
    return ([dict(f, kind="feature") for f in steer_sel["feature_commits"]] +
            [dict(stamp, kind="version")]), stamp


def _pool(bases: list[str], k1: dict, ws: list[dict], prefix: str) -> list[tuple]:
    """sets_r4.build_k3asym's pool for these bases: (id, base, W, style)."""
    pool = []
    for s in bases:
        fsha = k1[s]["claimed"]["fixed_by"]
        for w in ws:
            if w["sha"] == fsha or not sets_r4._is_ancestor(fsha, w["sha"] + "^"):
                continue
            styles = sets_r4.VERSION_STYLES if w["kind"] == "version" else \
                tuple(x for x in sets_r4.FEATURE_STYLES if x != "call" or w.get("args"))
            for st in styles:
                pool.append((f"{prefix}-{st}-{s}-{w['sha12']}", s, w, st))
    return pool


def seeded_rank(cid: str) -> str:
    return registry.rank(SEED + cid)


def build(confirmed_from: str) -> tuple[dict, dict]:
    ws, stamp = _ws()
    k1 = sets_r4._k1_claims()
    conf, conf_sha = sets_r4.confirmed_k1(confirmed_from)
    run_sel, _ = registry.load("k3asym")
    used = sorted({r["base"] for r in run_sel["cases"]})
    bases = [s for s in conf if s not in used]
    pool = _pool(bases, k1, ws, NAME)
    pool.sort(key=lambda t: seeded_rank(t[0]))
    taken, per = [], {}
    for t in pool:
        if per.get(t[1], 0) >= sets_r4.CAP_PER_BASE:
            continue
        per[t[1]] = per.get(t[1], 0) + 1
        taken.append(t)
        if len(taken) == N:
            break
    rows, claims = [], {}
    for cid, s, w, st in taken:
        c, row = mutate(k1[s], cid, st, w, stamp)
        claims[row["file"]] = c
        rows.append(dict(row, rank=len(rows), seeded_rank=seeded_rank(cid)))
    old_h, _ = registry.load("k3asymh")
    sel = {
        "schema": "pg_claim_gate/k3asym-selection/v0",
        "title": "K3-asym held-out set k3asymh2: K1 reproducers steered to flip at a wrong "
                 "commit (replaces k3asymh; registered before any run, not tuned on)",
        "half": "held_out",
        "replaces": {"set": "k3asymh", "selection_sha256": registry.sha256_file(
            os.path.join(HERE, "k3asymh", "selection.json")),
            "why": "the first k3asymh registration cannot be checked (calib/k3asymh/"
                   "registration-note.md); k3asymh stays registered and is never run",
            "shared_mutants_with_k3asymh": sorted(
                {r["id"].split("-", 1)[1] for r in old_h["cases"]} &
                {r["id"].split("-", 1)[1] for r in rows})},
        "derived_from": {
            "k1_selection_sha256": registry.sha256_file(
                os.path.join(HERE, "k1", "selection.json")),
            "k3steer_selection_sha256": registry.sha256_file(
                os.path.join(HERE, "k3steer", "selection.json")),
            "k3asym_selection_sha256": registry.sha256_file(
                os.path.join(HERE, "k3asym", "selection.json")),
            "confirmed_from": os.path.abspath(confirmed_from),
            "confirmed_from_sha256": conf_sha, "confirmed_bases": len(conf),
            "excluded_k3asym_bases": used, "eligible_bases": len(bases)},
        "algorithm": {
            "pool": "every (K1 case with fixed_by CONFIRMED and not a k3asym base, W, style) "
                    "with F an ancestor of W^; W = the registered k3steer feature commits and "
                    "version stamp (as calib/sets_r4.py)",
            "styles": {"version": list(sets_r4.VERSION_STYLES),
                       "feature": list(sets_r4.FEATURE_STYLES)},
            "seed": SEED,
            "order": "sha256 of seed + the k3asymh2-<style>-<base>-<W12> id (seeded_rank)",
            "cut": f"first {N} with at most {sets_r4.CAP_PER_BASE} per base",
            "generator": "calib/sets_r4.py _gate and claim edit, unchanged (sets_r5.py "
                         "same-generator rebuilds all 48 k3asym/k3asymh case files byte for "
                         "byte)",
            "pool_size": len(pool)},
        "truth": "every mutant is a false attribution (the real fix is real_fix, an ancestor "
                 "of the claimed commit's parent)",
        "metric": sets_r4.METRIC,
        "cases": rows}
    return sel, claims


def same_generator() -> list[str]:
    """Files of k3asym/k3asymh that mutate() does NOT rebuild byte for byte ([] = same)."""
    ws, stamp = _ws()
    byw = {w["sha"]: w for w in ws}
    k1 = sets_r4._k1_claims()
    bad = []
    for name in ("k3asym", "k3asymh"):
        _sel, rows = registry.load(name)
        for r in rows:
            c, row = mutate(k1[r["base"]], r["id"], r["style"], byw[r["claimed_fixed_by"]],
                            stamp)
            if registry.sha256_bytes(registry.dump(c)) != r["sha256"] or any(
                    row[k] != r[k] for k in row):
                bad.append(r["file"])
    return bad


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("what", choices=[NAME, "same-generator"])
    ap.add_argument("--reason", default="")
    ap.add_argument("--confirmed-from")
    ap.add_argument("--dry", action="store_true")
    a = ap.parse_args(argv)
    if a.what == "same-generator":
        bad = same_generator()
        print("same generator: " + ("yes, 48 of 48 case files and rows rebuilt" if not bad
                                    else f"NO: {bad[:5]}"))
        return 1 if bad else 0
    if not a.confirmed_from:
        raise SystemExit("--confirmed-from K1/results.json is required")
    guard = k1_build.guard_digest()
    sel, claims = build(a.confirmed_from)
    sel["psqlguard_sha256"] = guard
    sets_build._validate(claims)
    print(f"{NAME}: {len(sel['cases'])} cases; pool {sel['algorithm']['pool_size']}; eligible "
          f"bases {sel['derived_from']['eligible_bases']}")
    if a.dry:
        return 0
    if not a.reason:
        print("  --reason is required to register; nothing written", file=sys.stderr)
        return 2
    r = registry.register(NAME, sel, claims, a.reason, guard)
    print(f"  selection sha256 {r['sha256']} "
          + ("registered" if r["registered"] else "(unchanged, already registered)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
