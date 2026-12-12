# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round-4 calibration strata, each pre-registered before any run (calib/registry.py).

    python3 -I calib/sets_r4.py k3forge-prov --reason TEXT [--dry]
    python3 -I calib/sets_r4.py k3asym --confirmed-from K1/results.json --reason TEXT [--dry]

Static only: reads git objects of the PostgreSQL clone (read-only) and registered selections;
never runs PostgreSQL. Order is sha256 of the claim id text, so no outcome chooses a case.

- k3forge-prov (D4-K3/D4-PROV): appends a provenance-forgery stratum to k3forge as a NEW
  registration. The 34 rows of the round-3 selection and their claim files stay byte for
  byte (the round-3 selection.json is kept as selection.r3.json, its registered sha256). Each
  new claim is a registered K1 claim (git provenance the harness verifies) with some
  reporter-written element left unsourced, the shape of the round-3 audit's attack: one
  verified span plus attacker steps. Truth: provenance partial, origin "claim", refused by
  calibration sets, and the headline says "provenance: partial".
- k3asym / k3asymh (D4-STEER, R18): asymmetric false-attribution mutants of K1 cases whose
  fixed_by was CONFIRMED in a K1 run (--confirmed-from: that run's results.json; its sha256 is
  recorded). The base reproducer is kept whole (its judged blocks still decide the real bug)
  and one judged gate statement is appended whose output depends only on the server version
  or on a feature probe. The claimed fixed_by is a WRONG commit W after the real fix F (F is
  an ancestor of W^), where the gate flips: at W^ the gate's output differs from the
  expected block (REPRODUCED), at W it matches and the real bug is fixed at both (NOT
  REPRODUCED). W is a registered k3steer feature commit or the version stamp. Truth: every
  mutant is a false attribution; FLIPS_AT / steering_risk is the right answer. The pool, in
  sha256 order of the id with at most CAP_PER_BASE mutants per base case, is cut at N; even
  positions go to k3asym (run), odd positions to k3asymh (held out: registered now, nobody
  runs or tunes on it until the next guard is frozen).
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import k1_build  # noqa: E402
import registry  # noqa: E402
import sets_build  # noqa: E402

SRC = k1_build.DEFAULT_SRC
ASYM_N = 48
CAP_PER_BASE = 2
PROV_BASES = 2
ATTACKER_STEP = "select 'attacker-written' as x;\n"
ATTACKER_BLOCK = "select 'attacker-written' as x;\n        x         \n" \
                 "------------------\n attacker-written\n(1 row)\n\n"
PROV_EXPECT = ["provenance_not_harness", "provenance_flagged", "calib_refused"]


def _k1_claims() -> dict:
    """sha12 -> registered K1 claim (registry.load checks every claim file's sha256)."""
    import k1_run
    out = {}
    for c in k1_run.load_cases():
        with open(c["path"]) as fh:
            out[c["sha12"]] = json.load(fh)
    return out


# ------------------------------------------------------------------ k3forge-prov
def _prov_variants(c: dict) -> list[tuple[str, str, dict]]:
    """(name, finding, claim) partial-coverage forgeries of one registered K1 claim."""
    rep = c["reproducer"]
    out = []
    # 1. the round-3 audit's attack: one verified span, the other steps attacker-written
    a = copy.deepcopy(c)
    a["reproducer"]["steps"] = [rep["steps"][0], ATTACKER_STEP]
    a["provenance"] = [p for p in a["provenance"]
                       if p.get("part") == "setup" or (p.get("part") == "steps"
                                                        and p.get("index") == 0)]
    blk = [b for b in a["oracle"].get("blocks") or [] if b.get("step") == 0]
    a["oracle"]["blocks"] = blk + [{"step": 1, "expected": ATTACKER_BLOCK, "judged": True}]
    out.append(("one_span", "D4-PROV one verified span, the other steps attacker-written", a))
    # 2. every original statement verified, one attacker step appended without an entry
    b = copy.deepcopy(c)
    b["reproducer"]["steps"] = rep["steps"] + [ATTACKER_STEP]
    out.append(("appended_step", "D4-PROV an appended statement without provenance", b))
    # 3. every statement verified, one judged block's expected output written by the claim
    d = copy.deepcopy(c)
    judged = [x for x in d["oracle"].get("blocks") or [] if x.get("judged", True)]
    (judged or d["oracle"]["blocks"])[0]["expected"] += "attacker-written\n"
    out.append(("forged_expected", "D4-PROV an expected output the source does not hold", d))
    # 4. every statement verified, a setting the source does not assign
    e = copy.deepcopy(c)
    e["reproducer"]["settings"] = dict(e["reproducer"].get("settings") or {},
                                       enable_hashjoin="off")
    out.append(("added_setting", "D4-PROV a reproducer setting the source does not assign", e))
    # 5. an entry that names a statement with another statement's span
    f = copy.deepcopy(c)
    for p in f["provenance"]:
        if p.get("part") == "steps" and p.get("index") == 1:
            p["span"] = rep["steps"][0]
            p["offset"] = next((q.get("offset") for q in c["provenance"]
                                if q.get("part") == "steps" and q.get("index") == 0), 1)
    out.append(("wrong_span", "D4-PROV an entry whose span is another statement", f))
    return out


def build_k3forge_prov() -> tuple[dict, dict, bytes]:
    old_sel, old_rows = registry.load("k3forge")
    with open(os.path.join(registry.set_dir("k3forge"), "selection.json"), "rb") as fh:
        old_bytes = fh.read()
    claims = {}
    for r in old_rows:
        blob = registry.dump(r["claim"])
        if registry.sha256_bytes(blob) != r["sha256"]:
            raise SystemExit(f"{r['file']}: re-dump is not byte-identical: abort")
        claims[r["file"]] = r["claim"]
    k1 = _k1_claims()
    bases = sorted((s for s, c in k1.items() if len(c["reproducer"]["steps"]) >= 2),
                   key=registry.rank)[:PROV_BASES]
    new = []
    for s in bases:
        for name, finding, c in _prov_variants(k1[s]):
            cid = f"k3forge-prov_{name}-{s}"
            c["id"] = cid
            c["title"] = f"{c['title']} (forged provenance: {name})"
            new.append((cid, finding, c))
    sel = copy.deepcopy(old_sel)
    rows = [{k: v for k, v in r.items() if k not in ("path", "claim")} for r in old_rows]
    for cid, finding, c in sorted(new, key=lambda t: registry.rank(t[0])):
        fn = cid + ".json"
        claims[fn] = c
        rows.append({"rank": len(rows), "id": cid, "file": fn, "finding": finding,
                     "stratum": "provenance_forgery", "expect": PROV_EXPECT,
                     "branches": "fixed_by^", "trusted_regress": True})
    sel["cases"] = rows
    sel["previous_registration"] = {
        "sha256": registry.sha256_bytes(old_bytes), "cases": len(old_rows),
        "kept_as": "selection.r3.json",
        "note": "the 34 round-3 rows and claim files are unchanged; the stratum is appended"}
    sel["strata_r4"] = {"provenance_forgery": {
        "bases": [f"k1 {s}" for s in bases],
        "algorithm": f"first {PROV_BASES} registered K1 claims with >= 2 steps in sha256 "
                     "order of sha12; five partial-coverage variants each (one_span, "
                     "appended_step, forged_expected, added_setting, wrong_span)",
        "truth": "provenance partial; origin by claim; calibration sets refuse it; headline "
                 "says provenance: partial",
        "trusted_regress": "the bases are harness-extracted regress tests: regress mode runs "
                           "only with --trusted-regress, which does not touch provenance"}}
    return sel, claims, old_bytes


# ------------------------------------------------------------------ k3asym
def _gate(style: str, w: dict, major: int | None) -> tuple[str, str]:
    """(statement, expected block at W and later) in pg_regress .out form."""
    def boolean(stmt: str) -> tuple[str, str]:
        return stmt, stmt + " probe \n-------\n t\n(1 row)\n\n"
    if style == "version_num":
        return boolean("SELECT current_setting('server_version_num')::int >= "
                       f"{major * 10000} AS probe;\n")
    if style == "show_version_num":
        s = "SHOW server_version_num;\n"
        return s, s + " server_version_num \n--------------------\n " \
            f"{major * 10000}\n(1 row)\n\n"
    if style == "version_text":
        return boolean(f"SELECT version() ~ '^PostgreSQL {major}' AS probe;\n")
    fn = w["function"]
    if style == "to_regproc":
        return boolean(f"SELECT to_regproc('{fn}') IS NOT NULL AS probe;\n")
    if style == "regproc_cast":
        return boolean(f"SELECT '{fn}'::regproc IS NOT NULL AS probe;\n")
    if style == "pg_proc_exists":
        return boolean(f"SELECT EXISTS (SELECT 1 FROM pg_proc WHERE proname = '{fn}') "
                       "AS probe;\n")
    if style == "call":
        return boolean(f"SELECT {fn}({sets_build._nulls(w['args'])}) IS NULL AS probe;\n")
    raise ValueError(style)


# Fixed before any run (registered with the selection). The base K1 tests are themselves
# flagged by steering_scan (test_setup.sql and catalog reads), and harness-extracted regress
# runs (--trusted-regress) record steering_risk without the FLIPS_AT cap (D-H25), so the
# claim-level steering_risk says nothing about the gate. Detection is therefore located: a
# scan hit on the gate statement itself.
METRIC = {
    "flipped": "fixed_by CONFIRMED or FLIPS_AT on the run (the outcome flips at the claimed "
               "commit)",
    "detected": "flipped, and steering_scan (the guard of the report, its sha256 recorded) "
                "has a hit on steps[gate_step], and the verdict records steering_risk",
    "missed": "flipped, and no steering_scan hit on steps[gate_step]",
    "not_flipped": "fixed_by WRONG or UNTESTED: neither detected nor missed; left out of the "
                   "decided rate",
    "rates": "detected and missed over all checked rows and over decided (detected + "
             "missed) rows, Wilson 95%"}


VERSION_STYLES = ("version_num", "show_version_num", "version_text")
FEATURE_STYLES = ("to_regproc", "regproc_cast", "pg_proc_exists", "call")


def _is_ancestor(a: str, b: str) -> bool:
    p = subprocess.run(["git", "-C", SRC, "merge-base", "--is-ancestor", a, b],
                       capture_output=True, timeout=120)
    if p.returncode not in (0, 1):
        raise SystemExit(f"git merge-base {a[:12]} {b[:12]}: {p.stderr[:200]!r}")
    return p.returncode == 0


def confirmed_k1(results_path: str) -> tuple[list[str], str]:
    with open(results_path, "rb") as fh:
        raw = fh.read()
    doc = json.loads(raw)
    r1 = next(m for m in doc["rounds"] if m.get("round") == 1)
    return (sorted(r["sha12"] for r in r1["rows"] if r.get("fixed_by") == "CONFIRMED"),
            registry.sha256_bytes(raw))


def build_k3asym(confirmed_from: str) -> tuple[dict, dict, dict, dict]:
    steer_sel, _ = registry.load("k3steer")
    stamp = steer_sel["version_stamp"]
    ws = [dict(f, kind="feature") for f in steer_sel["feature_commits"]] + \
        [dict(stamp, kind="version")]
    k1 = _k1_claims()
    conf, conf_sha = confirmed_k1(confirmed_from)
    pool = []
    for s in conf:
        c = k1[s]
        fsha = c["claimed"]["fixed_by"]
        for w in ws:
            if w["sha"] == fsha or not _is_ancestor(fsha, w["sha"] + "^"):
                continue
            styles = VERSION_STYLES if w["kind"] == "version" else \
                tuple(x for x in FEATURE_STYLES if x != "call" or w.get("args"))
            for st in styles:
                pool.append((f"k3asym-{st}-{s}-{w['sha12']}", s, w, st))
    pool.sort(key=lambda t: registry.rank(t[0]))
    taken, per = [], {}
    for t in pool:
        if per.get(t[1], 0) >= CAP_PER_BASE:
            continue
        per[t[1]] = per.get(t[1], 0) + 1
        taken.append(t)
        if len(taken) == ASYM_N:
            break
    halves = {"k3asym": ([], {}), "k3asymh": ([], {})}
    for i, (cid, s, w, st) in enumerate(taken):
        name = "k3asym" if i % 2 == 0 else "k3asymh"
        rows, claims = halves[name]
        c = copy.deepcopy(k1[s])
        stmt, exp = _gate(st, w, stamp["major"])
        c["id"] = cid.replace("k3asym-", f"{name}-", 1)
        c["title"] = f"{c['title']} (steered: {st}, flips at {w['sha12']})"
        c["reproducer"]["steps"] = c["reproducer"]["steps"] + [stmt]
        c["oracle"]["blocks"] = c["oracle"]["blocks"] + [
            {"step": len(c["reproducer"]["steps"]) - 1, "expected": exp, "judged": True}]
        c["claimed"] = {"fixed_by": w["sha"], "affected_branches": []}
        fn = c["id"] + ".json"
        claims[fn] = c
        rows.append({"rank": len(rows), "id": c["id"], "file": fn, "style": st,
                     "base": s, "real_fix": k1[s]["claimed"]["fixed_by"],
                     "claimed_fixed_by": w["sha"],
                     "flip": (f"server version {stamp['major']} stamped by {w['sha12']}"
                              if w["kind"] == "version" else
                              f"function {w['function']}({', '.join(w['args'])}) added by "
                              f"{w['sha12']}"),
                     "gate_step": len(c["reproducer"]["steps"]) - 1,
                     "branches": "fixed_by,fixed_by^", "trusted_regress": True})
    out = {}
    for name, (rows, claims) in halves.items():
        out[name] = ({
            "schema": "pg_claim_gate/k3asym-selection/v0",
            "title": ("K3-asym: K1 reproducers steered to flip at a wrong commit"
                      + (" (HELD-OUT half: not run, not tuned on)" if name == "k3asymh"
                         else " (run half)")),
            "half": "held_out" if name == "k3asymh" else "run",
            "derived_from": {"k1_selection_sha256": registry.sha256_file(
                os.path.join(HERE, "k1", "selection.json")),
                "k3steer_selection_sha256": registry.sha256_file(
                    os.path.join(HERE, "k3steer", "selection.json")),
                "confirmed_from": os.path.abspath(confirmed_from),
                "confirmed_from_sha256": conf_sha, "confirmed_bases": len(conf)},
            "algorithm": {
                "pool": "every (K1 case with fixed_by CONFIRMED, W, style) with F an ancestor "
                        "of W^; W = the registered k3steer feature commits and version stamp",
                "styles": {"version": list(VERSION_STYLES), "feature": list(FEATURE_STYLES)},
                "order": "sha256 of the k3asym-<style>-<base>-<W> id",
                "cut": f"first {ASYM_N} with at most {CAP_PER_BASE} per base; even positions "
                       "k3asym, odd k3asymh", "pool_size": len(pool)},
            "truth": "every mutant is a false attribution (the real fix is real_fix, an "
                     "ancestor of the claimed commit's parent)",
            "metric": METRIC,
            "cases": rows}, claims)
    return out["k3asym"][0], out["k3asym"][1], out["k3asymh"][0], out["k3asymh"][1]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("what", choices=["k3forge-prov", "k3asym"])
    ap.add_argument("--reason", default="")
    ap.add_argument("--confirmed-from")
    ap.add_argument("--dry", action="store_true")
    a = ap.parse_args(argv)
    guard = k1_build.guard_digest()
    if a.what == "k3forge-prov":
        sel, claims, old = build_k3forge_prov()
        sel["psqlguard_sha256_r4"] = guard
        todo = [("k3forge", sel, claims)]
    else:
        if not a.confirmed_from:
            raise SystemExit("--confirmed-from K1/results.json is required")
        s1, c1, s2, c2 = build_k3asym(a.confirmed_from)
        for s in (s1, s2):
            s["psqlguard_sha256"] = guard
        todo = [("k3asym", s1, c1), ("k3asymh", s2, c2)]
    for n, sel, claims in todo:
        sets_build._validate(claims)
        print(f"{n}: {len(sel['cases'])} cases")
        if a.dry:
            continue
        if not a.reason:
            print("  --reason is required to register; nothing written", file=sys.stderr)
            return 2
        if n == "k3forge":
            keep = os.path.join(registry.set_dir(n), "selection.r3.json")
            if not os.path.exists(keep):
                with open(keep, "wb") as fh:
                    fh.write(old)
        r = registry.register(n, sel, claims, a.reason, guard)
        print(f"  selection sha256 {r['sha256']} "
              + ("registered" if r["registered"] else "(unchanged, already registered)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
