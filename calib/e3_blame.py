#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""E3 part D: a direct-bisect set no one has looked at (results/e3/preregistration-d.md).

  e3_blame.py register  --out calib/k1e3 --tip SHA [--n 40] --reason TEXT [--src DIR]
  e3_blame.py campaigns --set calib/k1e3 --out DIR
  e3_blame.py report    --set calib/k1e3 --blame DIR --flip DIR [--rerun DIR] --out DIR

register is static (git objects only, never PostgreSQL) and is written once:
- universe: `git log --since=2023-01-01 --grep=Reported-by <tip> -- <the K1 test paths>` (the
  K1 universe rule, with the grid's start date instead of 2024-11-01);
- minus every 40-hex sha that appears in any JSON file under calib/ (every E1 and E2 set and
  universe, so no fix any earlier set used or analysed);
- the K1 static exclusions and the claim layout v3 of calib/k1_build.py, unchanged;
- rows ordered by sha256(F) ascending (k1_build._rank), so the rank is that order;
- the K1e2-blame strict citation rule of calib/e2_campaign_c.blame_set, unchanged, on the grid
  2023-01-01 .. tip (k1_build.grid_record);
- the D set: the first N eligible core rows of that blame set, in rank order. Nothing here reads
  a run.
campaigns writes the direct-bisect campaign (bisect_schema v2: PRESENT_SINCE at a feature
boundary) and the truth-audit campaign (two points at I and I^, as the E2 K1e2-blame flip
check), both --trusted-regress regress claims.
report joins them and prints the preregistered counts; the final-pair rerun has its own report
(e2_rerun.py report), named in this one by path."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for p in (ROOT, HERE):
    if p not in sys.path:
        sys.path.insert(0, p)

import k1_build as K  # noqa: E402
import e2_campaign as EC  # noqa: E402
import e2_campaign_c as C  # noqa: E402
from pg_claim_gate import bisect  # noqa: E402

SEL_SCHEMA = "pg_claim_gate/k1-selection/v1"
DSET_SCHEMA = "pg_claim_gate/k1e3-dset/v1"
REPORT_SCHEMA = "pg_claim_gate/e3-report-blame/v1"
SHA40 = re.compile(rb"\b[0-9a-f]{40}\b")
SET_NAME = "k1e3blame"
Z = 1.959964


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def prior_shas(calib_dir: str, skip: str = "") -> set:
    """Every 40-hex sha in any .json under calib_dir (skip: a directory left out)."""
    out = set()
    for d, dirs, files in os.walk(calib_dir):
        if skip and os.path.abspath(d).startswith(os.path.abspath(skip)):
            continue
        dirs[:] = [x for x in dirs if x not in ("runs", "__pycache__")]
        for f in files:
            if f.endswith(".json"):
                with open(os.path.join(d, f), "rb") as fh:
                    out.update(m.decode() for m in SHA40.findall(fh.read()))
    return out


def wilson(k: int, n: int):
    if not n:
        return None
    p = k / n
    d = 1 + Z * Z / n
    c = (p + Z * Z / (2 * n)) / d
    h = Z * ((p * (1 - p) / n + Z * Z / (4 * n * n)) ** 0.5) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


# ------------------------------------------------------------------------- register
def build(src: str, tip_ref: str, n: int, out_dir: str) -> tuple:
    from pg_claim_gate import grid as gridmod
    tip = K.git(src, "rev-parse", tip_ref).strip()
    universe = K.git(src, "log", f"--since={K.GRID_SINCE}", "--grep=Reported-by",
                     "--format=%H", tip, "--", *K.UNIVERSE_PATHS).split()
    prior = prior_shas(HERE, skip=out_dir)
    pool = [s for s in universe if s not in prior]
    analyses = {sha: K.analyse(src, sha) for sha in pool}
    counts, excl, eligible = K.classify(pool, analyses)
    ordered = sorted(eligible, key=lambda e: K._rank(e[0]))
    rows, ne, prefixes = [], [], {}
    for sha, st in ordered:
        files, prefix, why = K.claim_prefix(src, analyses[sha])
        if why is not None:
            ne.append({"sha12": sha[:12], "reason": why[0], "detail": why[1]})
            continue
        prefixes[sha] = (files, prefix)
        rows.append(K.sample_row(len(rows), sha, st, analyses[sha]))
    grid, gshas = K.grid_record(src, tip)
    on = set(gshas)
    grid["sample_off_grid"] = [r["sha12"] for r in rows if r["sha"] not in on]
    strata = {}
    for _s, st in eligible:
        strata[st] = strata.get(st, 0) + 1
    sel = {
        "schema": SEL_SCHEMA,
        "parent": {"relation": "E3 part D (results/e3/preregistration-d.md): disjoint from "
                               "every E1/E2 set and universe; reported apart, never pooled"},
        "universe": {"src": "postgresql full clone", "ref": tip, "since": K.GRID_SINCE,
                     "paths": list(K.UNIVERSE_PATHS), "count": len(universe), "shas": universe,
                     "excluded_prior": sorted(set(universe) & prior),
                     "excluded_prior_rule": "every 40-hex sha in any .json under calib/ "
                                            "(E1 and E2 sets and universes)"},
        "algorithm": {"universe": "git log --since=%s --grep=Reported-by --format=%%H <ref> -- %s"
                                  % (K.GRID_SINCE, " ".join(K.UNIVERSE_PATHS)),
                      "exclusions": K.ALGORITHM["exclusions"], "order": K.EXCLUSION_ORDER,
                      "primary_test": K.ALGORITHM["primary_test"],
                      "stratum": K.ALGORITHM["stratum"],
                      "sample": "core_contrib = every eligible commit expressible as a v3 "
                                "claim, ordered by sha256(full sha hex) ascending; no sample",
                      "claim_layout": K.CLAIM_LAYOUT_V3},
        "exclusions": {"counts": counts, "total": len(excl), "cases": excl},
        "eligible": {"count": len(eligible), "strata": dict(sorted(strata.items()))},
        "core_contrib": rows, "isolation": [], "claim_setup": {},
        "not_expressible_after_sampling": ne, "grid": grid,
        "bisect_protocol": "direct bisect (design-e2 7.4): lo = I~32, hi = F^, cap 16, F-free "
                           "bound moves 2, N = 3; bisect/v2 (PRESENT_SINCE at a feature "
                           "boundary); truth audit at (I, I^)",
        "harness": K.harness_digest(), "psqlguard_sha256": K.guard_digest(),
    }
    data = K.dump(sel)
    digest = _sha(data)
    schema = K.load_schema()
    claims = {}
    for row in rows:
        files, prefix = prefixes[row["sha"]]
        claim = K.make_claim(src, analyses[row["sha"]], digest, files, layout="v3",
                             prefix=prefix)
        errs = K.validate(claim, schema)
        if errs:
            raise SystemExit(f"{row['sha12']}: claim invalid: {errs[:5]}")
        claims[row["sha12"]] = K.dump(claim)
    g = gridmod.load_grid(grid["root"], tip)
    if g.sha256 != grid["sha256"]:
        raise SystemExit("the loaded grid is not the recorded one")
    bset = C.blame_set(sel, digest, g, src)
    bdata = K.dump(bset)
    chosen = list(bset["eligible_core"])[:n]
    dset = {"schema": DSET_SCHEMA, "selection": {"sha256": digest},
            "blame_set": {"sha256": _sha(bdata)}, "n_requested": n,
            "eligible_core": len(bset["eligible_core"]), "chosen": chosen,
            "rule": "the first N eligible core rows of the blame set in rank order (rank = "
                    "sha256(F) ascending); none chosen by an outcome; no top-up"}
    return sel, data, claims, bdata, dset


def cmd_register(a) -> int:
    if os.path.exists(a.out):
        print(f"{a.out} exists: a set is registered once", file=sys.stderr)
        return 2
    if not a.reason or "\n" in a.reason or "\t" in a.reason:
        print("pass a one-line --reason", file=sys.stderr)
        return 2
    sel, data, claims, bdata, dset = build(a.src, a.tip, a.n, a.out)
    os.makedirs(os.path.join(a.out, "cases"))
    with open(os.path.join(a.out, "selection.json"), "wb") as f:
        f.write(data)
    for s12, body in claims.items():
        with open(os.path.join(a.out, "cases", f"{s12}.json"), "wb") as f:
            f.write(body)
    with open(os.path.join(a.out, "blame-set.json"), "wb") as f:
        f.write(bdata)
    ddata = K.dump(dset)
    with open(os.path.join(a.out, "d-set.json"), "wb") as f:
        f.write(ddata)
    log = os.path.join(a.out, "registrations.log")
    for what, h in (("selection", _sha(data)), ("blame-set", _sha(bdata)),
                    ("d-set", _sha(ddata))):
        sys.stdout.write("registered " + K.register(h, sel["psqlguard_sha256"],
                                                    f"{what}: {a.reason}", log))
    bset = json.loads(bdata)
    print(f"universe {sel['universe']['count']} prior-excluded "
          f"{len(sel['universe']['excluded_prior'])} eligible {sel['eligible']['count']} "
          f"claims {len(claims)} not-expressible {len(sel['not_expressible_after_sampling'])}")
    print(f"blame set: {json.dumps(bset['count'], sort_keys=True)}")
    print(f"D set: {len(dset['chosen'])} of {dset['eligible_core']} eligible")
    return 0


# ------------------------------------------------------------------------- campaigns
def _load_set(d: str) -> dict:
    out = {}
    for k, f in (("sel", "selection.json"), ("bset", "blame-set.json"), ("dset", "d-set.json")):
        with open(os.path.join(d, f), "rb") as fh:
            raw = fh.read()
        out[k], out[k + "_sha"] = json.loads(raw), _sha(raw)
    if out["dset"]["selection"]["sha256"] != out["sel_sha"] or \
            out["dset"]["blame_set"]["sha256"] != out["bset_sha"]:
        raise SystemExit("d-set.json does not name this selection and blame set")
    if out["bset"]["selection"]["sha256"] != out["sel_sha"]:
        raise SystemExit("blame-set.json is not of this selection")
    return out


def cmd_campaigns(a) -> int:
    from pg_claim_gate import grid as gridmod
    import e2_flipcheck as F
    s = _load_set(a.set)
    sel, bset, dset = s["sel"], s["bset"], s["dset"]
    g = gridmod.load_grid(sel["grid"]["root"], sel["grid"]["tip"])
    cases = os.path.join(a.set, "cases")
    bdir = os.path.join(a.out, "blame")
    camp, files = C.blame_campaign(sel, s["sel_sha"], bset, s["bset_sha"], cases, g,
                                   os.path.join(bdir, "claims"), name="k1e3-blame",
                                   only=dset["chosen"],
                                   selection_path=os.path.join(a.set, "selection.json"),
                                   set_path=os.path.join(a.set, "blame-set.json"))
    camp["bisect_schema"] = bisect.BISECT_SCHEMA
    EC._write_campaign(bdir, camp, files, "direct bisect jobs (E3 part D, bisect/v2)")
    by12 = {r["sha12"]: r for r in bset["rows"]}
    core = {r["sha"]: r for r in sel["core_contrib"]}
    rows = []
    for s12 in dset["chosen"]:
        r = by12[s12]
        _, _raw, claim = EC._row_claim(core[r["sha"]], cases, s["sel_sha"])
        raw = EC._dump(C.strip_claimed(claim))
        folded = F.probe_sql.claim_folded_arms(json.loads(raw))
        rows.append({"set": SET_NAME, "id": f"{SET_NAME}-{s12}", "raw": raw, "at": r["I"],
                     "error_at": "commit", "claimed": None, "folded": bool(folded),
                     "predicted": "FLIPS"})
    reg = {SET_NAME: {"selection": s["sel_sha"], "blame_set": s["bset_sha"],
                      "d_set": s["dset"]["chosen"], "count": len(rows)}}
    fdir = os.path.join(a.out, "flip")
    fcamp, ffiles = F.campaign(rows, reg, g, os.path.join(fdir, "claims"),
                               name="k1e3-blame-flipcheck")
    EC._write_campaign(fdir, fcamp, ffiles, "truth-audit two-point jobs at (I, I^)")
    return 0


# ------------------------------------------------------------------------- report
def outcome(status: str, first: str | None, I: str, boundary: str | None, is_anc) -> str:
    """The preregistered outcome of one direct bisect (preregistration-d.md). Pure but for
    is_anc(a, b) -> bool (git merge-base --is-ancestor a b)."""
    if status == "FOUND":
        if boundary == "feature":
            raise ValueError("FOUND at a feature boundary under bisect/v2")
        return "EXACT_STRICT" if first == I else "OFF"
    if status == "PRESENT_SINCE":
        return "PRESENT_SINCE" if (first == I or is_anc(I, first)) else "OFF"
    return status          # FLIPS_AT, AMBIGUOUS, BUDGET, STOPPED, BOUNDS_INVALID, ABORTED


IN_N = ("EXACT_STRICT", "PRESENT_SINCE", "OFF", "FLIPS_AT", "AMBIGUOUS", "BUDGET", "STOPPED")


def cmd_report(a) -> int:
    import e2_campaign_c_report as CR
    import e2_flipcheck as F
    s = _load_set(a.set)
    data = CR.collect_blame(a.blame, blame_set=os.path.join(a.set, "blame-set.json"))
    flips = {r["case"]: r for r in F.collect(a.flip)["rows"]}
    origin = K.DEFAULT_SRC

    def is_anc(x, y):
        return subprocess.run(["git", "-C", origin, "merge-base", "--is-ancestor", x, y]
                              ).returncode == 0
    rows = []
    for r in data["rows"]:
        oc = r["outcome"] if r["status"] == "NOT RUN" else outcome(
            r["status"], r["first"], r["I"], r["boundary"], is_anc)
        fc = flips.get(f"{SET_NAME}-{r['case']}") or {}
        rows.append({"case": r["case"], "rank": r["rank"], "status": r["status"],
                     "outcome": oc, "first": r["first"], "I": r["I"],
                     "distance": r["distance"], "first_subject": r["first_subject"],
                     "truth_audit": fc.get("verdict", "NOT RUN"),
                     "steps_used": r["steps_used"], "builds_used": r["builds_used"]})
    den = [r for r in rows if r["outcome"] in IN_N]
    n = len(den)

    def part(name):
        k = sum(r["outcome"] == name for r in den)
        return {"k": k, "n": n, "wilson95": wilson(k, n)}
    flips_rows = [r for r in rows if r["truth_audit"] == "FLIPS"]
    rep = {"schema": REPORT_SCHEMA,
           "generated_utc": datetime.datetime.now(datetime.timezone.utc)
           .strftime("%Y-%m-%dT%H:%M:%SZ"),
           "set": {"selection": s["sel_sha"], "blame_set": s["bset_sha"],
                   "d_set": len(s["dset"]["chosen"])},
           "campaign_sha256": data["campaign_sha256"], "n": n,
           "exact_strict": part("EXACT_STRICT"), "present_since": part("PRESENT_SINCE"),
           "off": part("OFF"), "flips_at": part("FLIPS_AT"),
           "outcomes": {}, "rows": rows,
           "P-D1_off_zero": part("OFF")["k"] == 0,
           "P-D2_flips_found_exact": {"flips": len(flips_rows), "exact": sum(
               r["outcome"] == "EXACT_STRICT" for r in flips_rows)},
           "P-D3_bounds_true": all(r["outcome"] != "OFF" or r["status"] != "PRESENT_SINCE"
                                   for r in rows)}
    for r in rows:
        rep["outcomes"][r["outcome"]] = rep["outcomes"].get(r["outcome"], 0) + 1
    rep["outcomes"] = dict(sorted(rep["outcomes"].items()))
    rep["rerun_report"] = a.rerun or "NOT RUN"
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "results.json"), "w") as f:
        json.dump(rep, f, indent=1, sort_keys=True)
        f.write("\n")
    print(json.dumps({k: rep[k] for k in ("n", "outcomes", "exact_strict", "present_since",
                                          "off", "P-D1_off_zero", "P-D2_flips_found_exact",
                                          "P-D3_bounds_true")}, indent=1))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("register")
    r.add_argument("--out", required=True)
    r.add_argument("--tip", required=True)
    r.add_argument("--n", type=int, default=40)
    r.add_argument("--reason", required=True)
    r.add_argument("--src", default=K.DEFAULT_SRC)
    c = sub.add_parser("campaigns")
    c.add_argument("--set", required=True)
    c.add_argument("--out", required=True)
    p = sub.add_parser("report")
    p.add_argument("--set", required=True)
    p.add_argument("--blame", required=True)
    p.add_argument("--flip", required=True)
    p.add_argument("--rerun", default="", help="the e2_rerun.py report directory")
    p.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    return {"register": cmd_register, "campaigns": cmd_campaigns, "report": cmd_report}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
