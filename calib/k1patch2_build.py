# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""k1patch2 (round r29e, decision 3 of r27): the 44 K1-patch cases as claim files with patches[].

    python3 calib/k1patch2_build.py show          print the plan, write nothing
    python3 calib/k1patch2_build.py build         write calib/k1patch2/ (cases, registration)
    python3 calib/k1patch2_build.py check-trees   apply each diff to F^ in a private index and
                                                  print P == tree(F) k/44 (design 8.8)

Rows: calib/k3e2/k1patch.json, in its registered order (sha256 of the full fixed_by); nothing
is chosen here. Each claim = the k1e2v3 base claim of the same sha12 (full provenance; its
sha256 is recorded and checked) + patches[] with one entry: id "fix", branch = the lane of F^,
base = F^, format diff, trust upstream, file = the regenerated `git diff --binary --full-index
F^ F` (byte-for-byte the sha256 k1patch.json recorded), provenance.commit = F. Measured with
--branches fixed_by^ --trusted-regress (calib/patch_run.py). Truth (diseno-r29e section 2 with
decision (e)): FIXES, or INCONCLUSIVE(tests_not_run) when the selection holds a TAP suite."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import k1patch_build as KP  # noqa: E402

POOL = os.path.join(HERE, "k3e2", "k1patch.json")
BASES = os.path.join(HERE, "k1e2v3", "cases")
OUT = os.path.join(HERE, "k1patch2")
SCHEMA = "pg_claim_gate/k1patch2-registration/v1"
EXPECTED_N = 44


def sha256_file(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def rows() -> tuple[list[dict], dict]:
    with open(POOL, encoding="utf-8") as f:
        pool = json.load(f)
    cases = sorted(pool["cases"], key=lambda c: c["rank"])
    if len(cases) != EXPECTED_N:
        raise SystemExit(f"k1patch2: {len(cases)} pool rows, expected {EXPECTED_N}")
    return cases, {"path": os.path.relpath(POOL, ROOT), "sha256": sha256_file(POOL)}


def compose(row: dict) -> tuple[dict, bytes, dict]:
    """(claim, diff bytes, registration row) for one pool row."""
    from pg_claim_gate import builds
    bpath = os.path.join(BASES, row["sha12"] + ".json")
    with open(bpath, encoding="utf-8") as f:
        base = json.load(f)
    body = KP.diff_bytes(row["parent"], row["fixed_by"])
    sha = hashlib.sha256(body).hexdigest()
    if sha != row["diff"]["sha256"] or len(body) != row["diff"]["bytes"]:
        raise SystemExit(f"{row['sha12']}: regenerated diff {sha[:12]} != registered "
                         f"{row['diff']['sha256'][:12]}")
    lane = builds.lane_of(row["parent"])
    if lane == "other":
        raise SystemExit(f"{row['sha12']}: parent {row['parent'][:12]} is not published")
    claim = dict(base)
    claim["id"] = f"k1patch2-{row['sha12']}"
    claim["patches"] = [{"id": "fix", "branch": lane, "base": row["parent"], "format": "diff",
                         "trust": "upstream",
                         "file": {"path": row["sha12"] + ".diff", "sha256": sha},
                         "provenance": {"commit": row["fixed_by"]}}]
    reg = {"rank": row["rank"], "sha12": row["sha12"], "fixed_by": row["fixed_by"],
           "parent": row["parent"], "tree_F": row["tree_F"], "lane": lane,
           "base_claim": os.path.relpath(bpath, ROOT), "base_claim_sha256": sha256_file(bpath),
           "diff_sha256": sha, "diff_bytes": len(body),
           "truth": "FIXES, or INCONCLUSIVE(tests_not_run) when a TAP suite is selected",
           "branches": "fixed_by^", "patch_backend": None}
    return claim, body, reg


def dump(obj) -> bytes:
    return (json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode()


def build(out: str) -> dict:
    cases, prov = rows()
    os.makedirs(os.path.join(out, "cases"), exist_ok=True)
    regs = []
    for r in cases:
        claim, body, reg = compose(r)
        cp = os.path.join(out, "cases", r["sha12"] + ".json")
        with open(os.path.join(out, "cases", r["sha12"] + ".diff"), "wb") as f:
            f.write(body)
        with open(cp, "wb") as f:
            f.write(dump(claim))
        reg["claim"] = os.path.relpath(cp, ROOT)
        reg["claim_sha256"] = sha256_file(cp)
        regs.append(reg)
    doc = {"schema": SCHEMA, "set": "k1patch2", "source": prov,
           "order": "k1patch.json rank (sha256 of the full fixed_by), ascending",
           "decisions": "r27 decision 3; hard/r29e/diseno-r29e.md section 2 and 7 (a, e)",
           "flags": ["--trusted-regress", "--branches", "fixed_by^"],
           "status": "NOT RUN", "rows": regs}
    with open(os.path.join(out, "registration.json"), "wb") as f:
        f.write(dump(doc))
    return doc


def check_trees(pstate: str) -> int:
    from pg_claim_gate import patches
    cases, _ = rows()
    ok = 0
    for r in cases:
        body = KP.diff_bytes(r["parent"], r["fixed_by"])
        applied = patches.apply_to_tree(r["parent"], [body], pstate=pstate)
        same = applied.tree == r["tree_F"]
        ok += same
        print(f"{r['rank']:2} {r['sha12']} P {str(applied.tree)[:12]} tree(F) "
              f"{r['tree_F'][:12]} {'SAME' if same else 'DIFFERENT'}")
    print(f"tree check {ok}/{len(cases)}")
    return 0 if ok == len(cases) else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=("show", "build", "check-trees"))
    ap.add_argument("--out", default=OUT)
    ap.add_argument("--pstate", help="check-trees: a pstate dir on a reflink filesystem")
    a = ap.parse_args(argv)
    if a.cmd == "check-trees":
        if not a.pstate:
            ap.error("check-trees needs --pstate")
        return check_trees(a.pstate)
    if a.cmd == "show":
        cases, _ = rows()
        for r in cases:
            _c, body, reg = compose(r)
            print(r["rank"], r["sha12"], reg["lane"], r["parent"][:12], len(body))
        return 0
    doc = build(a.out)
    print(f"wrote {a.out}: {len(doc['rows'])} claims, registration sha256 "
          f"{sha256_file(os.path.join(a.out, 'registration.json'))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
