# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""K1-patch (design 8.8): every E1 fixed_by CONFIRMED case, F's own diff applied to F^.

    python3 calib/k1patch_build.py show     print the plan, write nothing
    python3 calib/k1patch_build.py build    write calib/k3e2/k1patch.json

The set is read from calib/k1/results.json, last round, rows with fixed_by CONFIRMED (44 in
the sealed E1 record); nothing is chosen by hand. For each case F the origin is read only
(rev-parse, diff, ls-tree; never fetch, checkout or write): F^ (first parent), tree(F) (the
exact pre-build check P == tree(F) of design 8.8), and the sha256 of
`git diff --binary --full-index F^ F`, so the patch body can be regenerated and checked
byte for byte without storing it. trust = upstream (F is a published commit).

Truth (design 8.8, D4 strict): FIXES, or INCONCLUSIVE(tests_not_run) when suites.select picks
a TAP or harness_unsupported suite. The selection is made at run time by suites.py (WP9) and
is not decided here: every row says "truth": "FIXES unless tests_not_run". NOT RUN: every
patched build and every suite.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

K1_RESULTS = os.path.join(HERE, "k1", "results.json")
K1_CASES = os.path.join(HERE, "cases", "k1")
OUT = os.path.join(HERE, "k3e2", "k1patch.json")
SCHEMA = "pg_claim_gate/k1patch-selection/v1"
EXPECTED_N = 44
DIFF_ARGS = ("diff", "--binary", "--full-index", "--no-ext-diff", "--no-textconv",
             "--no-color", "--no-renames")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(path: str) -> str:
    with open(path, "rb") as f:
        return sha256_bytes(f.read())


def git(*args: str, binary: bool = False, timeout: float = 120):
    """Read-only git on the origin (builds._git): rev-parse, diff, show, ls-tree only."""
    if args[0] not in ("rev-parse", "diff", "show", "ls-tree", "rev-list", "cat-file"):
        raise ValueError(f"k1patch: git {args[0]} is not a read-only command here")
    from pg_claim_gate import builds
    r = builds._git(*args, binary=binary, timeout=timeout)
    return r.stdout if binary else r


def confirmed_rows(results_path: str = K1_RESULTS) -> tuple[list[dict], dict]:
    """(rows of the last round with fixed_by CONFIRMED, provenance of the source file)."""
    with open(results_path, encoding="utf-8") as f:
        res = json.load(f)
    last = max(res["rounds"], key=lambda r: r["round"])
    rows = [r for r in last["rows"] if r.get("fixed_by") == "CONFIRMED"]
    prov = {"path": os.path.relpath(results_path, ROOT), "sha256": sha256_file(results_path),
            "round": last["round"], "round_fixed_by": last["fixed_by"],
            "selection_sha256": res.get("selection_sha256")}
    return rows, prov


def case_claim(sha12: str) -> tuple[dict, str]:
    path = os.path.join(K1_CASES, sha12 + ".json")
    with open(path, encoding="utf-8") as f:
        return json.load(f), path


def diff_bytes(a: str, b: str, *, paths: tuple = (), reverse: bool = False) -> bytes:
    args = list(DIFF_ARGS) + (["-R"] if reverse else []) + [a, b]
    if paths:
        args += ["--", *paths]
    return git(*args, binary=True)


def name_status(parent: str, f: str) -> list[tuple[str, str]]:
    out = git("diff", "--name-status", "--no-renames", parent, f)
    rows = []
    for line in out.splitlines():
        st, _, path = line.partition("\t")
        if path:
            rows.append((st.strip()[:1], path))
    return rows


def make_case(row: dict) -> dict:
    claim, path = case_claim(row["sha12"])
    f = claim["claimed"]["fixed_by"]
    if not f.startswith(row["sha12"]) or len(f) != 40:
        raise SystemExit(f"{row['sha12']}: claim fixed_by {f!r} does not match the row")
    full = git("rev-parse", "--verify", f + "^{commit}")
    parent = git("rev-parse", "--verify", f + "^1")
    tree_f = git("rev-parse", "--verify", f + "^{tree}")
    tree_p = git("rev-parse", "--verify", parent + "^{tree}")
    body = diff_bytes(parent, full)
    files = name_status(parent, full)
    return {"sha12": row["sha12"], "fixed_by": full, "parent": parent, "tree_F": tree_f,
            "tree_parent": tree_p, "stratum": row.get("stratum"),
            "claim": os.path.relpath(path, ROOT), "claim_sha256": sha256_file(path),
            "diff": {"argv": [*DIFF_ARGS, "<parent>", "<fixed_by>"],
                     "bytes": len(body), "sha256": sha256_bytes(body)},
            "files": [{"status": s, "path": p} for s, p in files],
            "trust": "upstream", "apply_on": "parent",
            "expected_tree": tree_f,
            "truth": "FIXES unless suites.select picks TAP or harness_unsupported "
                     "(then INCONCLUSIVE(tests_not_run), D4)",
            "e1": {"F": row.get("F"), "F^": row.get("F^"), "fixed_by": row["fixed_by"]}}


def build() -> dict:
    rows, prov = confirmed_rows()
    if len(rows) != EXPECTED_N:
        raise SystemExit(f"K1-patch: {len(rows)} CONFIRMED rows, design 8.8 says {EXPECTED_N}")
    cases = [make_case(r) for r in rows]
    cases.sort(key=lambda c: sha256_bytes(c["fixed_by"].encode()))
    for i, c in enumerate(cases):
        c["rank"] = i
    from pg_claim_gate import builds
    return {"schema": SCHEMA,
            "title": "K1-patch: F's own diff applied to F^ for every E1 CONFIRMED fixed_by",
            "source": prov, "origin": builds._origin(),
            "order": "sha256(full fixed_by sha hex), ascending",
            "check": "apply the regenerated diff (sha256 must match) to tree(parent) with a "
                     "private index; the resulting tree must equal expected_tree (tree(F))",
            "printed": ["tree check k/44", "FIXES/n with Wilson lower over cases whose "
                        "selection ran fully", "every other status explained",
                        "patched-F^ reproducer verdict agrees with the trusted-F verdict k/44",
                        "baseline flaky tests found"],
            "status": "NOT RUN: no patched build or suite has run",
            "cases": cases}


def dump(obj) -> bytes:
    return (json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=("show", "build"))
    ap.add_argument("--out", default=OUT)
    a = ap.parse_args(argv)
    sel = build()
    if a.cmd == "show":
        for c in sel["cases"]:
            print(c["rank"], c["sha12"], c["parent"][:12], c["tree_F"][:12], c["diff"]["bytes"])
        return 0
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "wb") as f:
        f.write(dump(sel))
    print(f"wrote {a.out}: {len(sel['cases'])} cases, sha256 {sha256_file(a.out)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
