#!/usr/bin/env python3
# Licensed under the Apache License, Version 2.0. Author: Manuel Reyes Bravo
"""K1e2 slice (d): the 17 registered isolation rows as claims (round r27b; design-e2 5.3, 8.2).

Each claim is the committer's spec at F (spec_files[0], the rule calib/k1e2/registrations.log
already records for rank 136), run in regress mode, claimed.fixed_by F, oracle output compared
with F's expected/<t>.out and its alternatives. Round r27b adds what the night A pilot lacked:
  - provenance {"part": "spec", "path"} (verdict.py: the spec is the file at the commit), so a
    trusted-regress run is not refused as an unsourced superuser report;
  - reproducer.judge_permutations: the permutations F added (design-e2 5.3), i.e. the indexes
    of F's permutations whose step sequence is not a permutation of the same spec at F^; absent
    (judge every block) when the spec is new at F or F added none.
Pure functions take git through `show` and `ls` callables (tests pass captured files).

usage: k1e2iso_build.py write --out DIR      (claims; refuses an existing DIR)
       k1e2iso_build.py register --dir DIR --registered-utc UTC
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
from pg_claim_gate import specparse  # noqa: E402

SELECTION = os.path.join(HERE, "k1e2", "selection.json")
SCHEMA = "pg_claim_gate/k1e2iso-registration/v1"


class Refused(Exception):
    pass


def expected_paths(spec_path: str, names: list) -> list:
    """pg_regress's accepted expected files for a spec: <t>.out and every <t>_N.out of the
    expected/ dir next to specs/ (as calib/e2_pilots.expected_paths)."""
    t = os.path.splitext(os.path.basename(spec_path))[0]
    d = os.path.join(os.path.dirname(os.path.dirname(spec_path)), "expected")
    out = []
    for n in names:
        b = os.path.basename(n)
        if b == t + ".out" or (b.startswith(t + "_") and b.endswith(".out")
                               and b[len(t) + 1:-4].isdigit()):
            out.append(os.path.join(d, b))
    return sorted(out)


def judge_permutations(spec_f: str, spec_parent: str | None) -> list | None:
    """Indexes (run order) of F's permutations absent from the same spec at F^; None when the
    spec is new at F, or when F added no permutation (every block is judged). Pure."""
    if spec_parent is None:
        return None
    new = specparse.permutations(specparse.parse(spec_f))
    old = set(specparse.permutations(specparse.parse(spec_parent)))
    added = [i for i, p in enumerate(new) if p not in old]
    return added or None


def claim_for(row: dict, show, ls) -> dict:
    """One claim. show(sha, path) -> text or None (absent); ls(sha, dir) -> names."""
    sp = row["spec_files"][0]
    spec = show(row["sha"], sp)
    if spec is None:
        raise Refused(f"{row['sha12']}: {sp} not at F")
    exp_dir = os.path.join(os.path.dirname(os.path.dirname(sp)), "expected")
    exp = {os.path.basename(p): show(row["sha"], p)
           for p in expected_paths(sp, ls(row["sha"], exp_dir))}
    if not exp:
        raise Refused(f"{row['sha12']}: no expected file for {sp} at F")
    judge = judge_permutations(spec, show(row["sha"] + "^", sp))
    rep = {"kind": "isolation", "mode": "regress", "spec": spec}
    if judge is not None:
        rep["judge_permutations"] = judge
    return {"schema": "pg_claim_gate/claim/v0", "id": f"k1e2iso-{row['sha12']}",
            "source": {"kind": "git", "commit": row["sha"], "date": row.get("date", "")},
            "disclosed_ai": "unknown",
            "title": (row.get("subject") or "")[:200],
            "reproducer": rep,
            "oracle": {"kind": "output", "match": "correct", "compare": "regress",
                       "expected_files": exp},
            "claimed": {"fixed_by": row["sha"], "affected_branches": []},
            "provenance": [{"part": "spec", "path": sp}],
            # notes.test_file: the source file the provenance check reads (verdict.py)
            "notes": json.dumps({"slice": "K1e2 (d)", "rank": row.get("rank"),
                                 "test_file": sp, "spec_rule": "spec_files[0]",
                                 "judge_rule": "permutations F added (design-e2 5.3)"},
                                sort_keys=True)}


def _git_show(sha: str, path: str):
    """The file's exact text at sha (never stripped: the provenance check compares the spec
    byte for byte with the file), None when absent."""
    from pg_claim_gate import builds
    r = builds._git("show", f"{sha}:{path}", check=False, binary=True)
    return r.stdout.decode("utf-8") if r.returncode == 0 else None


def _git_ls(sha: str, d: str) -> list:
    from pg_claim_gate import builds
    return builds._git("ls-tree", "--name-only", sha, d + "/").splitlines()


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def cmd_write(out: str) -> int:
    if os.path.exists(out):
        raise Refused(f"{out} exists")
    with open(SELECTION, "rb") as f:
        sel_raw = f.read()
    rows = json.loads(sel_raw)["isolation"]
    os.makedirs(os.path.join(out, "claims"))
    for r in rows:
        c = claim_for(r, _git_show, _git_ls)
        with open(os.path.join(out, "claims", c["id"] + ".json"), "w") as f:
            json.dump(c, f, indent=1, sort_keys=True)
            f.write("\n")
    with open(os.path.join(out, "selection.json"), "w") as f:
        json.dump({"schema": SCHEMA, "from": {"path": "calib/k1e2/selection.json",
                                              "sha256": _sha(sel_raw), "key": "isolation"},
                   "ids": [f"k1e2iso-{r['sha12']}" for r in rows]}, f, indent=1)
        f.write("\n")
    print(f"wrote {len(rows)} claims under {out}")
    return 0


def cmd_register(d: str, utc: str) -> int:
    reg = os.path.join(d, "registration.json")
    if os.path.exists(reg):
        raise Refused(f"{reg} exists: a registered set is never re-registered (make a new set)")
    files = sorted(os.listdir(os.path.join(d, "claims")))
    claims = {}
    for n in files:
        with open(os.path.join(d, "claims", n), "rb") as f:
            claims[n] = _sha(f.read())
    with open(os.path.join(d, "selection.json"), "rb") as f:
        sel = _sha(f.read())
    body = (json.dumps({"schema": SCHEMA, "registered_utc": utc, "selection_sha256": sel,
                        "claims": claims}, indent=1, sort_keys=True) + "\n").encode()
    with open(reg, "xb") as f:
        f.write(body)
    with open(os.path.join(d, "registrations.log"), "a") as f:
        f.write(f"{utc}\t{_sha(body)}\t{sel}\tk1e2iso: {len(claims)} claims of K1e2 slice (d) "
                "(round r27b: spec provenance, judge_permutations = F's added permutations)\n")
    print(f"registered {len(claims)} claims ({_sha(body)[:12]})")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("write")
    w.add_argument("--out", required=True)
    g = sub.add_parser("register")
    g.add_argument("--dir", required=True)
    g.add_argument("--registered-utc", required=True)
    a = ap.parse_args(argv)
    try:
        return cmd_write(a.out) if a.cmd == "write" else cmd_register(a.dir, a.registered_utc)
    except Refused as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
