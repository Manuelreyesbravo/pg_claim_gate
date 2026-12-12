# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""E3 part B (results/e3/preregistration-b.md): the r30b rule on the 26 recorded E2
direct-bisect cases, from their final states, plus the P-B2 ancestry check of each
PRESENT_SINCE bound. Usage: e3_partb.py SEALED_RESULTS_JSON PG_ORIGIN OUT_JSON"""
import collections
import hashlib
import json
import subprocess
import sys


def main(src, origin, out):
    raw = open(src, "rb").read()
    d = json.loads(raw)
    rows, cnt = [], collections.Counter()
    for c in d["cases"]:
        st, bnd, first, I = c["status"], c["boundary"], c["first"], c["I"]
        old = c["outcome"]
        if st == "FOUND" and bnd == "feature":
            new = "PRESENT_SINCE"
        elif st == "FOUND":
            new = "EXACT_STRICT" if first == I else "OFF"
        else:
            new = old
        row = {"case": c["case"], "e2_outcome": old, "e3_outcome": new, "I": I, "X": first,
               "distance": c["distance"]}
        if new == "PRESENT_SINCE":
            r = subprocess.run(["git", "-C", origin, "merge-base", "--is-ancestor", I, first])
            row["I_is_X_or_ancestor"] = r.returncode == 0
            row["ancestry_rc"] = r.returncode
            row["X_subject"] = subprocess.run(
                ["git", "-C", origin, "log", "-1", "--format=%s", first], capture_output=True,
                text=True).stdout.strip()
            if not row["I_is_X_or_ancestor"]:
                new = row["e3_outcome"] = "OFF"          # an untrue bound counts as OFF
        cnt[new] += 1
        rows.append(row)
    res = {"schema": "pg_claim_gate/e3-partb/v1", "source": src,
           "source_sha256": hashlib.sha256(raw).hexdigest(),
           "method": "r30b rule on recorded final states (not an engine replay)",
           "outcomes": dict(sorted(cnt.items())), "cases": rows}
    json.dump(res, open(out, "w"), indent=1, sort_keys=True)
    print(json.dumps(res["outcomes"]))
    for r in rows:
        if r["e3_outcome"] != r["e2_outcome"] or r["e2_outcome"] != "BOUNDS_INVALID":
            print(r["case"], r["e2_outcome"], "->", r["e3_outcome"], (r["X"] or "")[:12],
                  r.get("I_is_X_or_ancestor"), r.get("X_subject", "")[:60])


if __name__ == "__main__":
    main(*sys.argv[1:4])
