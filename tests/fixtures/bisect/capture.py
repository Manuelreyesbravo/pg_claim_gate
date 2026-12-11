# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Capture observation rows for the bisect tests from real verdict.json files (read-only).

  python3 -I capture.py k1   <report-gate tree>  > k1_observations.json
  python3 -I capture.py hard <file> [<file> ...] > hard_observations.json

k1: every calib/k1/runs/**/verdict.json of the given tree (236 files in the live project tree).
hard: the named files (hardening runs that hold the reasons K1 never produced). Each row keeps
the per-build fields classify reads, its source path and the sha256 of the source file, so the
test can re-derive every row from its source. Nothing is invented or edited."""
import hashlib
import json
import os
import sys

KEEP = ("sha", "labels", "verdict", "reason", "build_error_class", "fired", "n")
INST = ("sha", "flags_digest", "install_digest", "cached")


def rows_of(path: str, rel: str) -> list:
    with open(path, "rb") as f:
        raw = f.read()
    digest = hashlib.sha256(raw).hexdigest()
    doc = json.loads(raw)
    out = []
    for i, b in enumerate(doc.get("builds") or []):
        r = {k: b.get(k) for k in KEEP}
        inst = b.get("install")
        r["install"] = {k: inst.get(k) for k in INST} if isinstance(inst, dict) else None
        r["build_index"] = i
        r["source"] = rel
        r["source_sha256"] = digest
        out.append(r)
    return out


def main(argv):
    if argv[1] == "k1":
        tree = os.path.abspath(argv[2])
        runs = os.path.join(tree, "calib", "k1", "runs")
        files = []
        for root, dirs, fs in os.walk(runs):
            dirs.sort()
            if "verdict.json" in fs:
                files.append(os.path.join(root, "verdict.json"))
        files.sort()
        rows = []
        for p in files:
            rows += rows_of(p, os.path.relpath(p, tree))
        doc = {"what": "per-build rows of the K1 verdict.json files", "source_root": tree,
               "files": len(files), "rows": rows}
    else:
        rows = []
        for p in argv[2:]:
            rows += rows_of(p, os.path.abspath(p))
        doc = {"what": "per-build rows of named hardening-run verdict.json files",
               "source_root": "", "files": len(argv) - 2, "rows": rows}
    json.dump(doc, sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main(sys.argv)
