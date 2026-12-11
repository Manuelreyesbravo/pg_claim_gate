#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Capture real cost samples for tests/test_sched.py (read-only, nothing is run).

builds: wall_s of every cached install's .pcg-install.json (the build's own timing), with
its key and the sha256 of the metadata file. checks: runs_s of every per-build entry in the
K1 verdict.json files of the project tree, with source path and sha256.
usage: python3 -I capture.py INST_DIR K1_RUNS_DIR OUT.json
"""
import glob
import hashlib
import json
import os
import sys


def main(inst, k1runs, out):
    builds = []
    for meta in sorted(glob.glob(os.path.join(inst, "*", ".pcg-install.json"))):
        raw = open(meta, "rb").read()
        m = json.loads(raw)
        if isinstance(m.get("wall_s"), (int, float)):
            builds.append({"key": m.get("key"), "wall_s": m["wall_s"],
                           "source": os.path.relpath(meta, os.path.dirname(inst)),
                           "source_sha256": hashlib.sha256(raw).hexdigest()})
    checks = []
    for v in sorted(glob.glob(os.path.join(k1runs, "*", "verdict.json"))):
        raw = open(v, "rb").read()
        d = json.loads(raw)
        for i, b in enumerate(d.get("builds") or []):
            checks.append({"sha": b.get("sha"), "build_index": i, "runs_s": b.get("runs_s"),
                           "verdict": b.get("verdict"),
                           "source": os.path.relpath(v, os.path.dirname(os.path.dirname(
                               os.path.dirname(k1runs)))),
                           "source_sha256": hashlib.sha256(raw).hexdigest()})
    doc = {"what": "real cost samples: install build wall_s and K1 check runs_s",
           "builds": builds, "checks": checks}
    with open(out, "w") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
        f.write("\n")
    print(f"builds {len(builds)} checks {len(checks)}")


if __name__ == "__main__":
    main(*sys.argv[1:4])
