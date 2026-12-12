# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Copy the specparse fixtures out of the PostgreSQL origin, read-only (git ls-tree / git show).

    python3 -I tests/fixtures/specparse/capture.py [ORIGIN]

Writes <sha12>/<path> for every file and index.json with {file, sha, path, blob, sha256, set}.
Nothing here is hand-written: every byte is `git show <sha>:<path>` of the origin.
Sets:
  master_core     every *.spec under src/test/isolation/specs at TIP
  master_extra    every *.spec under contrib/*/specs and src/test/modules/*/specs at TIP
  k1_isolation    the specs with added lines in the 17 isolation_only K1 exclusions
                  (calib/k1/selection.json), at the excluded commit
  expected        expected outputs with alternatives, at TIP
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
TIP = "31f89191ff7b"
EXPECTED = ("src/test/isolation/expected/nowait-4.out",
            "src/test/isolation/expected/nowait-4_1.out",
            "src/test/isolation/specs/nowait-4.spec",
            "src/test/isolation/expected/fk-deadlock2.out",
            "src/test/isolation/expected/fk-deadlock2_1.out",
            "src/test/isolation/expected/fk-deadlock2_2.out",
            "src/test/isolation/expected/eval-plan-qual.out",
            "src/test/isolation/expected/merge-update.out",
            "src/test/isolation/expected/timeouts.out",
            "src/test/isolation/expected/nowait.out",
            "src/test/isolation/expected/simple-write-skew.out")
ISOLATION = re.compile(r"^(src/test/isolation/specs/|contrib/[^/]+/specs/|"
                       r"src/test/modules/[^/]+/specs/).*\.spec$")


def git(origin: str, *args: str) -> bytes:
    return subprocess.run(["git", "-C", origin, *args], check=True,
                          stdout=subprocess.PIPE).stdout


def k1_shas() -> list[str]:
    with open(os.path.join(REPO, "calib", "k1", "selection.json"), encoding="utf-8") as f:
        sel = json.load(f)
    out: list[str] = []

    def walk(o):
        if isinstance(o, dict):
            if o.get("reason") == "isolation_only" and o.get("sha") not in out:
                out.append(o["sha"])
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(sel)
    return out


def main(argv: list[str]) -> int:
    origin = argv[0] if argv else os.path.expanduser("~/Proyectos/postgresql")
    tip = git(origin, "rev-parse", TIP + "^{commit}").decode().strip()
    rows: list[tuple[str, str, str]] = []
    names = git(origin, "ls-tree", "-r", "--name-only", tip).decode().splitlines()
    for p in names:
        if p.startswith("src/test/isolation/specs/") and p.endswith(".spec"):
            rows.append(("master_core", tip, p))
        elif ISOLATION.match(p):
            rows.append(("master_extra", tip, p))
    shas = k1_shas()
    for sha in shas:
        full = git(origin, "rev-parse", sha + "^{commit}").decode().strip()
        for line in git(origin, "show", "--numstat", "--format=", "--no-renames",
                        full).decode().splitlines():
            add, _, path = line.split("\t", 2)
            if ISOLATION.match(path) and add not in ("-", "0"):
                rows.append(("k1_isolation", full, path))
    for p in EXPECTED:
        rows.append(("expected", tip, p))
    index = []
    for set_, sha, path in rows:
        blob = git(origin, "rev-parse", f"{sha}:{path}").decode().strip()
        data = git(origin, "show", f"{sha}:{path}")
        rel = os.path.join(sha[:12], path)
        dst = os.path.join(HERE, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "wb") as f:
            f.write(data)
        index.append({"set": set_, "file": rel, "sha": sha, "path": path, "blob": blob,
                      "sha256": hashlib.sha256(data).hexdigest()})
    meta = {"origin_tip": tip, "k1_isolation_only_commits": len(shas),
            "made_by": "tests/fixtures/specparse/capture.py", "files": index}
    with open(os.path.join(HERE, "index.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=1, sort_keys=True)
        f.write("\n")
    counts: dict[str, int] = {}
    for r in index:
        counts[r["set"]] = counts.get(r["set"], 0) + 1
    print(json.dumps(counts, sort_keys=True), "k1 commits:", len(shas))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
