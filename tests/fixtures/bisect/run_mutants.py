# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Run each WP7 mutant (mutants.json, shape {capability, what, swaps: {file: [old, new]}},
replace-once) on a copy of the tree and report which tests fail. A mutant whose tests all pass
is a test gap. Usage: python3 -I run_mutants.py <tree> <scratch dir>   (never edits <tree>)."""
import json
import os
import re
import shutil
import subprocess
import sys

MODS = ["tests.test_bisect", "tests.test_grid"]


def copy(tree, dest):
    shutil.rmtree(dest, ignore_errors=True)
    os.makedirs(dest)
    for d in ("pg_claim_gate", "tests"):
        shutil.copytree(os.path.join(tree, d), os.path.join(dest, d), symlinks=True)


def run(dest):
    r = subprocess.run([sys.executable, "-m", "unittest", *MODS], cwd=dest, timeout=300,
                       capture_output=True, text=True)
    failed = sorted(set(re.findall(r"^(?:FAIL|ERROR): (\w+)", r.stderr, re.M)))
    return r.returncode, failed, r.stderr.strip().splitlines()[-1:]


def main(tree, scratch):
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "mutants.json")) as f:
        muts = json.load(f)
    base = os.path.join(scratch, "unmutated")
    copy(tree, base)
    rc, failed, last = run(base)
    print(f"unmutated: rc={rc} failed={failed} {last}")
    gaps = 0
    for name, m in muts.items():
        dest = os.path.join(scratch, name)
        copy(tree, dest)
        for rel, (old, new) in m["swaps"].items():
            p = os.path.join(dest, rel)
            with open(p) as f:
                s = f.read()
            assert s.count(old) == 1, f"{name}: swap text not found exactly once in {rel}"
            with open(p, "w") as f:
                f.write(s.replace(old, new, 1))
        rc, failed, last = run(dest)
        gaps += rc == 0
        print(f"{name}: rc={rc} {'KILLED' if rc else 'SURVIVED'} failed={failed} {last}")
        shutil.rmtree(dest, ignore_errors=True)
    shutil.rmtree(base, ignore_errors=True)
    print(f"survivors: {gaps} of {len(muts)}")
    return 1 if gaps else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
