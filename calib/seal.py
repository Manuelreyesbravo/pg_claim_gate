#!/usr/bin/env python3
# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Stage seal gate: a stage is sealed only when every required capability negative ran and
passed and the results text is the rendering of the results files.

    python3 calib/seal.py negatives --out NEG.json     run tests.test_capability_negatives with
                                                       the opt-in variables set; per class:
                                                       pass, fail or NOT RUN (skipped)
    python3 calib/seal.py check --negatives NEG.json --results-txt FILE --k1 ... --k3 ...
                                [--set NAME=PATH ...]  exit 0 and print SEALABLE, or exit 1
                                                       with every refusal

E1 was sealed with the capability negatives NOT RUN; check refuses exactly that.
"""
from __future__ import annotations

import re
import argparse
import hashlib
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
# Round 16b (verify-r16 kit K4): the K1 oracle negative's registered selection (P7: kept by
# the decision of 2026-11-07); the seal check compares the summary with it, never trusts the
# summary's own counts.
K1_SELECTION = os.path.join(HERE, "negatives", "k1_selection.json")
K1_SELECTION_CASES = 36
K1_SELECTION_SHA12 = "7a1832fa0e79"
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

# test classes of tests/test_capability_negatives.py that a seal requires
REQUIRED_NEGATIVES = (
    "ExecLockdownNegative", "UnprivilegedDefaultNegative", "VerifyRulesNegative",
    "OracleRulesNegative", "SandboxNegative", "K1OracleNegative", "HostLoopbackControls",
)
_DRIVER = r"""
import json, sys, unittest
sys.path.insert(0, ".")
suite = unittest.defaultTestLoader.loadTestsFromName("tests.test_capability_negatives")
res = unittest.TestResult()
suite.run(res)
out = {"failures": [t.id() for t, _ in res.failures], "errors": [t.id() for t, _ in res.errors],
       "skipped": [[t.id(), why] for t, why in res.skipped], "ran": res.testsRun}
def ids(s):
    for x in s:
        if isinstance(x, unittest.TestSuite):
            yield from ids(x)
        else:
            yield x.id()
out["tests"] = list(ids(suite))
json.dump(out, sys.stdout)
"""


_CLASS_LEVEL_RE = re.compile(r"^(?:setUpClass|tearDownClass|setUpModule|tearDownModule) "
                             r"\((?P<target>[\w.]+)\)$")


def _class_of(test_id: str) -> tuple[str, str]:
    """(level, name) for a unittest id: ("test", class) for a test; ("class", class) for a
    class-level fixture id such as 'setUpClass (tests.mod.Cls)'; ("module", module) for a
    module-level one. The fixture ids name their target in parentheses."""
    m = _CLASS_LEVEL_RE.match(test_id)
    if m:
        target = m.group("target").split(".")[-1]
        return ("module" if test_id.startswith(("setUpModule", "tearDownModule"))
                else "class"), target
    parts = test_id.split(".")
    return "test", parts[-2] if len(parts) >= 3 else test_id


def classify(run: dict) -> dict:
    """class name -> pass | fail | NOT RUN, from one unittest run record. A class skipped or
    errored as a whole (setUpClass, setUpModule) ran none of its tests: NOT RUN or fail, never
    pass, although its test ids are listed as loaded."""
    bad = set(run.get("failures", [])) | set(run.get("errors", []))
    skipped = {t for t, _ in run.get("skipped", [])}
    per: dict[str, list] = {}
    module_of: dict[str, str] = {}
    for t in run.get("tests", []):
        _, cls = _class_of(t)
        per.setdefault(cls, []).append(t)
        parts = t.split(".")
        if len(parts) >= 3:
            module_of[cls] = parts[-3]
    whole_bad, whole_skip = set(), set()
    for t in bad | skipped:
        level, name = _class_of(t)
        if level == "test":
            per.setdefault(name, []).append(t)
            continue
        hit = {name} if level == "class" else {c for c, mod in module_of.items() if mod == name}
        if level == "class":
            per.setdefault(name, [])
        (whole_bad if t in bad else whole_skip).update(hit)
    out = {}
    for cls, ts in per.items():
        if cls in whole_bad or any(t in bad for t in ts):
            out[cls] = "fail"
        elif cls in whole_skip or (ts and all(t in skipped for t in ts)):
            out[cls] = "NOT RUN"
        elif not ts:
            out[cls] = "NOT RUN"
        else:
            out[cls] = "pass"
    return out


def k1_oracle_refusals(summary: dict | None) -> list[str]:
    """Round 16 (decision of 2026-11-07): the K1 oracle negative's own record. Refused when it
    is missing, when its vacuity guard refused, when the not-evaluable cases exceed the bound
    k1_oracle.py declares, or when the disclosure line is missing."""
    if summary is None:
        return ["K1 oracle negative: no summary.json (NOT RUN)"]
    s = summary.get("summary", summary)
    # the bound is read from k1_oracle.py's text (that module imports the package and the
    # K1 runner; the seal check only needs the declared number)
    with open(os.path.join(HERE, "negatives", "k1_oracle.py")) as f:
        src = f.read()
    bound = re.search(r"^MAX_NOT_EVALUABLE_FRACTION = ([0-9.]+)$", src, re.M)
    out = []
    sel, ev = s.get("selected"), s.get("evaluated")
    ne = s.get("not_evaluable")
    if not isinstance(sel, int) or not isinstance(ev, int) or not isinstance(ne, list):
        return ["K1 oracle negative: summary has no selected / evaluated / not_evaluable counts"]
    if bound is None:
        return ["K1 oracle negative: k1_oracle.py declares no MAX_NOT_EVALUABLE_FRACTION"]
    limit = int(float(bound.group(1)) * sel)
    if ev == 0:
        out.append(f"K1 oracle negative: no case of {sel} evaluable")
    if len(ne) > limit:
        out.append(f"K1 oracle negative: {len(ne)} of {sel} not evaluable (bound {limit})")
    if ev + len(ne) != sel:
        out.append(f"K1 oracle negative: {ev} evaluated + {len(ne)} not evaluable != {sel}")
    try:
        with open(K1_SELECTION, "rb") as f:
            raw = f.read()
        n_reg, sha_reg = len(json.loads(raw)["cases"]), hashlib.sha256(raw).hexdigest()
    except (OSError, ValueError, KeyError, TypeError) as e:
        return out + [f"K1 oracle negative: registered selection unreadable ({e})"[:300]]
    if not sha_reg.startswith(K1_SELECTION_SHA12) or n_reg != K1_SELECTION_CASES:
        out.append(f"K1 oracle negative: registered selection is {sha_reg[:12]} with {n_reg} "
                   f"cases, not {K1_SELECTION_SHA12} with {K1_SELECTION_CASES}")
    if sel != n_reg:
        out.append(f"K1 oracle negative: summary says {sel} selected, the registered "
                   f"selection has {n_reg}")
    if s.get("selection_sha256") != sha_reg:
        out.append(f"K1 oracle negative: summary selection "
                   f"{str(s.get('selection_sha256'))[:12]} is not the registered {sha_reg[:12]}")
    if s.get("vacuity_refusal"):
        out.append(f"K1 oracle negative: vacuity guard: {s['vacuity_refusal']}")
    if not s.get("disclosure"):
        out.append("K1 oracle negative: no disclosure line")
    return out


def refusals(neg_status: dict | None, text_diff: list[str] | None = None,
             k1_summary: dict | None | bool = False) -> list[str]:
    """Every reason not to seal; empty = sealable. k1_summary: the K1 oracle negative's
    summary.json (round 16); False = not given (older callers), None = given but missing."""
    out = []
    if neg_status is None:
        out.append("capability negatives: NOT RUN (no record)")
        neg_status = {}
    for c in REQUIRED_NEGATIVES:
        st = neg_status.get(c, "NOT RUN")
        if st != "pass":
            out.append(f"capability negative {c}: {st}")
    if text_diff is None:
        out.append("results text: not compared")
    elif text_diff:
        out.append(f"results text differs from its rendering ({len(text_diff)} diff lines)")
    if k1_summary is not False:
        out += k1_oracle_refusals(k1_summary)
    return out


def run_negatives(out_path: str) -> dict:
    env = dict(os.environ, PCG_NEGATIVES_HOST="1", PCG_NEGATIVES_K1="1")
    p = subprocess.run([sys.executable, "-c", _DRIVER], cwd=ROOT, env=env,
                       capture_output=True, text=True)
    try:
        run = json.loads(p.stdout)
    except ValueError:
        run = {"tests": [], "errors": ["driver"], "stderr": p.stderr[-4000:]}
    rec = {"utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "run": run,
           "status": classify(run)}
    with open(out_path, "w") as f:
        json.dump(rec, f, indent=1, sort_keys=True)
        f.write("\n")
    return rec


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=["negatives", "check"])
    ap.add_argument("--out")
    ap.add_argument("--negatives")
    ap.add_argument("--results-txt")
    ap.add_argument("--k1")
    ap.add_argument("--k3")
    ap.add_argument("--set", action="append", default=[])
    ap.add_argument("--k1-oracle", help="summary.json of the K1 oracle negative (round 16)")
    a = ap.parse_args(argv)
    if a.cmd == "negatives":
        rec = run_negatives(a.out or os.path.join(HERE, "negatives", "status.json"))
        for c, st in sorted(rec["status"].items()):
            print(f"{st:8s} {c}")
        return 0 if not refusals(rec["status"], []) else 1
    import results_txt
    neg = None
    if a.negatives and os.path.exists(a.negatives):
        with open(a.negatives) as f:
            neg = json.load(f).get("status")
    diff = None
    if a.results_txt and a.k1 and a.k3:
        with open(a.k1) as f:
            k1 = json.load(f)
        with open(a.k3) as f:
            k3 = json.load(f)
        with open(a.results_txt) as f:
            diff = results_txt.check(f.read(), k1, k3, results_txt._sets(a.set))
    k1s: dict | None | bool = False
    if a.k1_oracle:
        k1s = None
        if os.path.exists(a.k1_oracle):
            with open(a.k1_oracle) as f:
                k1s = json.load(f)
    r = refusals(neg, diff, k1s)
    for x in r:
        print("REFUSED  " + x)
    print("SEALABLE" if not r else "NOT SEALABLE")
    return 0 if not r else 1


if __name__ == "__main__":
    sys.exit(main())
