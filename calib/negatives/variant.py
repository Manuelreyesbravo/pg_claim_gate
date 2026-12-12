# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Throwaway copies of the package with one capability taken away (stdlib only).

A variant is a copy of the repository files the suites need (package, tests, bin, schema,
examples, calib/k1_build.py and calib/cases) with some files swapped or patched. The
repository itself is never edited: every negative runs against a copy under
``$PCG_HOME/neg/variants/<name>``.

``run_unittest`` runs named test ids inside a variant in a separate ``python3 -I`` process and
returns the outcome of every test, so a caller can tell WHICH controls failed.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
PCG_HOME = os.path.abspath(os.path.expanduser(os.environ.get("PCG_HOME",
                                                             "~/lab-pg/report-gate")))
# Round 16 (B6): PCG_NEG_HOME puts the negatives' artifacts (results, variants, copies) where
# the caller says; the outside kit sets it to <stamp>/neg so they carry the run's provenance.
NEG_HOME = os.path.abspath(os.path.expanduser(os.environ.get("PCG_NEG_HOME")
                                              or os.path.join(PCG_HOME, "neg")))
VARIANTS = os.path.join(NEG_HOME, "variants")
# What a suite may read from the repository root.
COPY = ["pg_claim_gate", "tests", "bin", "claim.schema.json", "examples", "contract.md",
        os.path.join("calib", "k1_build.py"), os.path.join("calib", "cases"),
        os.path.join("calib", "negatives"),
        # E2 targets (WP12 open issue): the E2 builders and the sets they rebuild
        os.path.join("calib", "k1"), os.path.join("calib", "k3e2"), os.path.join("calib", "k2"),
        os.path.join("calib", "k1patch_build.py"), os.path.join("calib", "k3e2_build.py"),
        os.path.join("calib", "k2_build.py"), os.path.join("calib", "k3_build.py"),
        os.path.join("calib", "k1_run.py"), os.path.join("calib", "registry.py"),
        os.path.join("calib", "e2_run.py"),          # tests/test_lens_r4.py (round 2)
        os.path.join("calib", "k1e2"),               # tests/test_r5_e2.py (r5 sync)
        os.path.join("calib", "e2_campaign.py"), os.path.join("calib", "e2_pilots.py"),
        ".gitignore", "LICENSE"]
_IGNORE = shutil.ignore_patterns("__pycache__", "*.pyc", ".canary", "runs")


class PatchError(RuntimeError):
    """A patch did not apply exactly once: the mutant would not be the one described."""


def replace_once(text: str, old: str, new: str) -> str:
    n = text.count(old)
    if n != 1:
        raise PatchError(f"expected exactly one occurrence, found {n}: {old[:80]!r}")
    return text.replace(old, new)


def make_variant(name: str, swaps: dict | None = None) -> str:
    """Copy the repository into VARIANTS/<name> and apply ``swaps``:
    {relative path: source file path (str) | (old, new) | [(old, new), ...]}.
    Returns the variant root. An existing variant of that name is replaced."""
    root = os.path.join(VARIANTS, name)
    if os.path.isdir(root):
        shutil.rmtree(root)
    os.makedirs(os.path.join(root, "calib"), exist_ok=True)
    for rel in COPY:
        src, dst = os.path.join(REPO, rel), os.path.join(root, rel)
        if os.path.isdir(src):
            shutil.copytree(src, dst, ignore=_IGNORE)
        elif os.path.exists(src):
            shutil.copy2(src, dst)
    for rel, how in (swaps or {}).items():
        dst = os.path.join(root, rel)
        if isinstance(how, str):
            shutil.copyfile(how, dst)
            continue
        pairs = [how] if isinstance(how, tuple) else list(how)
        with open(dst, encoding="utf-8") as f:
            text = f.read()
        for old, new in pairs:
            text = replace_once(text, old, new)
        with open(dst, "w", encoding="utf-8") as f:
            f.write(text)
    return root


def file_diff(name: str, rel: str) -> str:
    """Unified diff of one file of a variant against the repository (for the report)."""
    import difflib
    with open(os.path.join(REPO, rel), encoding="utf-8") as f:
        a = f.read().splitlines(keepends=True)
    with open(os.path.join(VARIANTS, name, rel), encoding="utf-8") as f:
        b = f.read().splitlines(keepends=True)
    return "".join(difflib.unified_diff(a, b, f"repo/{rel}", f"{name}/{rel}", n=1))


# A test id's outcome: ok | FAIL | ERROR | skip | expected_failure | unexpected_success.
_DRIVER = r"""
import json, sys, unittest
root, out, ids = sys.argv[1], sys.argv[2], sys.argv[3:]
sys.path.insert(0, root)
pre = __import__("os").environ.get("PCG_NEG_PRELOAD")
if pre:
    exec(compile(open(pre).read(), pre, "exec"), {"__name__": "pcg_neg_preload", "ROOT": root})
res = {}
class R(unittest.TextTestResult):
    def addSuccess(self, t): super().addSuccess(t); res[t.id()] = {"outcome": "ok"}
    def addFailure(self, t, e):
        super().addFailure(t, e); res[t.id()] = {"outcome": "FAIL",
                                                  "why": self._exc_info_to_string(e, t)[-1500:]}
    def addError(self, t, e):
        super().addError(t, e); res[t.id()] = {"outcome": "ERROR",
                                                "why": self._exc_info_to_string(e, t)[-1500:]}
    def addSkip(self, t, r): super().addSkip(t, r); res[t.id()] = {"outcome": "skip", "why": r}
    def addSubTest(self, t, st, e):
        # a test that fails only inside a subTest gets no addFailure: record it on the test
        super().addSubTest(t, st, e)
        if e is not None:
            kind = "FAIL" if issubclass(e[0], t.failureException) else "ERROR"
            res[t.id()] = {"outcome": kind, "why": (str(st) + ": "
                                                    + self._exc_info_to_string(e, t))[-1500:]}
    def stopTest(self, t):
        super().stopTest(t)
        hook = sys.modules.get("pcg_neg_hooks")
        if hook is not None:
            hook.after_test(t.id())
suite = unittest.defaultTestLoader.loadTestsFromNames(ids)
unittest.TextTestRunner(stream=sys.stderr, verbosity=2, resultclass=R).run(suite)
with open(out, "w") as f:
    json.dump(res, f, indent=1, sort_keys=True)
"""


# Round r17i: the per-run budget was 840 s. On night A 20261110T160405Z the host ran ~2.6x slower
# than earlier the same night (suite.test_oracles 448 s; the K1 oracle negatives 2.5 h), and
# oracle_units' run of tests.test_oracles on the current copy reached 840 s after 36 of its 65
# tests: TimeoutExpired in OracleRulesNegative.setUpClass, a FAIL that closed G1. On night
# 20261109T162403Z the same module took 1171 s in its suite step. The budget is a guard against a
# hung run, never a verdict (a timeout is an error, not a mutant's failure), so it is sized for a
# loaded host: 3600 s, still far inside the negatives step's 28800 s.
RUN_TIMEOUT_S = 3600


def run_unittest(root: str, ids: list[str], *, out_json: str, env: dict | None = None,
                 timeout_s: float = RUN_TIMEOUT_S, log_path: str | None = None) -> dict:
    """Run test ids inside a variant; return {"rc", "tests": {id: {"outcome", "why"}}}."""
    drv = os.path.join(NEG_HOME, "unittest_driver.py")
    os.makedirs(NEG_HOME, exist_ok=True)
    with open(drv, "w") as f:
        f.write(_DRIVER)
    if os.path.exists(out_json):
        os.unlink(out_json)
    e = {**os.environ, **(env or {})}
    with open(log_path or os.devnull, "w") as log:
        p = subprocess.run([sys.executable, "-I", "-B", drv, root, out_json, *ids], cwd=root, env=e,
                           stdout=log, stderr=subprocess.STDOUT, timeout=timeout_s)
    tests = {}
    if os.path.exists(out_json):
        with open(out_json) as f:
            tests = json.load(f)
    return {"rc": p.returncode, "tests": tests}


def failing(result: dict) -> list[str]:
    return sorted(t for t, v in result["tests"].items() if v["outcome"] in ("FAIL", "ERROR"))


def passing(result: dict) -> list[str]:
    return sorted(t for t, v in result["tests"].items() if v["outcome"] == "ok")
