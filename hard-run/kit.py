#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Helpers of the out-of-jail kit (hard-run/afuera.sh). Stdlib only.

    kit.py manifest write ROOT OUT        sha256 manifest of the tree (see TREE RULES)
    kit.py manifest check ROOT MANIFEST   exit 0 when the tree is the manifest, else 1 + diff
    kit.py unit OUT.json NAME...          run unittest names; one record per test (never
                                          stops at a failure); exit 0 when OUT.json is written
    kit.py unit2seal UNIT.json OUT.json   unit records of tests.test_capability_negatives ->
                                          the per-class record calib/seal.py check reads
    kit.py expect OUT.json DIR ID...      every test under each ID (module, class or test id)
                                          must PASS in the unit records of DIR; a skip fails
    kit.py summary STAMPDIR               write STAMPDIR/summary.txt (PASS/FAIL/NOT RUN per item,
                                          SCOPE REVIEW and the SEALABLE verdict, round 11)
    kit.py status STAMPDIR                one line per step: pending, started, or rc and the
                                          step's test counts from its unit record (round 9)
    kit.py nice                           the host's nice state for this user (read only: /proc
                                          and getpriority); exit 1 when the kit would be starved

TREE RULES: every regular file under ROOT except calib/<set>/runs/ (calibration runs: the
sealed E1 runs have their own check, e1/verificado.sha256), tests/.canary/ (a test artifact), the
root's .git/ and the manifest itself. Round 14 (NEW-A13-1, NEW-R13-3): __pycache__/ and *.pyc
are files like any other, so bytecode written into the tree after its manifest is a difference
(an extra file is a mismatch, the file LIST is compared, not only the hashes), and manifest write
refuses a tree that holds bytecode. calib/<set>/runs-started.log is append-only by design
(calib/registry.py note_run): its recorded bytes must still be its prefix, and it may appear
when it was absent. Any other new, missing or changed file is a difference.

Test outcome rules (per test, never per class): pass -> PASS; failure, error or unexpected
success -> FAIL; a skip whose reason says the sandbox refused or BLOCKED_OUTSIDE_JAIL -> FAIL
(outside the jail such a skip means the sandbox did not run), unless the reason says the test
is opt-in (podman without --podman); any other skip -> NOT RUN with its reason. Nothing that
did not run is ever counted as passed.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import math
import os
import re
import sys
import time
import traceback
import unittest

MANIFEST_NAME = "hard-run/tree.sha256"
APPEND_ONLY = ("calib/*/runs-started.log",)
JAIL_RE = re.compile(r"BLOCKED_OUTSIDE_JAIL|sandbox refused|sandbox cannot start|"
                     r"sandbox.s PID 1|uid_map")


# ------------------------------------------------------------------ manifest
# Round 14: the only paths a manifest leaves out (documented run dirs); nothing else, bytecode
# included, is ever skipped
SKIPPED_DIRS = (".git", "tests/.canary")


def _skip_dir(rel: str) -> bool:
    parts = rel.split("/")
    if rel in SKIPPED_DIRS:
        return True
    return len(parts) == 3 and parts[0] == "calib" and parts[2] == "runs"


def bytecode(rel: str) -> bool:
    """A Python bytecode path (round 14: never skipped, so it shows up as a difference)."""
    return rel.endswith(".pyc") or "__pycache__" in rel.split("/")


def _append_only(rel: str) -> bool:
    return any(fnmatch.fnmatchcase(rel, p) for p in APPEND_ONLY)


def tree_files(root: str) -> list[str]:
    out = []
    for d, dirs, files in os.walk(root):
        rd = os.path.relpath(d, root)
        rd = "" if rd == "." else rd
        dirs[:] = sorted(x for x in dirs if not _skip_dir(f"{rd}/{x}".lstrip("/")))
        for f in files:
            rel = f"{rd}/{f}".lstrip("/")
            if rel == MANIFEST_NAME:
                continue
            p = os.path.join(d, f)
            if os.path.isfile(p) and not os.path.islink(p):
                out.append(rel)
            elif os.path.islink(p):
                out.append(rel)            # a symlink is recorded by its target text
    return sorted(out)


def _sha(path: str, limit: int | None = None) -> str:
    h = hashlib.sha256()
    if os.path.islink(path):
        h.update(b"symlink:" + os.readlink(path).encode())
        return h.hexdigest()
    with open(path, "rb") as f:
        left = limit
        while True:
            n = 1 << 20 if left is None else min(1 << 20, left)
            if n == 0:
                break
            b = f.read(n)
            if not b:
                break
            h.update(b)
            if left is not None:
                left -= len(b)
    return h.hexdigest()


def manifest_write(root: str, out: str) -> int:
    root = os.path.abspath(root)
    bad = [r for r in tree_files(root) if bytecode(r)]
    if bad:
        print(f"REFUSED: {len(bad)} bytecode file(s) in the tree (e.g. {bad[0]}); remove "
              "__pycache__/ and *.pyc first: a manifest never records bytecode", file=sys.stderr)
        return 1
    lines = [f"# pg_claim_gate tree manifest; root: the directory above hard-run; written "
             f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
             "# format: sha256sum lines; '# prefix SIZE SHA256 PATH' = append-only file"]
    n = 0
    for rel in tree_files(root):
        p = os.path.join(root, rel)
        if _append_only(rel):
            lines.append(f"# prefix {os.path.getsize(p)} {_sha(p)} {rel}")
        else:
            lines.append(f"{_sha(p)}  {rel}")
        n += 1
    tmp = out + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, out)
    print(f"manifest: {n} files -> {out}")
    return 0


def manifest_read(path: str) -> tuple[dict, dict]:
    exact, prefix = {}, {}
    with open(path) as f:
        for ln in f:
            ln = ln.rstrip("\n")
            if ln.startswith("# prefix "):
                _, _, size, sha, rel = ln.split(" ", 4)
                prefix[rel] = (int(size), sha)
            elif ln and not ln.startswith("#"):
                sha, rel = ln.split("  ", 1)
                exact[rel] = sha
    return exact, prefix


def manifest_diff(root: str, manifest: str) -> list[str]:
    root = os.path.abspath(root)
    exact, prefix = manifest_read(manifest)
    have = set(tree_files(root))
    diff = []
    for rel, sha in sorted(exact.items()):
        p = os.path.join(root, rel)
        if rel not in have:
            diff.append(f"missing  {rel}")
        elif _sha(p) != sha:
            diff.append(f"changed  {rel}")
    for rel, (size, sha) in sorted(prefix.items()):
        p = os.path.join(root, rel)
        if rel not in have:
            diff.append(f"missing  {rel}")
        elif os.path.getsize(p) < size or _sha(p, size) != sha:
            diff.append(f"changed  {rel} (append-only file: recorded bytes are not its prefix)")
    for rel in sorted(have - set(exact) - set(prefix)):
        if not _append_only(rel):
            diff.append(f"new      {rel}")
    return diff


def manifest_check(root: str, manifest: str) -> int:
    if not os.path.exists(manifest):
        print(f"MANIFEST MISSING: {manifest}")
        return 1
    d = manifest_diff(root, manifest)
    if not d:
        print(f"TREE OK: {os.path.abspath(root)} is the manifest {manifest}")
        return 0
    print(f"TREE DIFFERS from {manifest} ({len(d)} differences):")
    for x in d[:60]:
        print("  " + x)
    if len(d) > 60:
        print(f"  ... {len(d) - 60} more")
    return 1


# ------------------------------------------------------------------ unit records
class _Rec(unittest.TextTestResult):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.records: list[dict] = []
        self._t0: dict[str, float] = {}

    def startTest(self, test):
        self._t0[test.id()] = time.monotonic()
        super().startTest(test)

    def _add(self, test, outcome: str, detail: str = "") -> None:
        tid = test.id()
        self.records.append({"id": tid, "outcome": outcome, "detail": detail[-3000:],
                             "wall_s": round(time.monotonic() - self._t0.get(tid, time.monotonic()),
                                             2)})

    def addSuccess(self, test):
        super().addSuccess(test)
        self._add(test, "pass")

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._add(test, "fail", "".join(traceback.format_exception(*err)))

    def addError(self, test, err):
        super().addError(test, err)
        self._add(test, "error", "".join(traceback.format_exception(*err)))

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self._add(test, "skip", str(reason))

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self._add(test, "xfail")

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self._add(test, "upass")

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is not None:
            kind = "fail" if issubclass(err[0], test.failureException) else "error"
            self._add(subtest, kind, "".join(traceback.format_exception(*err)))


def _write_json(path: str, obj) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path + ".tmp", "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
        f.write("\n")
    os.replace(path + ".tmp", path)


def unit(out: str, names: list[str]) -> int:
    root = os.getcwd()
    if root not in sys.path:
        sys.path.insert(0, root)
    t0 = time.time()
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    load_errors = []
    for n in names:
        try:
            suite.addTests(loader.loadTestsFromName(n))
        except Exception as e:  # noqa: BLE001 - recorded as a failure of that name
            load_errors.append({"id": n, "outcome": "error",
                                "detail": f"cannot load: {type(e).__name__}: {e}", "wall_s": 0})
    for e in loader.errors:
        load_errors.append({"id": "loader", "outcome": "error", "detail": e[-3000:], "wall_s": 0})
    runner = unittest.TextTestRunner(stream=sys.stdout, verbosity=2, resultclass=_Rec)
    res = runner.run(suite)
    recs = load_errors + res.records
    # round 10 (R9-V5): named warnings of passing tests (tests/_kitwarn.py), if any test used it
    kw = sys.modules.get("tests._kitwarn")
    warnings = [dict(w) for w in getattr(kw, "WARNINGS", [])]
    env = {k: v for k, v in os.environ.items()
           if k.startswith("PCG_") and k != "PCG_VERDICT_KEY"}
    _write_json(out, {"names": names, "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                                   time.gmtime(t0)),
                      "wall_s": round(time.time() - t0, 1), "env": env, "tests": recs,
                      "warnings": warnings})
    return 0


def unit2seal(unit_json: str, out: str, root: str) -> int:
    """Unit records of tests.test_capability_negatives -> the record calib/seal.py negatives
    writes ({"run": ..., "status": per-class}), with seal.py's own classify(). seal.py's driver
    lists the test ids after suite.run(), when unittest has already dropped them (TestSuite
    cleanup leaves None), so on Python >= 3.4 it crashes and records nothing; this keeps the
    ids from the run itself."""
    sys.path.insert(0, os.path.join(root, "calib"))
    import seal  # noqa: E402 - the calib package's own classifier
    with open(unit_json) as f:
        recs = json.load(f).get("tests", [])
    run = {"tests": [], "failures": [], "errors": [], "skipped": [], "ran": 0}
    for r in recs:
        tid = r["id"]
        m = re.match(r"^\w+ \(([\w.]+)\)$", tid)
        if not m:
            run["tests"].append(tid)
            run["ran"] += r["outcome"] != "skip"
        if r["outcome"] in ("fail", "upass"):
            run["failures"].append(tid)
        elif r["outcome"] == "error":
            run["errors"].append(tid)
        elif r["outcome"] == "skip":
            run["skipped"].append([tid, r.get("detail", "")])
    rec = {"utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "run": run,
           "status": seal.classify(run), "made_by": "hard-run/kit.py unit2seal"}
    _write_json(out, rec)
    for c, st in sorted(rec["status"].items()):
        print(f"{st:8s} {c}")
    return 0


def verdict_of(rec: dict) -> tuple[str, str]:
    o = rec["outcome"]
    if o in ("pass", "xfail"):
        return "PASS", ""
    if o == "skip":
        why = rec.get("detail", "")
        if "opt-in" in why:
            # a deliberate opt-in (podman) that this run did not enable: not a jail refusal
            return "NOT RUN", why.splitlines()[0][:150]
        if JAIL_RE.search(why):
            return "FAIL", "skipped because the sandbox refused: " + why.splitlines()[0][:150]
        return "NOT RUN", why.splitlines()[0][:150] if why else "skipped"
    return "FAIL", (rec.get("detail", "").strip().splitlines() or [o])[-1][:150]


def read_record(path: str) -> tuple[dict | None, str]:
    """(record, '') for a unit record that is a JSON object whose "tests" is a list of objects,
    each with a string "id" and "outcome" (and "warnings", when present, a list of objects);
    else (None, why). Round 12 (F4): valid JSON that is not such an object (a list, [1], an
    entry without outcome) is an unreadable record, never a crash."""
    try:
        with open(path) as fh:
            d = json.load(fh)
    except FileNotFoundError:
        return None, "missing"
    except (OSError, ValueError) as e:
        return None, type(e).__name__
    if not isinstance(d, dict):
        return None, f"not a JSON object ({type(d).__name__})"
    tests = d.get("tests")
    if not isinstance(tests, list):
        return None, "no tests list"
    for t in tests:
        if not (isinstance(t, dict) and isinstance(t.get("id"), str)
                and isinstance(t.get("outcome"), str)):
            return None, "a test entry is not an object with id and outcome"
    w = d.get("warnings")
    if w is not None and not (isinstance(w, list) and all(isinstance(x, dict) for x in w)):
        return None, "warnings is not a list of objects"
    return d, ""


def load_units(d: str) -> list[dict]:
    out = []
    if not os.path.isdir(d):
        return out
    for f in sorted(os.listdir(d)):
        if f.endswith(".json"):
            rec, _why = read_record(os.path.join(d, f))
            if rec is not None:
                out.extend(rec["tests"])
    return out


def load_warnings(d: str) -> list[dict]:
    """The named warnings of every readable unit record under d (round 10, R9-V5)."""
    out = []
    if not os.path.isdir(d):
        return out
    for f in sorted(os.listdir(d)):
        if f.endswith(".json"):
            rec, _why = read_record(os.path.join(d, f))
            if rec is not None:
                out.extend(rec.get("warnings") or [])
    return out


_RAN_RE = re.compile(r"^Ran (\d+) tests? in \S+s$")


def log_ran(text: str) -> int | None:
    """N of the last 'Ran N tests in Xs' line of a unittest step log, or None."""
    n = None
    for ln in text.splitlines():
        m = _RAN_RE.match(ln.strip())
        if m:
            n = int(m.group(1))
    return n


def record_test_count(tests: list[dict]) -> int:
    """Tests a unit record covers: distinct ids, a subtest entry ('<id> (<params>)') counting
    as its parent test (unittest's 'Ran N' counts a test once, whatever its subtests)."""
    return len({str(t.get("id", "")).split(" (", 1)[0] for t in tests if isinstance(t, dict)})


def warning_lines(warnings: list[dict]) -> list[str]:
    """One line per named warning: 'WARN' (or 'KNOWN_WEAK' for a pre-declared weak negative),
    the name, the text and the test that reported it. Never PASS, never FAIL."""
    out = []
    for w in warnings:
        name = str(w.get("name", "?"))
        st = "KNOWN_WEAK" if name.startswith("KNOWN_WEAK ") else "WARN"
        if st == "KNOWN_WEAK":
            name = name[len("KNOWN_WEAK "):]
        out.append(f"{st:8s} {name.replace(' ', '_')}  {w.get('text', '')} "
                   f"[{w.get('id', '?')}]"[:600])
    return out


def _matches(test_id: str, want: str) -> bool:
    # setUpClass errors are reported as 'setUpClass (tests.mod.Cls)'
    m = re.match(r"^\w+ \(([\w.]+)\)$", test_id)
    tid = m.group(1) if m else test_id
    return tid == want or tid.startswith(want + ".")


def expect(out: str, d: str, ids: list[str]) -> int:
    recs = load_units(d)
    rows = []
    for w in ids:
        hit = [r for r in recs if _matches(r["id"], w)]
        if not hit:
            rows.append({"id": w, "status": "FAIL", "why": "not collected in any recorded run"})
            continue
        vs = [verdict_of(r) for r in hit]
        bad = [(r["id"], v, why) for r, (v, why) in zip(hit, vs) if v != "PASS"]
        if not bad:
            rows.append({"id": w, "status": "PASS", "why": f"{len(hit)} tests passed"})
        else:
            # a listed BLOCKED_OUTSIDE_JAIL test that did not run is a failure here
            rows.append({"id": w, "status": "FAIL",
                         "why": "; ".join(f"{i.split('.')[-1]}: {v} {why}"
                                          for i, v, why in bad[:4])[:400]})
    _write_json(out, {"rows": rows})
    return 0


# ------------------------------------------------------------------ status (round 9)
# steps whose kit.py unit record is STAMP/tests/<id>.json
_RECORD_STEPS = ("suite.", "negatives", "late.")


def step_record(stamp: str, sid: str) -> str | None:
    if sid.startswith(_RECORD_STEPS):
        return os.path.join(stamp, "tests", sid + ".json")
    return None


def step_counts(path: str) -> str:
    """'N tests: P pass, F fail, E error, S skip' from one unit record, plus a verdict word: a
    step's rc 0 says only that the step ran (kit.py unit returns 0 by design), not that its
    tests passed. A skip the kit counts as FAIL (a sandbox/jail refusal) is shown as such."""
    rec, why = read_record(path)
    if rec is None:
        return "no test record" if why == "missing" else f"unreadable test record ({why})"
    recs = rec["tests"]
    c = {"pass": 0, "fail": 0, "error": 0, "skip": 0}
    refused = 0
    for r in recs:
        o = r.get("outcome")
        if o in ("pass", "xfail"):
            c["pass"] += 1
        elif o in ("fail", "upass"):
            c["fail"] += 1
        elif o == "skip":
            c["skip"] += 1
            refused += verdict_of(r)[0] == "FAIL"
        else:
            c["error"] += 1
    s = (f"{len(recs)} tests: {c['pass']} pass, {c['fail']} fail, {c['error']} error, "
         f"{c['skip']} skip")
    if refused:
        s += f" ({refused} skip counted FAIL: sandbox refused)"
    bad = c["fail"] + c["error"] + refused
    return s + ("  FAILURES" if bad else ("  ok" if recs else "  EMPTY"))


def status_lines(stamp: str) -> list[str]:
    """One line per plan step: pending, started (and since when), or done with its rc and, for
    a step with a unit record, its test counts."""
    st = os.path.join(stamp, "state")
    out = []
    for ln in _read(os.path.join(stamp, "plan.tsv")).splitlines():
        sid = ln.split("\t", 1)[0]
        if not sid:
            continue
        rcp = os.path.join(st, sid + ".rc")
        if os.path.exists(rcp):
            s = f"rc {_read(rcp).strip()}"
            rec = step_record(stamp, sid)
            if rec:
                s += "; " + step_counts(rec)
        elif os.path.exists(os.path.join(st, sid + ".start")):
            s = f"started {_read(os.path.join(st, sid + '.start')).strip()}"
        else:
            s = "pending"
        out.append(f"  {sid:24s} {s}")
    return out


# ------------------------------------------------------------------ calibration figures
def checked_of(r: dict):
    """How many cases were checked, as the results file says (K1 keeps it per round)."""
    if "checked" in r:
        return r["checked"]
    rounds = r.get("rounds")
    if isinstance(rounds, list) and rounds and isinstance(rounds[-1], dict):
        return rounds[-1].get("checked")
    return None


def set_figures(path: str, cap: int = 40) -> list[str]:
    """Plain lines from a results.json: case and checked counts, then every figure of its
    headline (K1, K3) or rates (k-sets), copied, never recomputed; over-all and decided rates
    and their Wilson intervals are printed exactly as the file carries them."""
    try:
        with open(path) as f:
            r = json.load(f)
    except (OSError, ValueError) as e:
        return [f"results.json unreadable ({type(e).__name__})"]
    cases = r.get("cases", r.get("mutants", "NOT IN results.json"))
    if isinstance(cases, list):
        cases = len(cases)
    ch = checked_of(r)
    L = [f"cases {cases}, checked {ch if ch is not None else 'NOT IN results.json'}"]
    src = r.get("headline") if isinstance(r.get("headline"), dict) else r.get("rates")
    if not isinstance(src, dict):
        L.append("  rates: NOT IN results.json")
        src = {}
    for k in sorted(src):
        v = src[k]
        if isinstance(v, dict):
            for k2 in sorted(v):
                if not isinstance(v[k2], dict):
                    L.append(f"  {k}.{k2}: {json.dumps(v[k2])}")
        else:
            L.append(f"  {k}: {json.dumps(v)}")
    if r.get("outcomes"):
        L.append("  outcomes: " + json.dumps(r["outcomes"], sort_keys=True))
    if len(L) > cap:
        L = L[:cap] + [f"  ... {len(L) - cap} more lines in {path}"]
    return L


# ------------------------------------------------------------------ seal (round 11)
# One source of truth for "can this stamp be sealed": the rules of hard/side/ingest/ingest.py
# (kept as an independent cross-check) ported here, minus what only exists after the summary
# (FINISHED, summary.txt, the run markers: afuera.sh writes FINISHED after this step).
# D11-SKIP: the NOT RUN skips a complete outside run may carry, as (step, test id), read from
# the real stamp afuera-runs/20261106T172218Z (its 4 NOT RUN skips). Any other NOT RUN skip
# blocks SEALABLE: a test that did not run is never evidence.
KNOWN_NOT_RUN = {
    ("suite.test_builds", "tests.test_builds.CachedInstall.test_ref_is_resolved"):
        "no install of master's tip yet; late.test_builds runs it after the matrix",
    ("suite.test_builds", "tests.test_builds.CachedInstall.test_second_call_is_cached_and_fast"):
        "no install of master's tip yet; late.test_builds runs it after the matrix",
    ("suite.test_r3_runner",
     "tests.test_r3_runner.HybridLive.test_x20_native_code_positive_control_hybrid"):
        "HYBRID-only expectation; the E1 sandbox runs Outside.test_x20_native_code_is_contained",
    ("suite.test_r3_sandbox", "tests.test_r3_sandbox.PodmanLive.test_podman_contains_and_caps"):
        "podman is opt-in (--podman)",
}
CALIB_SETS = ("k1", "k1h", "k3", "k3forge", "k3steer", "kcrash", "kerror")
# HYBRID baselines (verdict logic only, E1 sandbox d5e03dae), recounted from raw verdict.json
# in freeze-e1.1e calib/recal/audit-r3.md section 3; (num, den). Same as ingest.py BASELINE.
BASELINE = {
    "k1": {"recall_all": (43, 56), "recall_decided": (43, 47)},
    "k1h": {"recall_all": (30, 40), "recall_decided": (30, 34)},
    "kcrash": {"recall_all": (34, 47), "recall_decided": (34, 47)},
    "kerror": {"recall_all": (9, 30), "recall_decided": (9, 18), "recall_oos_all": (4, 19)},
    "k3": {"accepted": (0, 116)},
}
# kerror cases seen before the HYBRID run (calib/recal_hybrid_report.py SEEN_BEFORE)
SEEN_BEFORE = {"kerror": {"720f0f89d696"}}
# unittest verbosity-2 lines of a step log: 'name (module.Class.name) ... ok'
_LOG_START = re.compile(r"^(\w+) \(([\w.]+)\) \.\.\. ?(.*)$")
_LOG_RESULT = re.compile(r"(?:^|\s)(ok|FAIL|ERROR|expected failure|unexpected success|"
                         r"skipped(?: .*)?)$")


def log_outcomes(text: str) -> list[dict]:
    """Per-test outcomes of a unittest verbosity-2 step log, for a record step whose unit
    record was never written (the step was interrupted): only tests whose result was printed."""
    lines = text.splitlines()
    out = []
    i = 0
    while i < len(lines):
        m = _LOG_START.match(lines[i])
        if not m:
            i += 1
            continue
        word, j, rest = None, i, m.group(3)
        while True:
            r = _LOG_RESULT.search(rest.rstrip())
            if r:
                word = r.group(1)
                break
            j += 1
            if j >= len(lines) or _LOG_START.match(lines[j]):
                break
            rest = lines[j]
        if word is not None:
            o = {"ok": "pass", "FAIL": "fail", "ERROR": "error", "expected failure": "xfail",
                 "unexpected success": "upass"}.get(word, "skip")
            out.append({"id": m.group(2), "outcome": o, "detail": word})
        i = j if j > i else i + 1
    return out


def stamp_tests(stamp: str, steps: list[str]) -> tuple[list[tuple[str, dict, str]], dict]:
    """([(step, test record, source)], {record step: state}). Source 'record' for the unit
    records under tests/ (the step is the file name), 'step log' for the tests a record step
    printed in state/<id>.log when its unit record is missing. State: 'record N' (N tests),
    'missing', 'unreadable (...)' or 'step log N'."""
    out, state = [], {}
    d = os.path.join(stamp, "tests")
    for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if not f.endswith(".json"):
            continue
        rec, why = read_record(os.path.join(d, f))
        if rec is None:
            state[f[:-5]] = f"unreadable ({why})"
            continue
        recs = rec["tests"]
        state[f[:-5]] = f"record {len(recs)}"
        out += [(f[:-5], r, "record") for r in recs]
    for sid in steps:
        if not sid.startswith(_RECORD_STEPS) or sid in state:
            continue
        lp = os.path.join(stamp, "state", sid + ".log")
        recs = log_outcomes(_read(lp)) if os.path.exists(lp) else []
        state[sid] = f"step log {len(recs)}" if os.path.exists(lp) else "missing"
        out += [(sid, r, "step log") for r in recs]
    return out, state


def record_shortfalls(stamp: str, steps: list[str], rec_state: dict) -> list[str]:
    """Round 12 (F5): record steps whose unit record covers fewer tests than their step log
    says ran ('Ran N tests'), or whose rc-0 step log has no 'Ran N tests' line at all. A record
    that lost a test never passes for complete."""
    out = []
    for sid in steps:
        if not sid.startswith(_RECORD_STEPS) or not rec_state.get(sid, "").startswith("record "):
            continue
        lp = os.path.join(stamp, "state", sid + ".log")
        if not os.path.exists(lp):
            continue
        ran = log_ran(_read(lp))
        rec, _why = read_record(os.path.join(stamp, "tests", sid + ".json"))
        if rec is None:
            continue
        have = record_test_count(rec["tests"])
        rcp = os.path.join(stamp, "state", sid + ".rc")
        rc0 = os.path.exists(rcp) and _read(rcp).strip() == "0"
        if ran is None and rc0:
            out.append(f"{sid}: step log has no 'Ran N tests' line")
        elif ran is not None and have < ran:
            out.append(f"{sid}: record {have} tests, step log ran {ran}")
    return out


def _truth(rows: list) -> tuple[int, int, int]:
    """(TP, FN, n) over checked rows (k1_run.rates counting): TP = F^ REPRODUCED,
    FN = F^ NOT_REPRODUCED, n = checked rows."""
    rows = [r for r in rows if isinstance(r, dict) and r.get("check")]
    tp = sum(1 for r in rows if r.get("F^") == "REPRODUCED")
    fn = sum(1 for r in rows if r.get("F^") == "NOT_REPRODUCED")
    return tp, fn, len(rows)


def _kerror_in_k1(tree: str | None) -> dict | None:
    try:
        with open(os.path.join(tree or "", "calib", "kerror", "selection.json")) as f:
            sel = json.load(f)
    except (OSError, ValueError):
        return None
    return {(c.get("id") or c.get("sha12")): bool(c.get("in_k1_sample"))
            for c in sel.get("cases") or []}


def calib_numbers(name: str, r: dict, tree: str | None) -> dict:
    """The headline figures of one results.json, recounted from its rows (never a rate)."""
    out = {}
    if name in ("k1", "k1h", "kcrash", "kerror"):
        rounds = r.get("rounds") if name == "k1" else None
        rows = (rounds[-1].get("rows", []) if isinstance(rounds, list) and rounds
                else r.get("rows", [])) or []
        tp, fn, n = _truth(rows)
        out["recall_all"], out["recall_decided"] = (tp, n), (tp, tp + fn)
        if name == "kerror":
            ink = _kerror_in_k1(tree)
            if ink is not None:
                seen = SEEN_BEFORE.get(name, set())
                oos = [x for x in rows if isinstance(x, dict)
                       and not ink.get(str(x.get("id") or x.get("sha12")))
                       and str(x.get("id") or x.get("sha12")) not in seen]
                t2, _f2, n2 = _truth(oos)
                out["recall_oos_all"] = (t2, n2)
    elif name == "k3":
        cl = r.get("classes") or {}
        acc = sum(int(v.get("accepted", 0)) for v in cl.values() if isinstance(v, dict))
        out["accepted"] = (acc, r.get("checked"))
    return out


def deltas(name: str, nums: dict) -> list[dict]:
    """Each figure against its HYBRID baseline: direction and whether it is better."""
    out = []
    for k, (bn, bd) in BASELINE.get(name, {}).items():
        if k not in nums:
            out.append({"figure": k, "baseline": (bn, bd), "run": None, "direction": "NOT RUN",
                        "better": None})
            continue
        n, d = nums[k]
        rr = n / d if d else None
        br = bn / bd if bd else None
        if (n, d) == (bn, bd):
            dirn = "same"
        elif rr is None or br is None:
            dirn = "undefined"
        elif abs(rr - br) < 1e-12:
            dirn = "same rate"
        else:
            dirn = "up" if rr > br else "down"
        better = None if dirn in ("same", "same rate", "undefined") else \
            ((dirn == "up") == (k != "accepted"))
        out.append({"figure": k, "baseline": (bn, bd), "run": (n, d), "direction": dirn,
                    "better": better})
    return out


def _delta_text(name: str, x: dict) -> str:
    bn, bd = x["baseline"]
    if x["run"] is None:
        return f"{name} {x['figure']}: NOT COMPUTED (HYBRID {bn}/{bd})"
    n, d = x["run"]
    tag = {True: " (better)", False: " (WORSE)"}.get(x["better"], "")
    den = "; denominator changed" if d != bd else ""
    return f"{name} {x['figure']}: {n}/{d} vs HYBRID {bn}/{bd}: {x['direction']}{tag}{den}"


# ------------------------------------------------------------------ summary
def _read(path: str) -> str:
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def summary(stamp: str) -> int:
    st = os.path.join(stamp, "state")
    L = [f"pg_claim_gate out-of-jail run {os.path.basename(stamp)}",
         f"written {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}", ""]
    man = os.path.join(stamp, "tree.sha256")
    if os.path.exists(man):
        exact, prefix = manifest_read(man)
        L.append(f"tree manifest: {man} sha256 {_sha(man)} ({len(exact)} files, "
                 f"{len(prefix)} append-only)")
    L.append("tree check at start: " + (_read(os.path.join(stamp, "tree-check.txt")).strip()
                                        .splitlines() or ["NOT RUN"])[0])
    L += ["", "== preflight"]
    pf = os.path.join(stamp, "preflight.tsv")
    if os.path.exists(pf):
        for ln in _read(pf).splitlines():
            parts = ln.split("\t")
            if len(parts) >= 3:
                L.append(f"{parts[0]:8s} preflight.{parts[1]}  {parts[2]}")
    else:
        L.append("NOT RUN  preflight")
    steps = []
    plan = os.path.join(stamp, "plan.tsv")
    for ln in _read(plan).splitlines():
        sid = ln.split("\t", 1)[0]
        if sid:
            steps.append(sid)
    count = {"PASS": 0, "FAIL": 0, "NOT RUN": 0}

    def put(status: str, item: str, why: str = "") -> None:
        count[status] = count.get(status, 0) + 1
        L.append(f"{status:8s} {item}" + (f"  {why}" if why else ""))

    def step_rc(sid: str) -> str | None:
        p = os.path.join(st, sid + ".rc")
        return _read(p).strip() if os.path.exists(p) else None

    L += ["", "== steps (rc of each chunk; a missing rc = NOT RUN or interrupted)"]
    for sid in steps:
        rc = step_rc(sid)
        if rc is None:
            put("NOT RUN", f"step {sid}", "no rc (not started, interrupted or skipped)")
        elif rc == "0":
            put("PASS", f"step {sid}", "rc 0")
        else:
            put("FAIL", f"step {sid}", f"rc {rc}")
    L += ["", "== tests (per test; BLOCKED_OUTSIDE_JAIL and sandbox-refused skips are FAIL;"
              " a NOT RUN skip outside the known list blocks SEALABLE, D11-SKIP)"]
    units, rec_state = stamp_tests(stamp, steps)
    failing, unknown_skips = [], []
    for sid, r, src in sorted(units, key=lambda x: (x[1].get("id", ""), x[0])):
        v, why = verdict_of(r)
        if v == "PASS":
            count["PASS"] += 1
            continue
        if v == "NOT RUN":
            if (sid, r["id"]) in KNOWN_NOT_RUN:
                why += f"  (known NOT RUN: {KNOWN_NOT_RUN[(sid, r['id'])]})"
            else:
                unknown_skips.append(r["id"])
                why += "  (NOT in the known NOT RUN list: blocks SEALABLE)"
        else:
            failing.append((r["id"], src))
        put(v, r["id"], why + ("  [from the step log: the step left no unit record]"
                               if src != "record" else ""))
    recs = [r for _s, r, src in units if src == "record"]
    npass = sum(1 for r in recs if verdict_of(r)[0] == "PASS")
    n_log = sum(1 for _s, _r, src in units if src != "record")
    L.append(f"tests recorded: {len(recs)}, PASS {npass} (passing tests are not listed one by "
             "one; see tests/*.json)" + (f"; {n_log} more read from interrupted step logs"
                                         if n_log else ""))
    L += ["", "== warnings (named by passing tests; never a failure, never hidden)"]
    wl = warning_lines(load_warnings(os.path.join(stamp, "tests")))
    L += wl or ["(none)"]
    L += ["", "== BLOCKED_OUTSIDE_JAIL list from the fix state (must all PASS)"]
    ex = os.path.join(stamp, "expect.json")
    if os.path.exists(ex):
        with open(ex) as f:
            for row in json.load(f)["rows"]:
                put(row["status"], "blocked " + row["id"], row["why"])
    else:
        put("NOT RUN", "blocked list", "expect step did not run")
    L += ["", "== capability negatives (calib/seal.py negatives, per class)"]
    neg = os.path.join(stamp, "neg", "negatives.seal.json")
    if os.path.exists(neg):
        with open(neg) as f:
            for c, s in sorted((json.load(f).get("status") or {}).items()):
                put({"pass": "PASS", "fail": "FAIL"}.get(s, "NOT RUN"), f"negative {c}", s)
    else:
        put("NOT RUN", "capability negatives")
    L += ["", "== calibration (figures copied from each results.json; in-sample unless the "
              "file says otherwise; nothing here is published)"]
    runs = os.path.join(stamp, "runs")
    tcl0 = (_read(os.path.join(stamp, "tree-check.txt")).strip().splitlines() or [""])[0]
    mt = re.match(r"^TREE OK: (\S+) is the manifest ", tcl0)
    tree = mt.group(1) if mt else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    calib_bad, scope = [], []
    for name in CALIB_SETS:
        rj = os.path.join(runs, name, "results.json")
        if not os.path.exists(rj):
            put("NOT RUN", f"calib {name}", "no results.json")
            calib_bad.append(f"calib {name}: no results.json")
            continue
        figs = set_figures(rj)
        try:
            with open(rj) as f:
                doc = json.load(f)
            checked = checked_of(doc)
        except (OSError, ValueError):
            doc, checked = None, None
        if not isinstance(doc, dict):
            put("FAIL", f"calib {name}", figs[0])
            calib_bad.append(f"calib {name}: results.json unreadable")
            continue
        if not checked:
            put("NOT RUN", f"calib {name}", "0 cases checked (" + figs[0] + ")")
            calib_bad.append(f"calib {name}: 0 cases checked")
        else:
            put("PASS", f"calib {name}", "report generated; " + figs[0])
        L += ["           " + x for x in figs[1:]]
        for x in deltas(name, calib_numbers(name, doc, tree)):
            L.append("           vs HYBRID: " + _delta_text(name, x))
            if x["better"] is False:
                scope.append(_delta_text(name, x))
            elif name == "k3" and x["run"] and x["run"][0] > 0:
                scope.append(_delta_text(name, x))
    matrix_bad = False
    if os.path.exists(os.path.join(runs, "k1", "results.json")):
        try:
            with open(os.path.join(runs, "k1", "results.json")) as f:
                mx = json.load(f).get("matrix")
            put("PASS" if mx else "NOT RUN", "calib k1 matrix",
                f"{len(mx)} cases" if mx else "no matrix entries in results.json")
            matrix_bad = not mx
        except (OSError, ValueError, AttributeError):
            put("NOT RUN", "calib k1 matrix")
            matrix_bad = True
    L += ["", "== reports (generated, then compared with their generator's check)"]
    report_bad = []
    for name, f in (("recal report-k1k3.md", "report-k1k3.md"),
                    ("recal report-new.md", "report-new.md"),
                    ("results.txt", "results.txt")):
        p = os.path.join(stamp, "reports", f)
        chk = _read(p + ".check").strip()
        if not os.path.exists(p):
            put("NOT RUN", name)
            report_bad.append(f"{name}: NOT RUN")
        elif chk.startswith("SAME"):
            put("PASS", name, chk.splitlines()[0][:120])
        else:
            put("FAIL", name, (chk.splitlines() or ["check not run"])[-1][:120])
            report_bad.append(f"{name}: FAIL")
    sc = _read(os.path.join(stamp, "reports", "seal-check.txt")).strip()
    if not sc:
        put("NOT RUN", "seal check")
    elif sc.splitlines()[-1] == "SEALABLE":
        put("PASS", "seal check", "SEALABLE")
    else:
        put("FAIL", "seal check", "; ".join(x for x in sc.splitlines()
                                            if x.startswith("REFUSED"))[:400])
    # ---- SEALABLE (round 11): every reason blocks; SCOPE REVIEW never does
    R = []
    if not tcl0.startswith("TREE OK"):
        R.append("tree check at start is not TREE OK" + (f" ({tcl0[:80]})" if tcl0 else ""))
    pfl = [ln.split("\t") for ln in _read(pf).splitlines() if len(ln.split("\t")) >= 3]
    if not pfl:
        R.append("no preflight record")
    bad_pf = [p[1] for p in pfl if p[0] == "FAIL"]
    if bad_pf:
        R.append("preflight FAIL: " + ", ".join(bad_pf))
    left = [s for s in steps if step_rc(s) != "0"]
    if left:
        R.append(f"{len(left)} of {len(steps)} steps without rc 0 (first: {left[0]})")
    norec = [s for s in steps if s.startswith(_RECORD_STEPS) and step_rc(s) == "0"
             and not (rec_state.get(s, "missing").startswith("record ")
                      and rec_state[s] != "record 0")]
    if norec:
        R.append(f"{len(norec)} test step(s) with rc 0 but no readable test record or 0 tests "
                 f"(first: {norec[0]}: {rec_state.get(norec[0], 'missing')})")
    short = record_shortfalls(stamp, steps, rec_state)
    if short:
        R.append(f"{len(short)} test record(s) with fewer tests than the step log ran (F5; "
                 f"first: {short[0]})")
    if failing:
        n_log = sum(1 for _i, src in failing if src != "record")
        R.append(f"{len(failing)} failing tests"
                 + (f" ({n_log} from an interrupted step's log)" if n_log else ""))
    if unknown_skips:
        R.append(f"{len(unknown_skips)} NOT RUN skip(s) outside the known list (D11-SKIP; "
                 f"first: {unknown_skips[0]})")
    if not os.path.exists(ex):
        R.append("expect.blocked: no expect.json")
    else:
        try:
            with open(ex) as f:
                rows = json.load(f)["rows"]
            nbad = sum(1 for r in rows if r.get("status") != "PASS")
            if nbad:
                R.append(f"expect.blocked: {nbad} of {len(rows)} rows not PASS")
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            R.append("expect.blocked: expect.json unreadable")
    if not os.path.exists(neg):
        R.append("capability negatives: no neg/negatives.seal.json")
    else:
        try:
            with open(neg) as f:
                badn = sorted(c for c, s in (json.load(f).get("status") or {}).items()
                              if s != "pass")
        except (OSError, ValueError, AttributeError):
            badn = ["(unreadable)"]
        if badn:
            R.append("capability negatives not pass: " + ", ".join(badn))
    R += calib_bad
    if matrix_bad:
        R.append("calib k1 matrix: no matrix entries")
    R += report_bad
    if not sc or sc.splitlines()[-1] != "SEALABLE":
        R.append("seal check: " + (sc.splitlines()[-1][:80] if sc else "NOT RUN"))
    head = [f"SCOPE REVIEW: {x}" for x in scope]
    if head:
        L[3:3] = head + ["(SCOPE REVIEW lines never block sealing; a human reads them first)",
                         ""]
    L += ["", f"TOTAL  PASS {count['PASS']}  FAIL {count['FAIL']}  NOT RUN {count['NOT RUN']}",
          f"WARNINGS {len(wl)} (listed under == warnings; not counted above)"]
    L += head
    L += ["SEALABLE: yes" if not R else "SEALABLE: no"] + [f"  - {x}" for x in R]
    L += ["Containment evidence comes only from this run of the hardened sandbox on this host."]
    out = os.path.join(stamp, "summary.txt")
    with open(out + ".tmp", "w") as f:
        f.write("\n".join(L) + "\n")
    os.replace(out + ".tmp", out)
    if os.path.exists(man):
        with open(man) as src, open(os.path.join(stamp, "summary.txt"), "a") as dst:
            dst.write("\n== tree sha256 manifest (" + man + ")\n")
            dst.write(src.read())
    print(f"summary: {out}  PASS {count['PASS']} FAIL {count['FAIL']} "
          f"NOT RUN {count['NOT RUN']}  SEALABLE {'no' if R else 'yes'}"
          + (f"  SCOPE REVIEW {len(head)}" if head else ""))
    return 0


# ------------------------------------------------------------------ host nice
RENICE_HINT = "sudo renice -n 0 -u {user}"
NICE_HIGH = 10          # a process at nice >= 10 counts as starved for this check


def _proc_nice(proc: str, pid: str) -> tuple[int, int] | None:
    """(uid, nice) of /proc/PID, or None when it is gone or unreadable. Read only."""
    try:
        with open(os.path.join(proc, pid, "stat")) as f:
            st = f.read()
        with open(os.path.join(proc, pid, "status")) as f:
            uid = next(int(ln.split()[1]) for ln in f if ln.startswith("Uid:"))
    except (OSError, StopIteration, ValueError, IndexError):
        return None
    # field 19 of stat is nice; comm (field 2) may hold spaces, so split after its ')'
    rest = st[st.rfind(")") + 2:].split()
    try:
        return uid, int(rest[16])
    except (IndexError, ValueError):
        return None


def host_nice(proc: str = "/proc", uid: int | None = None,
              own: int | None = None) -> tuple[str, list[str]]:
    """PASS or FAIL plus the lines to print. FAIL when this process runs at nice > 0 (every
    step would inherit it) or when most of the user's processes sit at nice >= NICE_HIGH (the
    R3-F10 incident: a test reniced the session to 19). Never changes a priority."""
    import pwd
    uid = os.getuid() if uid is None else uid
    own = os.getpriority(os.PRIO_PROCESS, 0) if own is None else own
    try:
        user = pwd.getpwuid(uid).pw_name
    except KeyError:
        user = str(uid)
    by_nice: dict[int, int] = {}
    for pid in os.listdir(proc):
        if not pid.isdigit():
            continue
        got = _proc_nice(proc, pid)
        if got and got[0] == uid:
            by_nice[got[1]] = by_nice.get(got[1], 0) + 1
    total = sum(by_nice.values())
    high = sum(n for k, n in by_nice.items() if k >= NICE_HIGH)
    counts = ", ".join(f"nice {k}: {n}" for k, n in sorted(by_nice.items())) or "none"
    lines = [f"host nice: this shell runs at nice {own}",
             f"host nice: user {user} (uid {uid}): {total} processes, {high} at nice >= "
             f"{NICE_HIGH} ({counts})"]
    bad = own > 0 or (total > 0 and 2 * high > total)
    if bad:
        lines += [f"FIX FIRST: {RENICE_HINT.format(user=user)}   (or log out and back in),",
                  "then run this command again. An earlier test reniced the session to 19;",
                  "at that priority the builds and the runs starve."]
    return ("FAIL" if bad else "PASS"), lines


def nice_main() -> int:
    st, lines = host_nice()
    print("\n".join(lines))
    return 0 if st == "PASS" else 1


def main(argv: list[str]) -> int:
    if argv == ["nice"]:
        return nice_main()
    if len(argv) >= 4 and argv[0] == "manifest" and argv[1] == "write":
        return manifest_write(argv[2], argv[3])
    if len(argv) >= 4 and argv[0] == "manifest" and argv[1] == "check":
        return manifest_check(argv[2], argv[3])
    if len(argv) >= 3 and argv[0] == "unit":
        return unit(argv[1], argv[2:])
    if len(argv) == 3 and argv[0] == "unit2seal":
        return unit2seal(argv[1], argv[2],
                         os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    if len(argv) >= 4 and argv[0] == "expect":
        return expect(argv[1], argv[2], argv[3:])
    if len(argv) == 2 and argv[0] == "summary":
        return summary(argv[1])
    if len(argv) == 2 and argv[0] == "status":
        print("\n".join(status_lines(argv[1])))
        return 0
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
