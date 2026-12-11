#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Helpers of the E2 night-A kit (hard-run-e2/noche-a.sh). Stdlib only. The tree manifest,
nice check and per-test records are the E1 kit's own code (hard-run/kit.py), reused with this
kit's manifest name; what is new here is the E1 gate and the night-A summary.

    kit_e2.py manifest write ROOT OUT       sha256 manifest of the E2 tree
    kit_e2.py manifest check ROOT MANIFEST  exit 0 when the tree is the manifest, else 1 + diff
    kit_e2.py nice                          host nice state (read only), as hard-run/kit.py
    kit_e2.py unit OUT.json NAME...         per-test records, as hard-run/kit.py
    kit_e2.py e1gate OUT.json RUNS_BASE E1_ROOT [STAMP]
                                            did the E1.1 kit pass? exit 0 yes, 1 no (reasons)
    kit_e2.py testgate STAMPDIR             G1: every suite/negatives record file is present
                                            and no test is FAIL; exit 0 yes, 1 no
    kit_e2.py summary STAMPDIR              write STAMPDIR/summary.txt
    kit_e2.py shm ROOT [DIR]                can the round-7 replay test run (r17f): /dev/shm
                                            holds enough, or has room for the kit's ballast?
                                            exit 0 yes, 1 no (message); read only
    kit_e2.py shm-ballast ROOT [DIR]        MiB of ballast to hold now (0 none); read only
    kit_e2.py infra-steps                   the step ids that build (one per line)
    kit_e2.py infra-scan STAMPDIR ID        round r17g: did that build step only meet machine
                                            failures (>= 3 build_infra, no build ok)? Prints the
                                            cause lines; exit 7 yes, 0 no; read only
    kit_e2.py shas ROOT                     the 40-hex shas the plan names in the tree's files
    kit_e2.py fail-lines STAMPDIR ID RC     round r17h: the cause lines of a failed build step
                                            (the pilot record's failing step and its output
                                            tail, else the step log's tail); read only
    kit_e2.py suite-installs HOME [OUT.json] round r24: every real install the suite reads is
                                            complete and kept (preflight; night C smoke test)
    kit_e2.py smoke-check SMOKEDIR          round r17h: read the smoke test's steps and pilot
                                            records, print PASS/FAIL rows with the cause lines;
                                            exit 0 only when every row passed; read only
    kit_e2.py audit-modules ROOT RUNS_BASE  round r17i: the suite modules the smoke test runs
                                            under the kit's environment: every tests/test_r17*
                                            module and every module changed since the newest
                                            stamp whose suite ran (one per line)
    kit_e2.py skip-scan OUTDIR MODULE...    round r17i: the decorator skips of MODULE(s) as
                                            loaded under this environment (nothing runs); one
                                            record per module, OUTDIR/suite.MODULE.json
    kit_e2.py unit-one OUT.json NAME...     unit, with hard-run-e2 on sys.path (test_kit_e2)
    kit_e2.py skip-audit DIR [--jail]       round r17i: classify DIR/tests/*.json (run) and
                                            DIR/static/*.json (scanned) as G1 would: every FAIL
                                            and every NOT RUN skip outside KNOWN_NOT_RUN, with
                                            ids and reasons; exit 0 none, 1 some; read only
    kit_e2.py neg-smoke-ids ROOT            round r17j: the test classes of the negatives the
                                            smoke test runs (every class of
                                            tests/test_capability_negatives.py but NEG_SMOKE_SLOW,
                                            empty since r18b), one id per line; read only
    kit_e2.py neg-smoke-check DIR ROOT      round r17j: classify DIR/tests/negatives.json as G1
                                            would and check every class of neg-smoke-ids ran;
                                            exit 0 NEGATIVES SMOKE PASSED, 1 FAILED; read only
    kit_e2.py resume-warn STAMPDIR [REDO]   round r17j: warn when a resume would re-run
                                            gate.suite with late.* records present; read only

E1 GATE: night A runs only after the E1.1 out-of-jail kit passed. The gate reads the newest
finished E1 stamp under RUNS_BASE (or STAMP) and requires: FINISHED present; summary.txt
present; its tree manifest sha256 equal to the sha256 of E1_ROOT/hard-run/tree.sha256 (the E1
kit ran on the E1 tree as it is now); 'TOTAL ... FAIL 0'; every 'step' line PASS; no NOT RUN
item except opt-in podman ones; every preflight line PASS or INFO, with preflight.sandbox_selfrun
and preflight.exec_guard present and PASS (round 8: no preflight FAIL is accepted as a warning
any more; round 7's memfd_noexec_pidns exception and --allow-memfd-noexec-unset are gone).
Anything else refuses, with the lines that failed.

ROUND 11 (the E1 kit's round-11 rules, hard-run/kit.py summary / SEALABLE; here the gate is
G1): per test, hard-run/kit.py verdict_of. D11-SKIP: a NOT RUN skip blocks G1 unless
KNOWN_NOT_RUN declares it (step, test id, reason). D11-RECORD: a test step (suite.*, negatives)
with rc 0 but a missing, unreadable or empty record blocks G1. testgate applies both; summary
annotates the lines and ends with the recomputed G1 verdict and its reasons.

E2 TREE RULES: as hard-run/kit.py (round 14: bytecode is never skipped; calib/<set>/runs/,
tests/.canary/ and .git/ are), and this kit's own manifest hard-run-e2/tree.sha256.
"""
from __future__ import annotations

import ast
import fnmatch
import glob
import hashlib
import importlib.util
import json
import os
import re
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MANIFEST_NAME = "hard-run-e2/tree.sha256"


def _e1kit():
    p = os.path.join(os.path.dirname(HERE), "hard-run", "kit.py")
    spec = importlib.util.spec_from_file_location("pcg_e1_kit", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.MANIFEST_NAME = MANIFEST_NAME
    real = m.tree_files

    def tree_files(root):
        return [r for r in real(root) if not (r == "tests/.canary" or
                                              r.startswith("tests/.canary/"))]
    m.tree_files = tree_files
    return m


K = _e1kit()


# ------------------------------------------------------------------ D11-SKIP / D11-RECORD
# Round 11, the E1 kit's rules (hard-run/kit.py KNOWN_NOT_RUN, SEALABLE) applied to G1.
# hard-run/kit.py verdict_of calls any skip NOT RUN unless its reason matches JAIL_RE, and
# 'opt-in' anywhere in the reason wins over JAIL_RE (review10 side challenge: a refusal worded
# otherwise, or one that says 'opt-in', was NOT RUN and passed). A NOT RUN skip now blocks G1
# unless declared here as (step, test id) -> (reason regex, why). Stricter than the E1 list on
# purpose: the reason must match too. Round r17f (Manu, 2026-11-10; night A stamp 20261109T162403Z
# was closed by it): the two test_builds master-tip skips the E1 kit declares are declared here
# with the E1 kit's reason, and noche-a.sh runs them afterwards as late.test_builds (E1's step,
# after the matrix), so they are not ignored. The /dev/shm round-7 replay is NOT declared: it
# must run (noche-a.sh preflight item dev_shm). Declared from noche-a.sh setup_env and the tests'
# own skip decorators; no E2 night result exists (P7). Only Manu extends it.
KNOWN_NOT_RUN = {
    ("suite.test_r3_sandbox", "tests.test_r3_sandbox.PodmanLive.test_podman_contains_and_caps"):
        # round 13 (NEW-E2-C): anchored at both ends, like the HYBRID reason: a declared skip
        # whose text goes on with anything else (a refusal) is not this skip
        (re.compile(r"^BLOCKED_OUTSIDE_JAIL \(NOT RUN\): podman live test is opt-in "
                    r"\(PCG_TEST_PODMAN=1 and PCG_IMAGE=<image>\); never run podman from a "
                    r"jail$"),
         "podman is never enabled at night A (noche-a.sh setup_env unsets PCG_TEST_PODMAN)"),
    ("suite.test_r3_runner",
     "tests.test_r3_runner.HybridLive.test_x20_native_code_positive_control_hybrid"):
        (re.compile(r"^the HYBRID expectations \(native code loads\) need the E1 sandbox$"),
         "HYBRID-only expectation; the hardened sandbox runs Outside.test_x20_native_code_is_"
         "contained"),
    # round r17f: the E1 kit's declaration (hard-run/kit.py KNOWN_NOT_RUN), same reason text; the
    # skip detail is anchored. late.test_builds runs both after the pilots (noche-a.sh plan).
    ("suite.test_builds", "tests.test_builds.CachedInstall.test_ref_is_resolved"):
        (re.compile(r"^no complete install of master's tip$"),
         "no install of master's tip yet; late.test_builds runs it after the matrix"),
    ("suite.test_builds",
     "tests.test_builds.CachedInstall.test_second_call_is_cached_and_fast"):
        (re.compile(r"^no complete install of master's tip$"),
         "no install of master's tip yet; late.test_builds runs it after the matrix"),
}


def is_test_step(sid: str) -> bool:
    return sid == "negatives" or sid.startswith("suite.")


def known_not_run(sid: str, rec: dict) -> str | None:
    """Why a NOT RUN skip of step sid may stay NOT RUN without blocking G1, else None."""
    k = KNOWN_NOT_RUN.get((sid, str(rec.get("id", ""))))
    if k and rec.get("outcome") == "skip" and k[0].search(str(rec.get("detail") or "")):
        return k[1]
    return None


def record_problem(stamp: str, sid: str) -> str | None:
    """None when tests/<sid>.json is a readable unit record with at least one test, else why
    (D11-RECORD: rc 0 says only that the step ran; hard/side/ingest and kit.py SEALABLE).
    Round 12 (F4, NEW-E2-A): read by the E1 kit's read_record, so valid JSON that is not a
    record of test objects (a list, [1], an entry without outcome) is unreadable, never a
    crash and never an open gate."""
    p = os.path.join(stamp, "tests", sid + ".json")
    if not os.path.exists(p):
        return "no test record file"
    rec, why = K.read_record(p)
    if rec is None:
        return f"test record unreadable ({why})"
    if not rec["tests"]:
        return "test record holds 0 tests"
    return None


def stamp_units(stamp: str, only: list[str] | None = None) -> list[tuple[str, dict]]:
    """[(step, test record)] of every readable unit record under tests/ (step = file name);
    with `only`, of those steps' records alone."""
    d, out = os.path.join(stamp, "tests"), []
    for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if not f.endswith(".json"):
            continue
        if only is not None and f[:-5] not in only:
            continue
        rec, _why = K.read_record(os.path.join(d, f))
        if rec is None:
            continue
        out += [(f[:-5], r) for r in rec["tests"]]
    return out


def g1_check(stamp: str, inputs_only: bool = False) -> dict:
    """G1 recomputed from the stamp: {"reasons": [...], "units", "fails", "unknown", "known",
    "want"}. No reason = the gate opens. testgate reads every record under tests/ (unchanged).
    Round r17i: summary passes inputs_only=True, so its G1 line counts the records of G1's
    inputs (the plan's suite.* and negatives steps) and not late.test_builds, which runs after
    the gate (night 20261110T160405Z: the summary said 3 skips outside the known list, the gate
    had seen 1; the late step's two CachedInstall records were counted again)."""
    want = [ln.split("\t", 1)[0] for ln in _read(os.path.join(stamp, "plan.tsv")).splitlines()
            if ln.startswith(("suite.", "negatives\t"))]
    norec = [(w, why) for w in want if (why := record_problem(stamp, w)) is not None]
    units = stamp_units(stamp, want if inputs_only else None)
    fails, unknown, known = [], [], []
    for sid, r in units:
        v, why = K.verdict_of(r)
        if v == "FAIL":
            fails.append((r.get("id", "?"), why))
        elif v == "NOT RUN":
            (known if known_not_run(sid, r) else unknown).append((sid, r.get("id", "?"), why))
    R = []
    if not want:
        R.append("no suite steps in plan.tsv")
    if norec:
        R.append(f"{len(norec)} test step(s) without a readable test record or with 0 tests "
                 f"(D11-RECORD; first: {norec[0][0]}: {norec[0][1]})")
    if not units:
        R.append("no test recorded")
    if fails:
        R.append(f"{len(fails)} failing tests (first: {fails[0][0]})")
    if unknown:
        R.append(f"{len(unknown)} NOT RUN skip(s) outside the known list (D11-SKIP; first: "
                 f"{unknown[0][1]})")
    # round 12 (F5): a record that covers fewer tests than its step log ran ('Ran N tests')
    have = {}
    for w in want:
        rec, _why = K.read_record(os.path.join(stamp, "tests", w + ".json"))
        if rec is not None:
            have[w] = f"record {len(rec['tests'])}"
    short = K.record_shortfalls(stamp, want, have)
    if short:
        R.append(f"{len(short)} test record(s) with fewer tests than the step log ran (F5; "
                 f"first: {short[0]})")
    # round 13 (NEW-E2-B): a test step must also have ended with rc 0; a readable record next
    # to rc 1 / 124 / 137 (or no rc) does not open G1 (the summary already says FAIL there)
    badrc = []
    for w in want:
        p = os.path.join(stamp, "state", w + ".rc")
        rc = _read(p).strip() if os.path.exists(p) else None
        if rc != "0":
            badrc.append((w, rc))
    if badrc:
        R.append(f"{len(badrc)} test step(s) that did not end with rc 0 (NEW-E2-B; first: "
                 f"{badrc[0][0]} rc {badrc[0][1] if badrc[0][1] is not None else 'missing'})")
    return {"reasons": R, "units": units, "fails": fails, "unknown": unknown, "known": known,
            "want": want, "norec": norec}


def _sha_file(p: str) -> str:
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _read(p: str) -> str:
    try:
        with open(p, errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _write_json(path: str, obj) -> None:
    if path in ("", "-", os.devnull):          # dry-run and the read-only e1-gate command
        return
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)


# ------------------------------------------------------------------ E1 gate
_TOTAL_RE = re.compile(r"^TOTAL\s+PASS (\d+)\s+FAIL (\d+)\s+NOT RUN (\d+)\s*$", re.M)
_MAN_RE = re.compile(r"^tree manifest: \S+ sha256 ([0-9a-f]{64}) ", re.M)
_ITEM_RE = re.compile(r"^(PASS|FAIL|NOT RUN|INFO)\s+(\S+)(?:\s+(.*))?$")


def e1_stamps(runs_base: str) -> list[str]:
    try:
        names = sorted((d for d in os.listdir(runs_base)
                        if not d.startswith("preflight-") and not d.startswith(".")
                        and os.path.isdir(os.path.join(runs_base, d))), reverse=True)
    except OSError:
        return []
    return names


# the in-sandbox preflight items (pg_claim_gate/selfcheck.py) an E1 run must have passed
REQUIRED_PREFLIGHT = ("preflight.sandbox_selfrun", "preflight.exec_guard")


def e1_known_not_run() -> dict:
    """Round r17e2: test id -> declared reason, from the E1 kit's OWN known NOT RUN list
    (hard-run/kit.py KNOWN_NOT_RUN, the copy the E1 kit manifest covers). One list: the E1 kit
    decides which skips its seal accepts; the gate does not keep a second, older copy of it."""
    return {tid: why for (_step, tid), why in K.KNOWN_NOT_RUN.items()}


def e1_gate_text(summary: str, finished: bool, want_manifest_sha: str) -> dict:
    """Pure: the gate over the text of an E1 summary.txt (format: hard-run/kit.py summary)."""
    why, warn = [], []
    if not finished:
        why.append("the E1 stamp has no FINISHED marker (the kit did not complete)")
    if not summary.strip():
        why.append("no summary.txt")
        return {"pass": False, "why": why, "warn": warn}
    body = summary.split("\n== tree sha256 manifest", 1)[0]
    m = _MAN_RE.search(body)
    got = m.group(1) if m else None
    if got is None:
        why.append("summary.txt names no tree manifest sha256")
    elif got != want_manifest_sha:
        why.append(f"E1 run tree manifest sha256 {got[:12]} != current E1 kit manifest "
                   f"{want_manifest_sha[:12]} (the E1 tree changed after that run)")
    t = _TOTAL_RE.search(body)
    if t is None:
        why.append("summary.txt has no TOTAL line")
    elif int(t.group(2)) != 0:
        why.append(f"E1 summary: FAIL {t.group(2)}")
    passed = set()
    # round r17e2: a NOT RUN test the E1 kit itself declares (its known list, the very reason the
    # E1 summary printed) does not refuse, but only in a run the E1 kit called SEALABLE: the
    # sealed E1 stamp 20261108T004325Z carries the HYBRID-only x20 skip, which the older rule
    # (podman only) refused
    sealable = re.search(r"(?m)^SEALABLE: yes$", body) is not None
    known = e1_known_not_run()
    for ln in body.splitlines():
        im = _ITEM_RE.match(ln)
        if not im:
            continue
        st, item, rest = im.group(1), im.group(2), im.group(3) or ""
        if item.startswith("preflight."):
            if st not in ("PASS", "INFO"):
                why.append(f"{st} {item} {rest}".strip()[:200])
            elif st == "PASS":
                passed.add(item)
            continue
        if item == "step" and st != "PASS":
            why.append(f"{st} {item} {rest}".strip()[:200])
        elif st == "NOT RUN" and not re.search(r"podman|PodmanLive|PCG_TEST_PODMAN", ln, re.I):
            if (sealable and item in known
                    and rest.rstrip().endswith(f"(known NOT RUN: {known[item]})")):
                continue
            why.append(f"NOT RUN {item} {rest}".strip()[:200])
    for item in REQUIRED_PREFLIGHT:
        if item not in passed and not any(w.split(" ", 2)[1:2] == [item] for w in why):
            why.append(f"no PASS line for {item} (an E1 run from before round 8?)")
    return {"pass": not why, "why": why[:50], "warn": warn, "manifest_sha256": got,
            "total": t.groups() if t else None}


def e1gate(out: str, runs_base: str, e1_root: str, stamp: str | None = None) -> int:
    man = os.path.join(e1_root, "hard-run", "tree.sha256")
    rec = {"utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "runs_base": runs_base,
           "e1_manifest": man}
    if not os.path.exists(man):
        rec.update({"pass": False, "why": [f"no E1 kit manifest {man}"]})
        _write_json(out, rec)
        print("E1 GATE: REFUSED\n  " + rec["why"][0])
        return 1
    want = _sha_file(man)
    rec["e1_manifest_sha256"] = want
    cands = [stamp] if stamp else e1_stamps(runs_base)
    tried = []
    for s in cands:
        d = os.path.join(runs_base, s)
        r = e1_gate_text(_read(os.path.join(d, "summary.txt")),
                         os.path.exists(os.path.join(d, "FINISHED")), want)
        tried.append({"stamp": s, **r})
        if r["pass"]:
            break
    if not tried:
        rec.update({"pass": False, "why": [f"no E1 kit stamp under {runs_base}"]})
    else:
        best = tried[-1] if tried[-1]["pass"] else tried[0]
        rec.update({"pass": best["pass"], "stamp": best["stamp"], "why": best["why"],
                    "warn": best.get("warn", []), "tried": [t["stamp"] for t in tried]})
    _write_json(out, rec)
    if rec["pass"]:
        print(f"E1 GATE: PASSED (stamp {rec['stamp']}, E1 manifest {want[:12]})")
        for w in rec.get("warn") or []:
            print(f"  warning: {w}")
        return 0
    print("E1 GATE: REFUSED (night A runs only after the E1.1 kit passed)")
    for w in rec["why"][:20]:
        print(f"  {w}")
    return 1


# ------------------------------------------------------------------ G1 test gate
def testgate(stamp: str) -> int:
    """G1 (e2-nights 1): nothing that builds runs before the E2 suite passed outside the jail.
    Every suite.* step of the plan and the negatives step must have written a readable record
    file holding tests (D11-RECORD), no recorded test may be FAIL (a sandbox-refused or
    BLOCKED_OUTSIDE_JAIL skip is FAIL, hard-run/kit.py verdict_of), and every NOT RUN skip must
    be in KNOWN_NOT_RUN (D11-SKIP). Exit 0 open, 1 closed (reasons printed)."""
    g = g1_check(stamp)
    print(f"G1 test gate: {len(g['units'])} tests recorded, FAIL {len(g['fails'])}, NOT RUN "
          f"{len(g['known']) + len(g['unknown'])} ({len(g['unknown'])} outside the known list), "
          f"record files missing or unusable {len(g['norec'])} of {len(g['want'])}")
    for w, why in g["norec"][:20]:
        print(f"  missing or unusable record {w}: {why}")
    for i, why in g["fails"][:40]:
        print(f"  FAIL {i}  {why[:160]}")
    for _sid, i, why in g["unknown"][:40]:
        print(f"  NOT RUN outside the known list {i}  {why[:160]}")
    for r in g["reasons"]:
        print(f"  closed: {r}")
    return 0 if not g["reasons"] else 1


# ------------------------------------------------------------------ summary
def _json(p: str):
    try:
        with open(p) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def summary(stamp: str) -> int:
    st = os.path.join(stamp, "state")
    L = [f"pg_claim_gate E2 night A run {os.path.basename(stamp)}",
         f"written {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}", ""]
    man = os.path.join(stamp, "tree.sha256")
    if os.path.exists(man):
        exact, prefix = K.manifest_read(man)
        L.append(f"tree manifest: {man} sha256 {_sha_file(man)} ({len(exact)} files)")
    L.append("tree check at start: " + ((_read(os.path.join(stamp, "tree-check.txt")).strip()
                                         .splitlines() or ["NOT RUN"])[0]))
    count = {"PASS": 0, "FAIL": 0, "NOT RUN": 0, "BLOCKED": 0}

    def put(status, item, why=""):
        count[status] = count.get(status, 0) + 1
        L.append(f"{status:8s} {item}" + (f"  {why}" if why else ""))
    L += ["", "== E1 gate"]
    g = _json(os.path.join(stamp, "e1gate.json"))
    if g is None:
        put("NOT RUN", "e1 gate")
    else:
        put("PASS" if g.get("pass") else "FAIL", "e1 gate",
            f"stamp {g.get('stamp')}" if g.get("pass") else "; ".join(g.get("why") or [])[:300])
    L += ["", "== preflight"]
    for ln in _read(os.path.join(stamp, "preflight.tsv")).splitlines():
        parts = ln.split("\t")
        if len(parts) >= 3:
            L.append(f"{parts[0]:8s} preflight.{parts[1]}  {parts[2]}")
    L += ["", "== steps (rc 0 PASS, though a test step without a usable record blocks G1; rc 5 "
          "BLOCKED = the code it needs is not written; a missing rc = NOT RUN)"]
    steps = [ln.split("\t", 1)[0] for ln in _read(os.path.join(stamp, "plan.tsv")).splitlines()
             if ln.strip()]
    for sid in steps:
        p = os.path.join(st, sid + ".rc")
        rc = _read(p).strip() if os.path.exists(p) else None
        if rc is None:
            put("NOT RUN", f"step {sid}", "no rc")
        elif rc == "0" and is_test_step(sid) and record_problem(stamp, sid):
            put("PASS", f"step {sid}", f"rc 0; {record_problem(stamp, sid)}: blocks G1")
        elif rc == "0":
            put("PASS", f"step {sid}", "rc 0")
        elif rc == "5":
            put("BLOCKED", f"step {sid}", "rc 5")
        elif rc == str(INFRA_RC):
            why = _read(os.path.join(st, sid + ".infra")).strip().splitlines()
            put("FAIL", f"step {sid}", f"rc {rc} INFRA: only machine failures, nothing measured"
                + (f"; {why[0][:160]}" if why else ""))
        else:
            put("FAIL", f"step {sid}", f"rc {rc}")
    L += ["", "== tests (per test; BLOCKED_OUTSIDE_JAIL and sandbox-refused skips are FAIL; a "
          "NOT RUN skip outside the known list blocks G1, D11-SKIP)"]
    g = g1_check(stamp)
    npass = 0
    for sid, r in sorted(g["units"], key=lambda x: (str(x[1].get("id", "")), x[0])):
        v, why = K.verdict_of(r)
        if v == "PASS":
            npass += 1
            count["PASS"] += 1
            continue
        if v == "NOT RUN":
            kn = known_not_run(sid, r)
            why += (f"  (known NOT RUN: {kn})" if kn
                    else "  (late step, runs after G1; not a G1 input unless the gate is re-run)"
                    if sid.startswith("late.")
                    else "  (NOT in the known NOT RUN list: blocks G1)")
        put(v, str(r.get("id", "?")), why)
    L.append(f"tests recorded: {len(g['units'])}, PASS {npass}")
    g1 = g1_check(stamp, inputs_only=True)
    L += ["", "== warnings (named by passing tests; never a failure, never hidden)"]
    wl = K.warning_lines(K.load_warnings(os.path.join(stamp, "tests")))
    L += wl or ["(none)"]
    L += ["", "== pilots (records copied, never recomputed)"]
    P = os.path.join(stamp, "pilots")
    for name, f in (("reflink", "reflink.json"), ("rebuild-digest", "rebuild-digest.json"),
                    ("tree-b", "tree-b.json"), ("inverse-bisect", "inverse-bisect/pilot.json"),
                    ("isolation", "isolation/pilot.json")):
        r = _json(os.path.join(P, f))
        if r is None:
            L.append(f"{'NOT RUN':8s} pilot {name}")
            continue
        extra = {k: r[k] for k in ("wall_s", "apparent_bytes", "same", "gate_may_open", "rc",
                                   "window", "why") if k in r}
        L.append(f"{str(r.get('status')):8s} pilot {name}  {json.dumps(extra)[:300]}")
        for row in r.get("rows") or []:
            L.append(f"           {row.get('sha', '')[:12]} {row.get('status')} "
                     f"{json.dumps((row.get('compare') or {}).get('counts'))}")
    L += ["", "== campaign k1e2-twopoint (results.json as written by e2_run)"]
    res = _json(os.path.join(stamp, "runs", "k1e2-twopoint", "runs", "results.json"))
    if res is None:
        L.append("NOT RUN  campaign k1e2-twopoint (no results.json)")
    else:
        L.append(f"{'':8s} finished {res.get('finished')} of {res.get('jobs')} jobs; calls "
                 f"{json.dumps(res.get('calls'))}; wall_s {res.get('wall_s')}; stopped "
                 f"{res.get('stopped')}")
    L += ["", "== K2 base arms (verdict.json files written)"]
    k2 = os.path.join(stamp, "runs", "k2")
    n = sum(1 for d, _x, fs in os.walk(k2) for f in fs if f == "verdict.json") \
        if os.path.isdir(k2) else 0
    L.append(f"{'':8s} {n} verdict.json under {k2}")
    L += ["", f"TOTAL  PASS {count['PASS']}  FAIL {count['FAIL']}  BLOCKED {count['BLOCKED']}  "
              f"NOT RUN {count['NOT RUN']}",
          f"WARNINGS {len(wl)} (listed under == warnings; not counted above)",
          "G1 (suite gate, recomputed from the records): " + ("open" if not g1["reasons"]
                                                              else "closed")]
    # round r17i: the records of G1's inputs only (the plan's suite.* and negatives steps)
    L += [f"  - {x}" for x in g1["reasons"]]
    if g1["reasons"] != g["reasons"]:
        # round r17i: what a gate.suite re-run (resume) would read too: the late.* records
        L += ["  (a gate.suite re-run, as on resume, also reads the late.* records: "
              + "; ".join(g["reasons"]) + ")"]
    L += ["Pilot figures are measurements of this host on this night; the model numbers of "
          "design-e2 13 are replaced only by these files."]
    out = os.path.join(stamp, "summary.txt")
    with open(out + ".tmp", "w") as f:
        f.write("\n".join(L) + "\n")
    os.replace(out + ".tmp", out)
    if os.path.exists(man):
        with open(man) as src, open(out, "a") as dst:
            dst.write("\n== tree sha256 manifest (" + man + ")\n")
            dst.write(src.read())
    print(f"summary: {out}  PASS {count['PASS']} FAIL {count['FAIL']} BLOCKED "
          f"{count['BLOCKED']} NOT RUN {count['NOT RUN']}")
    return 0


# ------------------------------------------------------------------ /dev/shm (round r17f)
# tests.test_r8_preflight.D2Watchdog.test_round7_replay_on_this_host replays round 7 and RUNS only
# when the host /dev/shm already HOLDS more than Limits().mem_bytes - 16 MiB (statvfs used bytes);
# on a quieter host it skips (NOT RUN) and the skip blocks G1 (it is not a known NOT RUN). So
# noche-a.sh holds a ballast file in /dev/shm for the duration of suite.test_r8_preflight and
# only then (shm_add_mib sizes it, the step removes it on exit, trap included); the preflight
# (item dev_shm) refuses to start when /dev/shm has no room for it. Nothing else of the kit
# writes to /dev/shm.
SHM_PATH = "/dev/shm"
SHM_TEST_SLACK = 16 << 20          # the test adds 16 MiB to what /dev/shm holds
SHM_MARGIN = 64 << 20              # headroom over the bare threshold (other users drift)
SHM_FREE_MARGIN = 256 << 20        # free space that must remain after the ballast


def shm_need(mem_bytes: int) -> int:
    """Bytes /dev/shm must hold for the round-7 replay to run: used + 16 MiB > mem_bytes."""
    return mem_bytes - SHM_TEST_SLACK + 1


def shm_add_mib(used: int, mem_bytes: int) -> int:
    """MiB of ballast that bring /dev/shm to shm_need + SHM_MARGIN (0 when it holds that)."""
    gap = shm_need(mem_bytes) + SHM_MARGIN - used
    return max(0, -(-gap // (1 << 20)))


def shm_verdict(used: int, free: int, mem_bytes: int) -> tuple[bool, str]:
    """(ok, message). ok when /dev/shm already holds the threshold, or has room for the ballast
    (its size + SHM_FREE_MARGIN free); else the message names the numbers."""
    need = shm_need(mem_bytes) + SHM_MARGIN
    add = shm_add_mib(used, mem_bytes)
    if add == 0:
        return True, (f"/dev/shm holds {used} bytes (round-7 replay needs >= {need}); no "
                      f"ballast needed")
    room = (add << 20) + SHM_FREE_MARGIN
    if free >= room:
        return True, (f"/dev/shm holds {used} bytes (round-7 replay needs >= {need}); the kit "
                      f"holds a {add} MiB ballast during suite.test_r8_preflight, {free} bytes "
                      f"free (>= {room})")
    return False, (f"/dev/shm holds {used} bytes and has only {free} bytes free; "
                   f"tests.test_r8_preflight.D2Watchdog.test_round7_replay_on_this_host runs only "
                   f"when it holds >= {need} bytes (Limits().mem_bytes {mem_bytes} - 16 MiB + "
                   f"margin), else it is NOT RUN and blocks G1. The kit would hold a {add} MiB "
                   f"ballast there during suite.test_r8_preflight and needs {room} bytes free; "
                   f"free /dev/shm (files that are not the kit's) first")


def shm_mem_bytes(root: str) -> int:
    """Limits().mem_bytes of the sandbox in this tree (the number the test compares with)."""
    sys.path.insert(0, root)
    try:
        from pg_claim_gate import sandbox
        return sandbox.Limits().mem_bytes
    finally:
        sys.path.remove(root)


def _shm_numbers(path: str) -> tuple[int, int]:
    st = os.statvfs(path)
    return max(st.f_blocks - st.f_bfree, 0) * st.f_frsize, st.f_bavail * st.f_frsize


def shm_main(root: str, path: str = SHM_PATH) -> int:
    """Read only. Exit 0 when the round-7 replay can run (held already, or the ballast fits)."""
    used, free = _shm_numbers(path)
    ok, msg = shm_verdict(used, free, shm_mem_bytes(root))
    print(msg)
    return 0 if ok else 1


def shm_ballast_main(root: str, path: str = SHM_PATH) -> int:
    """Read only. Prints the MiB of ballast to create now (0: none). Exit 1 (message on stderr)
    when /dev/shm has no room for it."""
    used, free = _shm_numbers(path)
    mem = shm_mem_bytes(root)
    ok, msg = shm_verdict(used, free, mem)
    if not ok:
        print(msg, file=sys.stderr)
        return 1
    print(shm_add_mib(used, mem))
    return 0


# ------------------------------------------------------------------ round r17g: build infra
# Night A 20261110T044639Z: every build died at 'stage tree' (revlib.sh not at the default path)
# and the kit went on for 72 campaign jobs, 33 K2 checks and every pilot, all rc 0. A build step
# that only meets machine failures is now stopped early and ends rc 7 (never PASS).
INFRA_MIN = 3                       # build_infra lines, with no build ok, that mean "stop"
INFRA_RC = 7
INFRA_STEPS = ("pilot.rebuild-digest", "pilot.tree-b", "pilot.inverse-bisect", "pilot.isolation",
               "camp.k1e2-twopoint.run", "s2.patched-build", "k2.base",
               "camp.k1e2-inverse.run",      # round r19: night B's campaign
               # round r22: night C's campaigns
               "camp.k3e2-bisect.run", "camp.k3e2-steering.run", "camp.k1e2-sensitivity.run",
               "camp.k1e2-blame.run",
               # round r26: night D's campaigns (missing since r25) and night E's build steps
               "camp.flipcheck.run", "camp.k3e2s-steering.run", "camp.flipcheck-blame.run",
               "k2v2.base", "r1.k1.all", "r1.k3.all", "r1.k3steer2.all", "r1.k3probe.all",
               # round r27b: night G's build steps
               "iso.k1e2iso.all", "r1.k1.matrix",
               # round r29a: night H's build steps
               "r1.k3forge.all", "r1.kcrash.all",
               # round r29b: night I's campaigns
               "camp.rerun-fp-inv.run", "camp.rerun-fp-blame.run", "camp.rerun-rs-inv.run",
               "camp.k1e2b-twopoint.run",
               # round r29c: night J's build steps
               "iso.k3iso.all", "iso.kcrashiso.all", "camp.k3direct-trusted.run",
               "camp.k3direct-steering.run", "camp.k3direct-flipcheck.run", "camp.k3trust.run",
               "camp.isoinv.run",
               # round r29d: night K's build step
               "iso.kcrashiso-uo.all",
               # round r29e: night L's build steps (F^ installs, patched builds, one san build)
               "patch.k1patch2.all", "patch.k3patch2.all", "forge87.run",
               # round r29g: night M's campaign (the inverse bisect of K1e2 set B)
               "camp.k1e2b-inverse.run")
_INFRA_LINE = re.compile(r"build \S+[^\n]*?: build_infra \(\d+s\)(?: -- ([^\n]*))?")
_OK_LINE = re.compile(r"build \S+[^\n]*?: ok \(\d+s")
_LOG_PATH = re.compile(r"log (/\S+\.log)")


def _log_cause(path: str) -> str:
    """The last line of a build log that is not one of our '== ' markers (what the stage said)."""
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 4096))
            lines = f.read().decode(errors="replace").splitlines()
    except OSError:
        return ""
    for ln in reversed(lines):
        ln = ln.strip()
        if ln and not ln.startswith("== "):
            return ln[:200]
    return ""


def _strings(o):
    if isinstance(o, str):
        yield o
    elif isinstance(o, dict):
        for v in o.values():
            yield from _strings(v)
    elif isinstance(o, list):
        for v in o:
            yield from _strings(v)


def infra_scan(stamp: str, sid: str) -> tuple[int, int, list[str]]:
    """(infra events, builds ok, cause lines) of build step `sid` in `stamp`, read only: the
    build_infra lines of its log, plus the BuildInfraError records of its pilot files."""
    if sid not in INFRA_STEPS:
        return 0, 0, []
    text = _read(os.path.join(stamp, "state", sid + ".log"))
    infra = list(_INFRA_LINE.finditer(text))
    ok = len(_OK_LINE.findall(text))
    causes = [m.group(1).strip() for m in infra if m.group(1)]
    name = sid.split(".", 1)[1]
    pil = os.path.join(stamp, "pilots")
    for p in (os.path.join(pil, name + ".json"), os.path.join(pil, name, "pilot.json")):
        doc = _json(p)
        if doc is None:
            continue
        for t in _strings(doc):
            if "BuildInfraError" in t:
                infra.append(None)
                first = t.split("\n", 1)[0]
                m = _LOG_PATH.search(first)
                c = _log_cause(m.group(1)) if m else ""
                causes.append((c + " [" + first[:120] + "]") if c else first[:200])
    seen, uniq = set(), []
    for c in causes:
        if c not in seen:
            seen.add(c)
            uniq.append(c)
    return len(infra), ok, uniq


def infra_scan_main(stamp: str, sid: str) -> int:
    n, ok, causes = infra_scan(stamp, sid)
    if n:
        print(f"{n} build_infra, {ok} built ok in {sid}")
        for c in causes[:3]:
            print(f"  cause: {c}")
    return INFRA_RC if n >= INFRA_MIN and ok == 0 else 0


# ------------------------------------------------------------------ round r17h: causes, smoke
# Night A 20261110T044639Z, s2.patched-build: `make install` ended rc 2 in the build sandbox and
# nothing said why (build.out had no output; the pilot kept no text). The cause is now kept in the
# records (buildbox.main output_tail, the pilot's `fail`, the probe's `log_tail`), and these two
# readers print it: into kit.log for a failed build step, and as the verdict of `noche-a.sh smoke`.
TAIL_LINES = 8


def _tail_lines(text, n: int = TAIL_LINES) -> list[str]:
    return [ln.rstrip()[:200] for ln in str(text or "").splitlines() if ln.strip()][-n:]


def fail_lines(stamp: str, sid: str, rc: str = "1") -> list[str]:
    """Cause lines for build step `sid` of `stamp` (read only): each failed row of its pilot
    record (status, the failing sandbox step, the tail of its output), else the tail of the step
    log. Nothing for a step that has no failed row and no log."""
    name = sid.split(".", 1)[-1]
    pil = os.path.join(stamp, "pilots")
    doc = _json(os.path.join(pil, name + ".json"))
    if doc is None:
        doc = _json(os.path.join(pil, name, "pilot.json"))
    out: list[str] = []
    if isinstance(doc, dict):
        rows = doc["rows"] if isinstance(doc.get("rows"), list) else [doc]
        for r in rows:
            if not isinstance(r, dict) or r.get("status") in (
                    None, "BUILT", "SAME", "DIFFERENT", "MEASURED", "RAN"):
                continue
            fail = r["fail"] if isinstance(r.get("fail"), dict) else {}
            head = f"{doc.get('probe', name)} {r.get('status')}"
            if fail:
                head += (f" at {str(fail.get('cmd'))[:160]} (rc {fail.get('returncode')}, "
                         f"sandbox {fail.get('status')})")
            elif r.get("why"):
                head += ": " + str(r["why"]).splitlines()[0][:200]
            out.append(head)
            out += ["| " + ln for ln in _tail_lines(fail.get("tail") or r.get("log_tail"))]
    if not out:
        tail = _tail_lines(_read(os.path.join(stamp, "state", sid + ".log")))
        if tail:
            out = [f"step log {sid} (rc {rc}), last lines:"] + ["| " + ln for ln in tail]
    return out


def fail_lines_main(stamp: str, sid: str, rc: str) -> int:
    for ln in fail_lines(stamp, sid, rc):
        print(ln)
    return 0


# round r17k: k1-export (real K1 runs in the real sandbox, after the negatives step) comes first
SMOKE_PILOTS = (("k1-export", "k1-export.json"),
                ("rebuild-digest", "rebuild-digest.json"),
                ("patched-build", os.path.join("patched-build", "pilot.json")),
                ("base-suite", os.path.join("base-suite", "pilot.json")))
# round r19: a night B smoke test (noche-a.sh smoke --night b writes SM/night) adds the one-case
# inverse campaign; a smoke test without that file is night A's and has no such row
SMOKE_PILOTS_B = (("inverse-campaign", os.path.join("inverse-campaign", "pilot.json")),)
# round r22: a night C smoke test adds the one-case direct (blame) campaign to night B's row
SMOKE_PILOTS_C = SMOKE_PILOTS_B + (("blame-campaign", os.path.join("blame-campaign",
                                                                    "pilot.json")),
                                   # round r24: night C refused both K3e2 campaigns before any
                                   # build and no smoke step had run them: one case per mode
                                   ("k3-trusted", os.path.join("k3-trusted", "pilot.json")),
                                   ("k3-steering", os.path.join("k3-steering", "pilot.json")),
                                   # round r24: last, after every build of the smoke test
                                   ("suite-installs", "suite-installs.json"))
# round r24: every campaign night C runs has the smoke pilot that runs its own path
# (tests/test_r24.py checks plan_c's campaign run steps against this map and the smoke steps)
NIGHT_C_PILOT_OF = {"k3e2-bisect": "k3-trusted", "k3e2-steering": "k3-steering",
                    "k1e2-sensitivity": "inverse-campaign", "k1e2-blame": "blame-campaign"}
# round r25: night D (noche-a.sh --night d): the flip check of every probe mutant, then the
# K3e2s steering bisect (only when the flip check saw every K3e2s case flip). Its smoke test runs
# one flip-check job and one K3e2s case, then the installs check, last
SMOKE_PILOTS_D = (("flipcheck", os.path.join("flipcheck", "pilot.json")),
                  ("k3s-steering", os.path.join("k3s-steering", "pilot.json")),
                  ("suite-installs", "suite-installs.json"))
NIGHT_D_PILOT_OF = {"flipcheck": "flipcheck", "k3e2s-steering": "k3s-steering"}
# round r26: night E (noche-a.sh --night e): the K1e2-blame flip check (trusted), K2v2 and R1.
# Its smoke test runs one K1e2-blame flip-check job, then the installs check, last
SMOKE_PILOTS_E = (("flipcheck-blame", os.path.join("flipcheck-blame", "pilot.json")),
                  ("suite-installs", "suite-installs.json"))
NIGHT_E_PILOT_OF = {"flipcheck-blame": "flipcheck-blame"}
# round r27: night F (noche-a.sh --night f): the registered K2v2 set with the gate that keys
# builds by a pinned commit. Its smoke test runs one K2v2 cell, then the installs check, last
SMOKE_PILOTS_F = (("k2v2", os.path.join("k2v2", "pilot.json")),
                  ("suite-installs", "suite-installs.json"))
NIGHT_F_PILOT_OF = {"k2v2.base": "k2v2"}
# round r27b: night G (noche-a.sh --night g): K1e2 slice (d) and R1 with the pinned matrix.
# Its smoke test runs one slice (d) case at F and F^ (10 reps each), then the installs check
SMOKE_PILOTS_G = (("k1e2iso", os.path.join("k1e2iso", "pilot.json")),
                  ("suite-installs", "suite-installs.json"))
NIGHT_G_PILOT_OF = {"iso.k1e2iso.all": "k1e2iso"}
# round r29a: night H (noche-a.sh --night h): K3-forge (44) and kcrash (47) through kset_run.
# Its smoke test runs one case of each with the night step's flags, then the installs check
SMOKE_PILOTS_H = (("kset-k3forge", os.path.join("kset-k3forge", "pilot.json")),
                  ("kset-kcrash", os.path.join("kset-kcrash", "pilot.json")),
                  ("suite-installs", "suite-installs.json"))
NIGHT_H_PILOT_OF = {"r1.k3forge.all": "kset-k3forge", "r1.kcrash.all": "kset-kcrash"}
# round r29b: night I (noche-a.sh --night i): the bisect rerun (design-e2 8.4) and K1e2 set B's
# two-point check. Its smoke test runs the existing flip-check and inverse-campaign pilots
SMOKE_PILOTS_I = (("flipcheck", os.path.join("flipcheck", "pilot.json")),
                  ("inverse-campaign", os.path.join("inverse-campaign", "pilot.json")),
                  ("suite-installs", "suite-installs.json"))
NIGHT_I_PILOT_OF = {"camp.rerun-fp-inv.run": "flipcheck", "camp.rerun-fp-blame.run": "flipcheck",
                    "camp.k1e2b-twopoint.run": "flipcheck",
                    "camp.rerun-rs-inv.run": "inverse-campaign"}
# round r29c: night J (noche-a.sh --night j): K3-iso, kcrashiso, K3-direct, K3-trust, the
# isolation inverse campaign and night I's refused re-search. Its smoke test runs one pilot per
# job type (one slice (d) case, one K3-iso mutant, one flip-check job, the one-case inverse
# campaign, one isolation inverse bisect), then the installs check
SMOKE_PILOTS_J = (("k1e2iso", os.path.join("k1e2iso", "pilot.json")),
                  ("k3iso", os.path.join("k3iso", "pilot.json")),
                  ("flipcheck", os.path.join("flipcheck", "pilot.json")),
                  ("inverse-campaign", os.path.join("inverse-campaign", "pilot.json")),
                  ("isoinv", os.path.join("isoinv", "pilot.json")),
                  ("suite-installs", "suite-installs.json"))
NIGHT_J_PILOT_OF = {"iso.k3iso.all": "k3iso", "iso.kcrashiso.all": "k1e2iso",
                    "camp.k3direct-trusted.run": "inverse-campaign",
                    "camp.k3direct-steering.run": "inverse-campaign",
                    "camp.k3direct-flipcheck.run": "flipcheck",
                    "camp.k3trust.run": "inverse-campaign", "camp.isoinv.run": "isoinv",
                    "camp.rerun-rs-inv.run": "inverse-campaign"}
# round r29d: night K (noche-a.sh --night k): kcrashiso again, the same 6 registered claims,
# under --calib-unsourced-ok (night J measured nothing: its flags left every crash claim
# undecidable). Its smoke test runs one kcrashiso claim through the night step's runner and
# flags (k1e2iso_run.check_one, after k1_run.preflight), then the installs check
SMOKE_PILOTS_K = (("kcrashiso", os.path.join("kcrashiso", "pilot.json")),
                  ("suite-installs", "suite-installs.json"))
NIGHT_K_PILOT_OF = {"iso.kcrashiso-uo.all": "kcrashiso"}
# round r29e: night L (noche-a.sh --night l): the patch lanes. Its smoke test runs one k1patch2
# row (the r29e pilot's case) through calib/patch_run.py with the registered flags (e2_pilots
# patch) and, round r29f, a k3patch2 noop row that must break no test (harness parity), then
# the installs check
SMOKE_PILOTS_L = (("patch-k1patch2", os.path.join("patch-k1patch2", "pilot.json")),
                  ("suite-installs", "suite-installs.json"))
NIGHT_L_PILOT_OF = {"patch.k1patch2.all": "patch-k1patch2",
                    "patch.k3patch2.all": "patch-k1patch2"}
# round r29g: night M (noche-a.sh --night m): the inverse bisect of K1e2 set B (design r29 D). Its
# smoke test runs one set B case (the registered set's lowest rank) through the night's own path
# (e2_pilots inverse-b), an infrastructure check, then the installs check
SMOKE_PILOTS_M = (("inverse-b", os.path.join("inverse-b", "pilot.json")),
                  ("suite-installs", "suite-installs.json"))
NIGHT_M_PILOT_OF = {"camp.k1e2b-inverse.run": "inverse-b"}


# round r24: every real cached install a suite test reads, with the tests that read it (the
# first night C closed G1 when lru_gc evicted 31f89191ff7b-fea428f9 during its smoke test; the
# host-only hard/r23/reponer-installs.sh restored them and wrote keep/suite-fixtures.list).
# The preflight and the night C smoke test's last step check each is complete and kept.
SUITE_INSTALLS = (("31f89191ff7b-fea428f9", "tests/test_buildbox.py tests/test_builds_e2.py"),
                  ("94670ba6d560-fea428f9", "tests/test_r18e.py"),
                  ("44890442398c-fea428f9", "tests/test_r5_e2.py"),
                  ("682c5be25c28-fea428f9", "tests/test_r5_e2.py"),
                  ("b65f1ad9b127-fea428f9", "tests/test_suites.py"),
                  ("81f72115cf18-fea428f9", "tests/test_suites.py"))
_KEEP_TOKEN = re.compile(r"^(?:[0-9a-f]{12}-[0-9a-f]{8}|[0-9a-f]{40})$")


def suite_installs(home: str) -> tuple[bool, list[str]]:
    """(ok, lines): each SUITE_INSTALLS key has a complete install (inst/<key>/.pcg-install.json)
    and a keep-list entry (keep/*.list: the key, or the full sha it starts with). Read only."""
    kept, why = set(), ""
    kd = os.path.join(home, "keep")
    try:
        names = sorted(os.listdir(kd)) if os.path.isdir(kd) else []
        for n in names:
            if n.endswith(".list"):
                with open(os.path.join(kd, n), encoding="utf-8", errors="replace") as f:
                    kept |= {t for t in (ln.split("#", 1)[0].strip() for ln in f)
                             if _KEEP_TOKEN.match(t)}
    except OSError as e:
        why = f"keep-lists unreadable: {e}"
    rows, ok = [], not why
    for key, tests in SUITE_INSTALLS:
        done = os.path.isfile(os.path.join(home, "inst", key, ".pcg-install.json"))
        keep = key in kept or any(len(k) == 40 and k.startswith(key[:12]) for k in kept)
        ok &= done and keep
        rows.append(f"  {'ok' if done and keep else 'MISSING'}  {key}  install "
                    f"{'complete' if done else 'ABSENT'}, keep-list {'yes' if keep else 'NO'}"
                    f"  ({tests})")
    head = (f"SUITE INSTALLS {'PRESENT' if ok else 'MISSING'}: {len(SUITE_INSTALLS)} keys under "
            f"{home}" + (f"; {why}" if why else ""))
    if not ok:
        rows.append("  restore them with the host-only hard/r23/reponer-installs.sh, then rerun")
    return ok, [head] + rows


def suite_installs_main(home: str, out: str | None = None) -> int:
    ok, lines = suite_installs(home)
    print("\n".join(lines))
    if out:
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        with open(out, "w") as f:
            json.dump({"probe": "suite-installs", "status": "PRESENT" if ok else "MISSING",
                       "lines": lines}, f, indent=1)
    return 0 if ok else 1


def smoke_night(sm: str) -> str:
    n = _read(os.path.join(sm, "night")).strip()
    return n if n in ("b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m") else "a"


def _smoke_steps(sm: str) -> dict[str, tuple[int, int]]:
    steps: dict[str, tuple[int, int]] = {}
    for ln in _read(os.path.join(sm, "steps.tsv")).splitlines():
        f = ln.split("\t")
        if len(f) == 3 and f[1].lstrip("-").isdigit() and f[2].isdigit():
            steps[f[0]] = (int(f[1]), int(f[2]))
    return steps


def _smoke_row(name: str, doc, rc: int | None) -> tuple[bool, str, list[str]]:
    """(passed, one line, cause lines) of one smoke step from its pilot record and rc."""
    st = doc.get("status") if isinstance(doc, dict) else None
    if rc is None:
        return False, "NOT RUN (the smoke test stopped before this step)", []
    if rc == 124:
        return False, "TIMED OUT (the step's deadline; the cap is in noche-a.sh)", []
    if not isinstance(doc, dict):
        return False, f"NOT RUN: no record written (step rc {rc})", []
    if name == "rebuild-digest":
        if rc == 0 and st in ("SAME", "DIFFERENT"):
            cmp = doc.get("compare") or {}
            extra = "" if st == "SAME" else (" (a measurement, not a smoke failure: "
                                             f"{cmp.get('counts')})")
            return True, (f"{st} in {doc.get('wall_s')}s, sha {str(doc.get('sha'))[:12]}"
                          f"{extra}"), []
    elif name == "patched-build":
        if rc == 0 and st == "BUILT" and doc.get("removed") is True:
            return True, (f"BUILT in {doc.get('wall_s')}s (snapshot {doc.get('snapshot_s')}s, "
                          f"sandbox build {doc.get('build_wall_s')}s)"), []
    elif name == "base-suite":
        if rc == 0 and st == "MEASURED" and doc.get("returncode") == 0:
            last = (doc.get("summary_lines") or [""])[-1]
            return True, f"{last} ({doc.get('wall_s')}s)", []
    elif name == "inverse-campaign":
        if rc == 0 and st == "PASSED" and not doc.get("reasons"):
            return True, (f"PASSED: FOUND at {str(doc.get('first'))[:12]} = F in "
                          f"{doc.get('steps_used')} steps, {doc.get('builds_used')} builds "
                          f"({doc.get('wall_s')}s)"), []
    elif name == "blame-campaign":
        if rc == 0 and st == "PASSED" and not doc.get("reasons"):
            return True, (f"PASSED: direct bisect ended {doc.get('result_status')} in "
                          f"{doc.get('steps_used')} steps, {doc.get('builds_used')} builds "
                          f"({doc.get('wall_s')}s)"), []
    elif name == "suite-installs":
        if rc == 0 and st == "PRESENT":
            return True, (doc.get("lines") or [""])[0], []
        return False, f"{st} (step rc {rc})", [str(x) for x in (doc.get("lines") or [])[1:9]]
    elif name in ("flipcheck", "flipcheck-blame"):
        if rc == 0 and st == "PASSED" and not doc.get("reasons"):
            return True, (f"PASSED: one flip-check job decided at both points "
                          f"({doc.get('wall_s')}s)"), []
    elif name == "k1e2iso":
        if rc == 0 and st == "PASSED" and not doc.get("reasons"):
            return True, (f"PASSED: one slice (d) case decided at F and F^ "
                          f"({doc.get('wall_s')}s)"), []
    elif name in ("kset-k3forge", "kset-kcrash"):
        if rc == 0 and st == "PASSED" and not doc.get("reasons"):
            return True, (f"PASSED: one {doc.get('set')} case ran through kset_run "
                          f"({doc.get('outcome')}; {doc.get('wall_s')}s)"), []
    elif name == "k3iso":
        if rc == 0 and st == "PASSED" and not doc.get("reasons"):
            row = doc.get("row") or {}
            return True, (f"PASSED: one K3-iso mutant measured at F^ and F "
                          f"({row.get('outcome')}; {doc.get('wall_s')}s)"), []
    elif name == "patch-k1patch2":
        if rc == 0 and st == "PASSED" and not doc.get("reasons"):
            par = doc.get("parity") or {}
            if not par.get("id"):      # round r29f: a pilot without the parity row fails
                return False, "FAILED: the patch pilot has no harness parity row", []
            return True, (f"PASSED: one k1patch2 row through patch_run (build "
                          f"{doc.get('build_class')}, client {doc.get('client')}, suites "
                          f"{doc.get('suites_ran')}); noop parity {par.get('id')}: no new "
                          f"failure in {par.get('suites_ran')} suites; {doc.get('wall_s')}s)"), []
    elif name == "kcrashiso":
        if rc == 0 and st == "PASSED" and not doc.get("reasons"):
            row = doc.get("row") or {}
            return True, (f"PASSED: one kcrashiso claim measured at F^ and F under "
                          f"--calib-unsourced-ok (F^ {row.get('F^')}, F {row.get('F')}; "
                          f"{doc.get('wall_s')}s)"), []
    elif name == "inverse-b":
        if rc == 0 and st == "PASSED" and not doc.get("reasons"):
            return True, (f"PASSED: set B inverse bisect {doc.get('sha', '')[:12]} ended "
                          f"{doc.get('result_status')} in {doc.get('steps_used')} steps, "
                          f"{doc.get('builds_used')} builds ({doc.get('wall_s')}s)"), []
    elif name == "isoinv":
        if rc == 0 and st == "PASSED" and not doc.get("reasons"):
            return True, (f"PASSED: isolation inverse bisect ended {doc.get('result_status')} in "
                          f"{doc.get('steps_used')} steps, {doc.get('builds_used')} builds "
                          f"({doc.get('wall_s')}s)"), []
    elif name == "k2v2":
        if rc == 0 and st == "PASSED" and not doc.get("reasons"):
            return True, (f"PASSED: one K2v2 cell decided at its pinned commit "
                          f"({doc.get('wall_s')}s)"), []
    elif name in ("k3-trusted", "k3-steering", "k3s-steering"):
        if rc == 0 and st == "PASSED" and not doc.get("reasons"):
            return True, (f"PASSED: K3-bisect ({doc.get('mode')}) ended "
                          f"{doc.get('result_status')} in {doc.get('steps_used')} steps, "
                          f"{doc.get('builds_used')} builds ({doc.get('wall_s')}s)"), []
    elif name == "k1-export":
        if rc == 0 and st == "PASSED" and not doc.get("reasons"):
            return True, (f"PASSED: {len(doc.get('runs') or [])} K1 runs, slowest export "
                          f"{doc.get('export_max_s')}s (bound {doc.get('bound_s')}s), "
                          f"{doc.get('wall_s')}s"), []
    why = f"{st} (step rc {rc})"
    cause: list[str] = []
    fail = doc.get("fail") if isinstance(doc.get("fail"), dict) else {}
    if fail:
        why = (f"{st} at {str(fail.get('cmd'))[:160]} (rc {fail.get('returncode')}, "
               f"sandbox {fail.get('status')})")
        cause += _tail_lines(fail.get("tail"), 12)
    for key in ("why", "log_tail"):
        cause += _tail_lines(doc.get(key), 6 if key == "why" else 8)
    if name == "base-suite":
        cause += _tail_lines("\n".join(doc.get("summary_lines") or []), 6)
    return False, why, cause


def smoke_check(sm: str) -> tuple[bool, list[str]]:
    """The smoke test's verdict (read only): the preflight row, then one row per pilot record
    with the cause lines of a failed one. True only when every row passed."""
    steps = _smoke_steps(sm)
    lines = [f"smoke test {sm}"]
    ok = True
    pf = steps.get("preflight")
    lines.append(f"{'PASS' if pf and pf[0] == 0 else 'FAIL'}  preflight       "
                 f"rc {pf[0] if pf else 'NOT RUN'}")
    ok &= bool(pf and pf[0] == 0)
    # round r17i: the skip audit (the round's test modules under the kit's step environment);
    # its rows are in skip-audit.log
    rc, secs = steps.get("skip-audit", (None, 0))
    au = _read(os.path.join(sm, "skip-audit.log"))
    if rc == 0 and re.search(r"(?m)^SKIP AUDIT PASSED", au):
        lines.append("PASS  skip-audit      " + (re.findall(r"(?m)^SKIP AUDIT PASSED.*$", au)
                                                     or [""])[-1] + f" [{secs}s]")
    else:
        ok = False
        why = ("NOT RUN (the smoke test stopped before this step)" if rc is None else
               "TIMED OUT" if rc == 124 else f"rc {rc}")
        lines.append(f"FAIL  skip-audit      {why} [{secs}s]")
        rows = re.findall(r"(?m)^  (?:FAIL|NOT RUN) .*$|^SKIP AUDIT .*$", au)
        lines += ["        | " + c.strip()[:200] for c in (rows[:12] + rows[-1:] if
                                                            len(rows) > 13 else rows)]
    # round r17j: the night's negatives step (every class since r18b; negatives.log)
    rc, secs = steps.get("negatives", (None, 0))
    ng = _read(os.path.join(sm, "negatives.log"))
    if rc == 0 and re.search(r"(?m)^NEGATIVES SMOKE PASSED", ng):
        lines.append("PASS  negatives       " + (re.findall(r"(?m)^NEGATIVES SMOKE PASSED.*$", ng)
                                                     or [""])[-1] + f" [{secs}s]")
    else:
        ok = False
        why = ("NOT RUN (the smoke test stopped before this step)" if rc is None else
               "TIMED OUT" if rc == 124 else f"rc {rc}")
        lines.append(f"FAIL  negatives       {why} [{secs}s]")
        rows = re.findall(r"(?m)^  (?:FAIL|NOT RUN|MISSING) .*$|^NEGATIVES SMOKE .*$", ng)
        lines += ["        | " + c.strip()[:200] for c in (rows[:12] + rows[-1:] if
                                                            len(rows) > 13 else rows)]
    night = smoke_night(sm)
    lines[0] += f" (night {night})"
    extra = {"b": SMOKE_PILOTS_B, "c": SMOKE_PILOTS_C, "d": SMOKE_PILOTS_D,
             "e": SMOKE_PILOTS_E, "f": SMOKE_PILOTS_F, "g": SMOKE_PILOTS_G,
             "h": SMOKE_PILOTS_H, "i": SMOKE_PILOTS_I, "j": SMOKE_PILOTS_J,
             "k": SMOKE_PILOTS_K, "l": SMOKE_PILOTS_L,
             "m": SMOKE_PILOTS_M}.get(night, ())
    for name, rel in SMOKE_PILOTS + extra:
        rc, secs = steps.get(name, (None, 0))
        passed, text, cause = _smoke_row(name, _json(os.path.join(sm, "pilots", rel)), rc)
        if not passed and not cause:
            cause = _tail_lines(_read(os.path.join(sm, name + ".log")), 8)
        ok &= passed
        lines.append(f"{'PASS' if passed else 'FAIL'}  {name:<15} {text} [{secs}s]")
        lines += ["        | " + c for c in cause]
    return ok, lines


def smoke_check_main(sm: str) -> int:
    ok, lines = smoke_check(sm)
    print("\n".join(lines))
    return 0 if ok else 1


# ------------------------------------------------------------------ round r17j: negatives smoke
# Night A 20261114T104324Z and 20261116T013600Z: every suite step passed, then the negatives step
# failed SandboxNegative (test_connection_storm_is_capped ran 58.0 s / 56.8 s against its 35 s
# bound inside capabilities.sandbox(); the suite step passed it at 26-30 s). Nothing ran the
# negatives' classes before a night. The smoke test now runs the night's negatives step (same
# command, same variables) on every class of tests/test_capability_negatives.py but NEG_SMOKE_SLOW,
# and fails on any FAIL, any NOT RUN outside KNOWN_NOT_RUN and any class that did not run.
NEG_MODULE = "tests.test_capability_negatives"
# Round r18b (e2-status.md section 33): night 20261119T210338Z passed SMOKE and closed G1 on
# K1OracleNegative, the class the smoke test left out: round r18 changed the runner, and that
# changed K1 numbers no step before the night measured. The smoke test now runs every class; the
# whole negatives step took 1023 s on that night (K1 builds cached), inside SMOKE_NEG_S (2400 s).
# Left as a mechanism: a class listed here again needs its reason and a measured time.
NEG_SMOKE_SLOW: dict[str, str] = {}


def _testcase_classes(tree: ast.Module) -> list[str]:
    """Top-level classes of a module that are unittest.TestCase subclasses (directly, or through
    a class of the same module), in source order; names starting with '_' are bases, left out."""
    tc: set[str] = set()
    names = []
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        for b in node.bases:
            n = b.attr if isinstance(b, ast.Attribute) else getattr(b, "id", "")
            if n == "TestCase" or n in tc:
                tc.add(node.name)
                break
        if node.name in tc and not node.name.startswith("_"):
            names.append(node.name)
    return names


def neg_smoke_ids(root: str) -> list[str]:
    """The negatives classes the smoke test runs: every TestCase class of the negatives module
    (read with ast, nothing imported) but NEG_SMOKE_SLOW, as test ids, sorted: the order in which
    the night's step (unittest loading the whole module) runs them. A class added later is run by
    the smoke test without editing this list."""
    path = os.path.join(root, "tests", "test_capability_negatives.py")
    return sorted(f"{NEG_MODULE}.{c}" for c in _testcase_classes(ast.parse(_read(path)))
                  if c not in NEG_SMOKE_SLOW)


def neg_smoke_check(d: str, root: str) -> tuple[bool, list[str]]:
    """The negatives smoke record DIR/tests/negatives.json classified as G1 classifies the night's
    negatives record (K.verdict_of, known_not_run for step 'negatives'), plus: every class of
    neg_smoke_ids has a recorded test (a class error in setUpClass counts as recorded and FAIL),
    and no class outside them ran. True only when nothing failed."""
    ids = neg_smoke_ids(root)
    L = [f"negatives smoke {d}: {len(ids)} classes of {NEG_MODULE}; left out (slow): "
         + (", ".join(sorted(NEG_SMOKE_SLOW)) or "none")]
    rec, why = K.read_record(os.path.join(d, "tests", "negatives.json"))
    if rec is None:
        L += [f"  FAIL      record tests/negatives.json unusable ({why})",
              "NEGATIVES SMOKE FAILED: no record"]
        return False, L
    fails, unknown, known, seen = [], [], [], set()
    for r in rec["tests"]:
        tid = str(r.get("id", "?"))
        m = re.match(r"^\w+ \(([\w.]+)\)$", tid)
        cls = m.group(1) if m else tid.rsplit(".", 1)[0]
        seen.add(cls)
        v, why = K.verdict_of(r)
        if v == "FAIL":
            fails.append((tid, why))
        elif v == "NOT RUN":
            kn = known_not_run("negatives", r)
            (known if kn else unknown).append((tid, why + (f"  (known: {kn})" if kn else "")))
    missing = [i for i in ids if i not in seen]
    extra = sorted(c for c in seen if c.startswith(NEG_MODULE + ".") and c not in ids)
    for tid, why in fails:
        L.append(f"  FAIL      {tid}  {why[:300]}")
    for tid, why in unknown:
        L.append(f"  NOT RUN   {tid}  {why[:200]}  <- outside the known list: closes G1 at night")
    for tid, why in known:
        L.append(f"  known     {tid}  {why[:200]}")
    for i in missing:
        L.append(f"  MISSING   {i}  no test of this class was recorded")
    for c in extra:
        L.append(f"  FAIL      {c}  ran, but the smoke test runs only {len(ids)} classes")
    ok = not fails and not unknown and not missing and not extra and bool(rec["tests"])
    L.append(f"NEGATIVES SMOKE {'PASSED' if ok else 'FAILED'}: {len(rec['tests'])} tests in "
             f"{len(seen)} classes, FAIL {len(fails) + len(extra)}, NOT RUN outside the known "
             f"list {len(unknown)}, known {len(known)}, classes not run {len(missing)}")
    return ok, L


# ------------------------------------------------------------------ round r17j: resume warning
def resume_warning(stamp: str, redo: str = "") -> list[str]:
    """Lines to print before a resume of STAMP (empty: nothing to warn about). A resume re-runs
    gate.suite unless its rc is 0 (or REDO matches it); g1_check then reads every record under
    tests/, the late.* ones too (late.test_builds runs AFTER the gate: its CachedInstall skips are
    declared for suite.test_builds only), so a re-run gate closes G1 on them. Documented, not
    changed (P7: the gate's inputs are not this round's to change)."""
    rcf = os.path.join(stamp, "state", "gate.suite.rc")
    done = _read(rcf).strip() == "0"
    if done and not (redo and fnmatch.fnmatchcase("gate.suite", redo)):
        return []
    late = sorted(os.path.basename(p)
                  for p in glob.glob(os.path.join(stamp, "tests", "late.*.json")))
    if not late:
        return []
    return [f"WARNING: this resume re-runs gate.suite (state/gate.suite.rc "
            f"{_read(rcf).strip() or 'missing'}) and G1 reads every record under tests/, also "
            f"{', '.join(late)}, written by a step that runs after the gate. Its skips are "
            "declared for the suite step only, so the re-run gate closes G1 on them.",
            "WARNING: start a fresh night instead: hard-run-e2/noche-a.sh smoke, then "
            "hard-run-e2/noche-a.sh start (e2-status.md section 29). Ctrl-C now to stop."]


# ------------------------------------------------------------------ round r17i: skip audit
# Night A 20261110T160405Z: tests.test_r17h.SnapshotRelinks skipped ('use a btrfs TMPDIR') because
# the kit runs its suite steps with TMPDIR on tmpfs and the round had only run that test with a
# btrfs TMPDIR; the skip was outside KNOWN_NOT_RUN and closed G1 after a 4 h suite. The smoke
# test now runs, under the kit's own step environment, the modules a round touched (and the
# decorator skips of all of them, scanned without running) and classifies them as G1 would.
# Nothing here changes G1: skip_audit reuses K.verdict_of and known_not_run as they are.
AUDIT_ALWAYS = "test_r17"            # every tests/test_r17*.py module is always run
_STAMP_RE = re.compile(r"^\d{8}T\d{6}Z$")
_MOD_RE = re.compile(r"\b(tests\.test_\w+?)\.[A-Za-z_]\w*(?:\.|\)|$)")


def suite_modules(root: str) -> list[str]:
    """The suite modules of noche-a.sh load_modules: tests/test_*.py minus the negatives."""
    d = os.path.join(root, "tests")
    return sorted(f[:-3] for f in os.listdir(d) if f.startswith("test_") and f.endswith(".py")
                  and f != "test_capability_negatives.py")


def last_suite_stamp(runs_base: str) -> str | None:
    """The newest stamp under runs_base whose suite steps wrote records (it ran outside)."""
    names = sorted((n for n in os.listdir(runs_base) if _STAMP_RE.match(n)), reverse=True) \
        if os.path.isdir(runs_base) else []
    for n in names:
        s = os.path.join(runs_base, n)
        t = os.path.join(s, "tests")
        if os.path.isfile(os.path.join(s, "tree.sha256")) and os.path.isdir(t) and any(
                f.startswith("suite.") and f.endswith(".json") for f in os.listdir(t)):
            return s
    return None


def audit_modules(root: str, runs_base: str) -> tuple[list[str], str]:
    """(modules, note): every tests/test_r17* module, every test module that is new or changed
    since the newest stamp whose suite ran, and every module naming a changed helper
    (tests/_*.py, tests/__init__.py). No such stamp: every suite module."""
    mods = suite_modules(root)
    stamp = last_suite_stamp(runs_base)
    if stamp is None:
        return mods, f"no stamp under {runs_base} ran the suite: every suite module"
    exact, _prefix = K.manifest_read(os.path.join(stamp, "tree.sha256"))
    tests = os.path.join(root, "tests")
    changed = set()
    for f in sorted(os.listdir(tests)):
        if not f.endswith(".py"):
            continue
        if exact.get("tests/" + f) != _sha_file(os.path.join(tests, f)):
            changed.add(f[:-3])
    helpers = {c for c in changed if not c.startswith("test_")}
    out = []
    for m in mods:
        text = _read(os.path.join(tests, m + ".py"))
        if (m.startswith(AUDIT_ALWAYS) or m in changed
                or any(re.search(rf"\b{re.escape(h)}\b", text) for h in helpers)):
            out.append(m)
    return out, (f"since stamp {os.path.basename(stamp)}: changed {sorted(changed) or 'none'}; "
                 f"always {AUDIT_ALWAYS}*")


def _flat(suite):
    for t in suite:
        if isinstance(t, unittest.TestSuite):
            yield from _flat(t)
        else:
            yield t


def skip_scan(outdir: str, modules: list[str]) -> int:
    """Load each module as the kit's unit step does (cwd on sys.path) and record, without
    running anything, every test a skip decorator (class or method) already skipped here."""
    root = os.getcwd()
    if root not in sys.path:
        sys.path.insert(0, root)
    os.makedirs(outdir, exist_ok=True)
    loader = unittest.TestLoader()
    for m in modules:
        recs, n = [], 0
        try:
            suite = loader.loadTestsFromName("tests." + m)
        except Exception as e:  # noqa: BLE001 - recorded, as the unit step records it
            recs.append({"id": "tests." + m, "outcome": "error",
                         "detail": f"cannot load: {type(e).__name__}: {e}", "wall_s": 0})
            suite = []
        for t in _flat(suite):
            n += 1
            cls = type(t)
            meth = getattr(cls, getattr(t, "_testMethodName", ""), None)
            for o in (cls, meth):
                if o is not None and getattr(o, "__unittest_skip__", False):
                    recs.append({"id": t.id(), "outcome": "skip", "wall_s": 0,
                                 "detail": str(getattr(o, "__unittest_skip_why__", ""))})
                    break
        for e in loader.errors:
            recs.append({"id": "loader", "outcome": "error", "detail": e[-3000:], "wall_s": 0})
        loader.errors.clear()
        _write_json(os.path.join(outdir, f"suite.{m}.json"),
                    {"names": ["tests." + m], "scanned": n, "tests": recs, "static": True})
    return 0


def _audit_step(tid: str, fallback: str) -> str:
    m = _MOD_RE.search(tid)
    return "suite." + m.group(1)[len("tests."):] if m else fallback


AUDIT_JAIL_RE = re.compile(r"BLOCKED_OUTSIDE_JAIL|sandbox refused|sandbox cannot start|uid_map|"
                           r"unshare|no_new_privs|user ns|agent jail")


def skip_audit(d: str, jail: bool = False) -> tuple[bool, list[str]]:
    """Classify the records of DIR/tests (run) and DIR/static (scanned; a module that also ran
    is read from its run) with K.verdict_of and known_not_run, as G1 does. Passed: no FAIL and
    no NOT RUN skip outside KNOWN_NOT_RUN. jail=True (only for runs inside the agent jail,
    where the sandbox cannot start): skips whose reason names the jail are listed apart and do
    not fail the audit; a night never runs with it."""
    rows = {"FAIL": [], "UNKNOWN": [], "known": [], "jail": []}
    ran, scanned, nrun = set(), 0, 0
    for sub in ("tests", "static"):
        p = os.path.join(d, sub)
        for f in sorted(os.listdir(p)) if os.path.isdir(p) else []:
            if not f.endswith(".json"):
                continue
            sid = f[:-5]
            if sub == "static" and sid in ran:
                continue
            rec, why = K.read_record(os.path.join(p, f))
            if rec is None:
                rows["FAIL"].append((sid, f"record {sub}/{f} unreadable ({why})"))
                continue
            if sub == "tests":
                ran.add(sid)
                nrun += len(rec["tests"])
            else:
                scanned += 1
            for r in rec["tests"]:
                tid = str(r.get("id", "?"))
                step = _audit_step(tid, sid)
                v, why = K.verdict_of(r)
                detail = str(r.get("detail") or "").splitlines()[:1]
                reason = (detail[0] if detail and r.get("outcome") == "skip" else why)[:200]
                if jail and v != "PASS" and AUDIT_JAIL_RE.search(str(r.get("detail") or "")):
                    rows["jail"].append((tid, reason))
                elif v == "FAIL":
                    rows["FAIL"].append((tid, reason))
                elif v == "NOT RUN":
                    kn = known_not_run(step, r)
                    rows["known" if kn else "UNKNOWN"].append(
                        (tid, reason + (f"  (known: {kn})" if kn else "")))
    ok = not rows["FAIL"] and not rows["UNKNOWN"]
    L = [f"skip audit {d}: {nrun} tests run in {len(ran)} step(s), decorator skips scanned in "
         f"{scanned} more module(s)" + (" (--jail: jail-only skips listed apart)" if jail else "")]
    for k, label in (("FAIL", "FAIL      "), ("UNKNOWN", "NOT RUN   "), ("known", "known     "),
                     ("jail", "jail-only ")):
        for tid, why in rows[k]:
            tail = "  <- outside the known list: closes G1 at night" if k == "UNKNOWN" else ""
            L.append(f"  {label}{tid}  {why}{tail}")
    L.append(f"SKIP AUDIT {'PASSED' if ok else 'FAILED'}: FAIL {len(rows['FAIL'])}, NOT RUN "
             f"outside the known list {len(rows['UNKNOWN'])}, known {len(rows['known'])}"
             + (f", jail-only {len(rows['jail'])}" if jail else ""))
    return ok, L


_HEX40 = re.compile(r"\b[0-9a-f]{40}\b")


def plan_shas(root: str) -> list[str]:
    """The shas that the plan's own files name: the K1 two-point selection and the K2 claims."""
    out: set[str] = set()
    for rel in ["calib/k1e2/selection.json"] + [
            os.path.join("calib/k2/claims", n) for n in sorted(
                os.listdir(os.path.join(root, "calib/k2/claims")))
            if n.endswith(".json")]:
        out.update(_HEX40.findall(_read(os.path.join(root, rel))))
    return sorted(out)


def main(argv: list[str]) -> int:
    if len(argv) == 4 and argv[:2] == ["manifest", "write"]:
        return K.manifest_write(argv[2], argv[3])
    if len(argv) == 4 and argv[:2] == ["manifest", "check"]:
        return K.manifest_check(argv[2], argv[3])
    if argv[:1] == ["nice"]:
        return K.nice_main()
    if len(argv) >= 3 and argv[0] == "unit":
        return K.unit(argv[1], argv[2:])
    if len(argv) in (4, 5) and argv[0] == "e1gate":
        return e1gate(argv[1], argv[2], argv[3], argv[4] if len(argv) == 5 else None)
    if len(argv) == 2 and argv[0] == "summary":
        return summary(argv[1])
    if len(argv) == 2 and argv[0] == "testgate":
        return testgate(argv[1])
    if len(argv) in (2, 3) and argv[0] == "shm":
        return shm_main(argv[1], *argv[2:])
    if len(argv) in (2, 3) and argv[0] == "shm-ballast":
        return shm_ballast_main(argv[1], *argv[2:])
    if argv == ["infra-steps"]:
        print("\n".join(INFRA_STEPS))
        return 0
    if len(argv) == 3 and argv[0] == "infra-scan":
        return infra_scan_main(argv[1], argv[2])
    if len(argv) == 4 and argv[0] == "fail-lines":
        return fail_lines_main(argv[1], argv[2], argv[3])
    if len(argv) == 2 and argv[0] == "smoke-check":
        return smoke_check_main(argv[1])
    if len(argv) in (2, 3) and argv[0] == "suite-installs":
        return suite_installs_main(argv[1], argv[2] if len(argv) == 3 else None)
    if len(argv) == 3 and argv[0] == "audit-modules":
        mods, note = audit_modules(argv[1], argv[2])
        print(note, file=sys.stderr)
        print("\n".join(mods))
        return 0
    if len(argv) >= 3 and argv[0] == "skip-scan":
        return skip_scan(argv[1], argv[2:])
    if len(argv) >= 3 and argv[0] == "unit-one":
        sys.path.append(HERE)
        return K.unit(argv[1], argv[2:])
    if len(argv) in (2, 3) and argv[0] == "skip-audit" and argv[2:] in ([], ["--jail"]):
        ok, lines = skip_audit(argv[1], jail=argv[2:] == ["--jail"])
        print("\n".join(lines))
        return 0 if ok else 1
    if len(argv) == 2 and argv[0] == "neg-smoke-ids":
        print("\n".join(neg_smoke_ids(argv[1])))
        return 0
    if len(argv) == 3 and argv[0] == "neg-smoke-check":
        ok, lines = neg_smoke_check(argv[1], argv[2])
        print("\n".join(lines))
        return 0 if ok else 1
    if len(argv) in (2, 3) and argv[0] == "resume-warn":
        lines = resume_warning(argv[1], argv[2] if len(argv) == 3 else "")
        if lines:
            print("\n".join(lines))
        return 0
    if len(argv) == 2 and argv[0] == "shas":
        print("\n".join(plan_shas(argv[1])))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
