# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""The suites of one patched item, run and judged (design-e2 6.6, round r29e W6/W7).

For every selected suite: suites plan (run.suite_plan; TAP and unrunnable suites are NOT RUN),
the base side and the patched side each run once in their own cluster (run.run_suite: server
= that install, client = the base's), the HOST judges every output against an expected file
(never the runner, never the patched install's files), sides that disagree rerun to 3 runs
each (suites.needs_rerun), and suites.classify gives the classes. Decisions of
hard/r29e/diseno-r29e.md section 7: (d) contrib suites run (their module is built in both
installs), (e) the base's own sql runs unguarded, as the r18 prefix replay.

Which files the patched side runs and which expected file judges it:
- tests the patch ADDS (the patch_tests group): the patch's own sql/spec and expected files
  (there is no other); they can only give patch_test_failure (BREAKS) or pass.
- tests whose sql/spec/expected the patch CHANGES: trust upstream (decision 5, r27, W7): the
  patch's files, its expected file is that test's oracle; trust local: the base's files, and
  the test stays expected_changed_by_patch (a failure there is unjudged_changed, never a pass).
- every other test: the base's sql and the base's expected files.
Base runs are cached per base install, plan, engine and profile (baseline_path)."""
from __future__ import annotations

import hashlib
import json
import os
import shutil

from . import builds, patches, run, suites

TARGET_RUNS = 3
BASELINE_DIR = "baselines"
_SUBDIRS = {"regress": ("sql", "expected"), "isolation": ("specs", "expected")}
_EXT = {"sql": ".sql", "specs": ".spec"}


def _h8(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()[:8]


def engine_digest() -> str:
    """The code that runs and reads a suite: runner_inner.py and run.py."""
    h = hashlib.sha256()
    for name in ("runner_inner.py", "run.py"):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), name), "rb") as f:
            h.update(f.read())
    return h.hexdigest()


def baseline_path(base_inst, plan: dict) -> str:
    """baselines/<base12>-<flags8>-<suite8>-<engine8>-<profile8>.json (design 6.6)."""
    key = {k: v for k, v in plan.items() if k != "assets"}
    return builds._p(BASELINE_DIR, f"{base_inst.sha[:12]}-{base_inst.flags_digest[:8]}-"
                     f"{_h8(key)}-{engine_digest()[:8]}-{_h8(run.SUITE_LIMITS)}.json")


def _load_baseline(path: str, install_digest: str) -> list:
    try:
        with open(path) as f:
            d = json.load(f)
    except (OSError, ValueError):
        return []
    if d.get("install_digest") != install_digest or not isinstance(d.get("runs"), list):
        return []
    return d["runs"]


def _store_baseline(path: str, install_digest: str, runs: list) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"install_digest": install_digest, "runs": runs}, f, sort_keys=True)
    os.replace(tmp, path)


def suite_files(files: dict, d: str, kind: str) -> dict:
    """{test: {"changed"|"added"|"deleted"}} for the test files of suite dir d the patch
    names (sql/spec and expected, alternatives _N included)."""
    out: dict = {}
    sub_in, sub_exp = _SUBDIRS[kind]
    added, deleted = set(files.get("added") or ()), set(files.get("deleted") or ())
    for p in sorted(set(files.get("touched") or ()) | added | deleted):
        if not p.startswith(d + "/"):
            continue
        rest = p[len(d) + 1:].split("/")
        if len(rest) != 2:
            continue
        sub, name = rest
        if sub == sub_in and name.endswith(_EXT[sub_in]):
            t = name[:-len(_EXT[sub_in])]
        elif sub == sub_exp and name.endswith(".out"):
            t = name[:-4]
            if len(t) > 2 and t[-2] == "_" and t[-1].isdigit():
                t = t[:-2]
        else:
            continue
        if sub == sub_in:
            st = "added" if p in added else "deleted" if p in deleted else "changed"
        else:
            # review r29e #1: only the sql/spec file adds or deletes a test. An expected file
            # (or an _N alternative) the patch adds or deletes for an existing test changes
            # it: judged against the base's expected under trust local, never the patch's.
            st = "changed"
        if sub == sub_in or t not in out:
            out[t] = st
    return out


def overlay_assets(base_assets: str, dest: str, ptree: str, d: str, kind: str, tests,
                   *, pstate: str, origin: str | None = None) -> str:
    """dest = the base assets' sql|specs and expected dirs, with the patch's files of tests
    written over them (blob_at from tree P; a test the patch deletes is removed). Data files
    and everything else stay the base's (the runner reads them from the base regress dir)."""
    if os.path.lexists(dest):
        shutil.rmtree(dest)
    os.makedirs(dest)
    for sub in _SUBDIRS[kind]:
        src = os.path.join(base_assets, sub)
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(dest, sub))
        else:
            os.makedirs(os.path.join(dest, sub))
    for name in ("Makefile", "isolation_schedule", "parallel_schedule"):
        s = os.path.join(base_assets, name)
        if os.path.isfile(s):
            shutil.copy(s, os.path.join(dest, name))
    sub_in, sub_exp = _SUBDIRS[kind]
    for t in tests:
        for sub, suffixes in ((sub_in, [_EXT[sub_in]]),
                              (sub_exp, [".out"] + [f"_{k}.out" for k in range(10)])):
            for sfx in suffixes:
                rel = f"{d}/{sub}/{t}{sfx}"
                target = os.path.join(dest, sub, t + sfx)
                data = patches.blob_at(ptree, rel, pstate=pstate, origin=origin)
                if os.path.lexists(target):
                    os.unlink(target)
                if data is not None:
                    with open(target, "wb") as f:
                        f.write(data)
    for root, _dirs, fs in os.walk(dest):
        for n in fs:
            os.chmod(os.path.join(root, n), 0o444)
    return dest


def judge_outputs(outputs: dict, tests, exp_dir_of) -> dict:
    """{test: pass|fail|not_run}: pass when the output equals one expected file (or an _N
    alternative) of exp_dir_of(test); no output = not_run."""
    res = {}
    for t in tests:
        b = outputs.get(t)
        if b is None:
            res[t] = "not_run"
            continue
        files = suites.expected_files(exp_dir_of(t), t)
        res[t] = "pass" if any(_read(p) == b for p in files) else "fail"
    return res


def _read(p: str) -> bytes:
    with open(p, "rb") as f:
        return f.read()


def run_item_suites(it: dict, base_inst, patched_inst, *, pstate: str, work: str,
                    run_suite=None, plan_of=None, origin: str | None = None) -> dict:
    """it["tests"] for an item whose patched build is ok (base_inst held by the caller)."""
    run_suite = run_suite or run.run_suite
    plan_of = plan_of or (lambda s: run.suite_plan(s, base_sha=base_inst.sha,
                                                   regress_dir=base_inst.regress_dir,
                                                   origin=origin))
    t0 = it.get("tests") or {}
    sel = list(t0.get("selection") or [])
    upstream = it.get("trust") == "upstream"
    files = it.get("files") or {}
    out = {k: [] for k in ("new_failures", "patch_test_failures", "preexisting", "flaky",
                           "fixed_by_patch", "expected_changed_by_patch", "removed_by_patch",
                           "unjudged_changed", "passed")}
    out.update(selection=sel, not_run=[], harness="base", runs=[], coverage=t0.get("coverage"),
               judge={"changed": "patch" if upstream else "base", "added": "patch"})
    ptree = (it.get("apply") or {}).get("tree") or ""
    groups_added = {(s["dir"], s["kind"]): list(s.get("tests") or ()) for s in sel
                    if s.get("reason") == "patch_tests"}
    for s in sel:
        if s.get("reason") == "patch_tests":
            continue                         # run with their suite below, patched side only
        d, kind = s["dir"], s["kind"]
        if d.startswith("src/test/modules/"):
            out["not_run"].append({"dir": d, "kind": kind, "why": "module_suite_not_built"})
            continue
        plan = plan_of(s)
        if "not_run" in plan:
            out["not_run"].append({"dir": d, "kind": kind, "why": plan["not_run"]})
            continue
        names = groups_added.pop((d, kind), [])
        try:
            _one_suite(out, it, s, plan, base_inst, patched_inst, upstream=upstream,
                       added=names, files=files, ptree=ptree, pstate=pstate, work=work,
                       run_suite=run_suite, origin=origin)
        except Exception as ex:              # noqa: BLE001 - review r29e #4
            out["not_run"].append({"dir": d, "kind": kind, "why": f"infra: {type(ex).__name__}"})
    for (d, kind), names in sorted(groups_added.items()):
        # tests the patch adds in a suite the selection does not run otherwise
        s = {"dir": d, "kind": kind, "reason": "patch_tests", "tests": names}
        plan = plan_of({"dir": d, "kind": kind, "reason": "patch_tests"})
        if "not_run" in plan or d.startswith("src/test/modules/"):
            for t in names:
                out["not_run"].append({"dir": d, "kind": kind, "test": t,
                                       "why": plan.get("not_run", "module_suite_not_built")})
            continue
        plan = dict(plan, groups=[])
        try:
            _one_suite(out, it, s, plan, base_inst, patched_inst, upstream=upstream,
                       added=names, files=files, ptree=ptree, pstate=pstate, work=work,
                       run_suite=run_suite, origin=origin)
        except Exception as ex:              # noqa: BLE001 - review r29e #4
            out["not_run"].append({"dir": d, "kind": kind, "why": f"infra: {type(ex).__name__}"})
    return out


def _one_suite(out, it, s, plan, base_inst, patched_inst, *, upstream, added, files, ptree,
               pstate, work, run_suite, origin):
    d, kind = s["dir"], s["kind"]
    sf = suite_files(files, d, kind)
    changed = sorted(t for t, st in sf.items() if st == "changed")
    removed = sorted(t for t, st in sf.items() if st == "deleted")
    added = sorted(set(added) | {t for t, st in sf.items() if st == "added"})
    base_tests = [t for g in plan["groups"] for t in g]
    base_exp = plan["assets"]
    # the patched side: the base groups without deleted tests, then the added tests
    pgroups = [[t for t in g if t not in removed] for g in plan["groups"]]
    pgroups = [g for g in pgroups if g] + [[t] for t in added if t not in base_tests]
    over = list(added) + (changed if upstream else [])
    if over:
        passets = overlay_assets(plan["assets"], os.path.join(work, d.replace("/", "__")),
                                 ptree, d, kind, over, pstate=pstate, origin=origin)
    else:
        passets = plan["assets"]
    pplan = dict(plan, groups=pgroups, assets=passets)
    ptests = [t for g in pgroups for t in g]
    patch_judged = set(over)

    def pexp(t):
        return passets if t in patch_judged else base_exp
    bpath = baseline_path(base_inst, plan)
    bruns = _load_baseline(bpath, base_inst.install_digest) if base_tests else []
    good = list(bruns)                  # the runs worth caching for later items
    pruns: list = []
    rec = {"dir": d, "kind": kind, "base_runs": 0, "patched_runs": 0, "baseline": bpath,
           "baseline_cached": bool(bruns), "status": []}

    def run_base():
        r = run_suite(base_inst, plan)
        rec["status"].append(["base", r["status"], (r.get("detail") or "")[:200]])
        j = judge_outputs(r["outputs"], base_tests, lambda t: base_exp)
        bruns.append(j)
        # review r29e #2: a failed or partial base run serves this item only; the cache keeps
        # complete runs (status ok, an output for every base test)
        if r.get("status") == "ok" and all(v != "not_run" for v in j.values()):
            good.append(j)
            _store_baseline(bpath, base_inst.install_digest, good)

    def run_patched():
        r = run_suite(patched_inst, pplan)
        rec["status"].append(["patched", r["status"], (r.get("detail") or "")[:200]])
        pruns.append(judge_outputs(r["outputs"], ptests, pexp))
    if base_tests and not bruns:
        run_base()
    run_patched()
    while suites.needs_rerun(bruns[:TARGET_RUNS] if base_tests else [{}] * TARGET_RUNS, pruns,
                             target=TARGET_RUNS):
        if base_tests and len(bruns) < TARGET_RUNS:
            run_base()
        if len(pruns) < TARGET_RUNS:
            run_patched()
        if (len(bruns) >= TARGET_RUNS or not base_tests) and len(pruns) >= TARGET_RUNS:
            break
    use_b = bruns[:max(len(pruns), 1)] if base_tests else []
    cls = suites.classify(use_b, pruns, changed=[] if upstream else changed, removed=removed,
                          added=[t for t in added if t not in base_tests])
    rec.update(base_runs=len(use_b), patched_runs=len(pruns))
    out["runs"].append(rec)
    for k in ("new_failures", "patch_test_failures", "preexisting", "flaky", "fixed_by_patch",
              "expected_changed_by_patch", "removed_by_patch", "unjudged_changed", "passed"):
        out[k] += [_qual(d, x) for x in cls[k]]
    for t in cls["not_run"]:
        out["not_run"].append({"dir": d, "kind": kind, "test": t, "why": "no_output"})


def _qual(d: str, x):
    """Test names are qualified by their suite dir except in the core regress suite."""
    if isinstance(x, dict):
        return {**x, "test": _qual(d, x["test"])}
    return x if d == run.CORE_REGRESS else f"{d}:{x}"
