# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Which tests a patch must pass, and how base and patched runs are judged (design 6.6).

select() is a port of backbranch.sh tests_for() (walk up from every touched file to the
directory that has tests; the main regression suite when the backend is touched) with the
E2 additions, and with paths from every header kind (backbranch read only '+++ b/', so a
deleted or renamed-away file selected nothing).

The base install is the harness on both sides: the client programs (psql), the sql/ and
expected/ files and the judge all come from the base; only the server (and the server-side
regress.so, which must match the server's ABI) comes from the patched install. TAP suites
are NOT RUN (no_loopback_profile): PostgreSQL::Test::Cluster needs loopback TCP, which the
run profile denies. Under D4 strict, any NOT RUN selection makes the item
INCONCLUSIVE(tests_not_run), never FIXES (patches.patch_verdict)."""
from __future__ import annotations

import os
import posixpath
from dataclasses import dataclass, field

KINDS = ("regress", "isolation", "tap")
_KIND_DIR = {"regress": "sql", "isolation": "specs", "tap": "t"}
ISOLATION_AREAS = ("src/backend/access/", "src/backend/storage/", "src/backend/executor/",
                   "src/backend/commands/", "src/backend/utils/time/")
REGRESS_AREAS = ("src/backend/", "src/include/", "src/common/", "src/port/", "src/fe_utils/")
BUILD_SYSTEM_PREFIXES = ("configure", "Makefile", "GNUmakefile", "meson")
# paths that change what is built without being compiled code a suite walks up to: configure
# sources src/template/<os> and config/*.m4; *.mk and the perl/shell generators
# (Gen_fmgrtab.pl, genbki.pl, gen_export.pl, ...) write sources at build time
BUILD_SYSTEM_DIRS = ("src/template/", "config/")
BUILD_SYSTEM_SUFFIXES = (".mk", ".m4", ".pl", ".pm", ".sh")
PARTIAL = "partial (build system touched)"
DOC_ONLY = "none (doc only)"


@dataclass(frozen=True)
class Suite:
    dir: str
    kind: str                         # regress | isolation | tap
    reason: str
    tests: tuple[str, ...] = ()       # set for the patch_tests group only

    def to_dict(self) -> dict:
        d = {"dir": self.dir, "kind": self.kind, "reason": self.reason}
        if self.tests:
            d["tests"] = list(self.tests)
        return d


@dataclass(frozen=True)
class Layout:
    """Directories of the BASE tree that have a sql/, specs/ or t/ child (from
    `git ls-tree -r -d --name-only <base>`): where tests live."""
    dirs: frozenset

    @classmethod
    def from_lines(cls, text: str) -> "Layout":
        return cls(frozenset(ln.strip() for ln in text.splitlines() if ln.strip()))

    def kinds(self, d: str) -> list[str]:
        return [k for k in KINDS if f"{d}/{_KIND_DIR[k]}" in self.dirs]


def _walk_up(path: str, layout: Layout) -> str | None:
    d = posixpath.dirname(path)
    while d not in (".", "", "src"):
        if layout.kinds(d):
            return d
        d = posixpath.dirname(d)
    return None


def _build_system(path: str) -> bool:
    base = posixpath.basename(path)
    if _patch_test(path) or "/t/" in path or path.startswith("src/test/perl/"):
        return False                  # test files and the TAP framework are not the build
    return (base.startswith(BUILD_SYSTEM_PREFIXES) or path.startswith(BUILD_SYSTEM_DIRS)
            or base.endswith(BUILD_SYSTEM_SUFFIXES)
            or (path.startswith("src/include/catalog/") and path.endswith(".dat")))


def _patch_test(path: str) -> tuple[str, str, str] | None:
    """(suite dir, kind, test name) when path is a test file the patch adds."""
    parts = path.split("/")
    if len(parts) < 3:
        return None
    d, sub, name = "/".join(parts[:-2]), parts[-2], parts[-1]
    if sub == "sql" and name.endswith(".sql"):
        return d, "regress", name[:-4]
    if sub == "specs" and name.endswith(".spec"):
        return d, "isolation", name[:-5]
    if sub == "t" and name.endswith(".pl"):
        return d, "tap", name[:-3]
    return None


def select(touched, added=(), deleted=(), renamed=(), *, layout: Layout) -> list[Suite]:
    """Suites to run for a patch whose headers name these paths (design 6.6). Every path of
    every kind counts: touched, added, deleted, and both names of a rename."""
    paths = set(touched) | set(added) | set(deleted)
    for a, b in renamed:
        paths |= {a, b}
    if paths and all(p.startswith("doc/") for p in paths):
        return []
    out: dict[tuple[str, str], Suite] = {}

    def add(d, kind, reason):
        out.setdefault((d, kind), Suite(d, kind, reason))
    for p in sorted(paths):
        d = _walk_up(p, layout)
        if d:
            for k in layout.kinds(d):
                add(d, k, f"walk up from {p}")
        if p.startswith(REGRESS_AREAS):
            add("src/test/regress", "regress", f"core area {p.split('/')[1]}/{p.split('/')[2]}"
                if p.count("/") >= 2 else "core area")
        if p.startswith(ISOLATION_AREAS):
            add("src/test/isolation", "isolation", "concurrency area")
        if _build_system(p):
            add("src/test/regress", "regress", "build system touched")
    groups: dict[tuple[str, str], list[str]] = {}
    for p in sorted(set(added) | {b for _a, b in renamed}):
        t = _patch_test(p)
        if t:
            groups.setdefault((t[0], t[1]), []).append(t[2])
    suites = sorted(out.values(), key=lambda s: (s.dir, s.kind))
    for (d, k), names in sorted(groups.items()):
        suites.append(Suite(d, k, "patch_tests", tuple(sorted(names))))
    return suites


def coverage(touched, added=(), deleted=(), renamed=()) -> str:
    paths = set(touched) | set(added) | set(deleted) | {x for r in renamed for x in r}
    if paths and all(p.startswith("doc/") for p in paths):
        return DOC_ONLY
    return PARTIAL if any(_build_system(p) for p in paths) else "full"


def plan(suites, *, unsupported: dict | None = None) -> tuple[list[Suite], list[dict]]:
    """(suites to run, not_run rows). TAP is NOT RUN(no_loopback_profile); tests the guard
    refuses even in regress mode are NOT RUN(harness_unsupported) on both sides."""
    run, not_run = [], []
    unsupported = unsupported or {}
    for s in suites:
        if s.kind == "tap":
            not_run.append({"dir": s.dir, "kind": s.kind, "why": "no_loopback_profile"})
            continue
        run.append(s)
        for t in sorted(unsupported.get(s.dir, ())):
            not_run.append({"dir": s.dir, "kind": s.kind, "test": t,
                            "why": "harness_unsupported"})
    return run, not_run


def run_layout(base_inst, patched_inst) -> dict:
    """Which install provides what in a patched suite run (the run.json keys of WP3): server
    from the patched install, client, sql/expected and judge from the base; regress.so (server
    side, same ABI as the server) from the patched install."""
    return {"server_bindir": patched_inst.bindir,
            "client_bindir": base_inst.bindir,
            "client_libdir": os.path.join(base_inst.prefix, "lib"),
            "regress_dir": base_inst.regress_dir,
            "regress_libdir": os.path.join(patched_inst.prefix, "lib", "pcg-regress"),
            "expected_from": "base", "harness": "base"}


def expected_files(regress_dir: str, test: str) -> list[str]:
    """expected/<test>.out and its _N alternatives that exist, from the BASE regress dir."""
    exp = os.path.join(regress_dir, "expected")
    out = []
    for n in [""] + [f"_{k}" for k in range(10)]:
        p = os.path.join(exp, f"{test}{n}.out")
        if os.path.isfile(p):
            out.append(p)
    return out


def judge(result: bytes, test: str, *, base, patched) -> tuple[str, str]:
    """('pass'|'fail', matching file) for one test's results/<t>.out from the PATCHED server,
    compared by the host with the BASE install's expected files only (any alternative
    matches). The patched install is named so that the choice is visible: its expected files
    are written by the patch and are never the judge."""
    del patched
    files = expected_files(base.regress_dir, test)
    for p in files:
        with open(p, "rb") as f:
            if f.read() == result:
                return "pass", p
    return "fail", files[0] if files else ""


def _fails(runs, t):
    vals = [r[t] for r in runs if r.get(t) in ("pass", "fail")]
    return sum(v == "fail" for v in vals), len(vals)


def classify(base_runs, patched_runs, *, changed=(), removed=(), added=()) -> dict:
    """Per-test classes from base and patched runs (each run: {test: pass|fail|not_run}).
    new_failure = passes in every base run and fails in every patched run; patch_test_failure
    = a test the patch adds fails in every patched run. preexisting, flaky (k/n failures per
    side), fixed_by_patch, removed_by_patch and expected_changed_by_patch are listed and never
    count as BREAKS; a test whose sql or expected file the patch changed is never a pass.
    A changed test that fails in any patched run against the BASE expected file is also in
    unjudged_changed: the failure may be the change the patch intends or a breakage the patch
    hid by editing the test, and nothing here can tell which, so it blocks FIXES
    (patches._tests_not_run) instead of vanishing (lens finding r4/e2)."""
    out = {"new_failures": [], "patch_test_failures": [], "preexisting": [], "flaky": [],
           "fixed_by_patch": [], "expected_changed_by_patch": [], "removed_by_patch": [],
           "unjudged_changed": [], "passed": [], "not_run": []}
    tests = sorted({t for r in list(base_runs) + list(patched_runs) for t in r}
                   | set(changed) | set(removed) | set(added))
    for t in tests:
        if t in removed:
            out["removed_by_patch"].append(t)
            continue
        bk, bn = _fails(base_runs, t)
        pk, pn = _fails(patched_runs, t)
        if t in changed:
            out["expected_changed_by_patch"].append(t)
            if pk or pn == 0:
                out["unjudged_changed"].append(t)
            continue
        if t in added:
            if pn == 0:
                out["not_run"].append(t)
            elif pk == pn:
                out["patch_test_failures"].append(t)
            elif pk == 0:
                out["passed"].append(t)
            else:
                out["flaky"].append({"test": t, "base": "0/0", "patched": f"{pk}/{pn}"})
            continue
        if bn == 0 or pn == 0:
            out["not_run"].append(t)
        elif bk == 0 and pk == pn:
            out["new_failures"].append(t)
        elif bk == bn and pk == pn:
            out["preexisting"].append(t)
        elif bk == bn and pk == 0:
            out["fixed_by_patch"].append(t)
        elif bk == 0 and pk == 0:
            out["passed"].append(t)
        else:
            out["flaky"].append({"test": t, "base": f"{bk}/{bn}", "patched": f"{pk}/{pn}"})
    return out


def needs_rerun(base_runs, patched_runs, *, target: int = 3) -> bool:
    """Each side runs once; a suite where the sides disagree on any test reruns to `target`
    runs per side."""
    if len(base_runs) >= target and len(patched_runs) >= target:
        return False
    tests = {t for r in list(base_runs) + list(patched_runs) for t in r}
    for t in tests:
        vals = {r.get(t) for r in list(base_runs) + list(patched_runs)} - {None, "not_run"}
        if len(vals) > 1:
            return True
    return False
