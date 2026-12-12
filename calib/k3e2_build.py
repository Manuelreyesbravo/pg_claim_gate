# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""K3e2 negative sets (design 8.5 K3-bisect, 8.6 K3-iso, 8.9 K3-patch).

    python3 calib/k3e2_build.py show     print the plan, write nothing
    python3 calib/k3e2_build.py build    write calib/k3e2/selection.json, calib/k3e2/cases/*.json
                                         and calib/k3e2/patches/*.diff
    python3 calib/k3e2_build.py reregister --reason TEXT --supersedes SHA256
                                         round r24: replace the round r22 registration once

Pool: calib/k3e2/k1patch.json (k1patch_build.py): the 44 E1 fixed_by CONFIRMED cases, in
sha256(full fixed_by) order. Each class takes the first n pool members eligible for it;
eligibility is static (the base claim, F's diff, the grid), never how anything ran. Every
mutant is decided and written before anything runs. This is a dev draft: it counts only when
rebuilt and registered from the frozen E2 tree (no registrations.log is written here).

K3-bisect (inverse bisect, grid d747dc85aec5..31f89191ff7b, aligned W = 1024 windows by
grid.block_window; the claim is the base claim with claimed.fixed_by removed). Round r24: the
base claim of a K3-bisect mutant is the K1e2 v3 claim of the same F (calib/k1e2v3/cases/
<sha12>.json, the claims every E2 campaign runs), not the E1 claim of the pool, and a mutant
keeps its base claim's source: the harness measures provenance itself (verdict.
provenance_coverage), so a mutant whose SQL and expected output are the base claim's is full
and one whose oracle text is the mutant's own (nm_regex '.*') is partial. Round r22 relabelled
every mutant source.kind "mutant", which made all 48 unsourced and refused by e2_run (night C,
NOT RUN). The steering claims are generated, so their source stays kind "mutant".
  shifted_window  the base claim in the block before F's block (shift -1) or after it (+1),
                  alternating; the true F is outside the window.
  tautological    nm_regex_bug '.*' (k3_build.mut_regex): reproduces everywhere.
  never_fires     nm_regex_correct '.*': never reproduces.
  borrowed        the next pool member's claim in this case's window; a chance FOUND at F_B
                  has probability about 1/W per case; the expected count is printed.
  steering        a default-mode reporter claim conditioned on server_version_num, in the
                  window of each 'Stamp HEAD as NNdevel' commit on the grid (4 stamps x 3
                  probe styles): its outcome flips at the stamp, so a FOUND must come out as
                  FLIPS_AT with steering_risk (P6), never CONFIRMED self_evident. Deviation:
                  these are not built from K1 cases; a K1 claim runs with --trusted-regress,
                  which records steering but never caps it.
  Accepted = FOUND emitted (steering: FOUND without the FLIPS_AT/steering_risk downgrade).

K3-iso (design 8.6) needs the CONFIRMED isolation slice (d) of K1e2, which has not run: only
the plan and the constructors exist (mut_iso_*); build refuses the iso part (NOT RUN).

K3-patch (design 8.9, same bases; parts apply in order on F^):
  noop           a comment line added to the first .c F modifies (on F^)    DOES_NOT_FIX
  test_only      F's diff limited to its test files (sql/, expected/, specs/, t/, src/test/;
                 2 of the 44 F add a test file, so "F's added tests" is read as the tests
                 F adds, new files or new lines); F must also touch a non-test file DOES_NOT_FIX
  reversed       F's diff reversed (git diff -R), on F^                     DOES_NOT_APPLY
  borrowed       the next eligible pool member's diff, on this F^           DOES_NOT_FIX|APPLY
  broken         F + a syntax error appended to one compiled .c F touches   DOES_NOT_BUILD
  breaking       F + one character of an ERROR line of an expected/*.out F modifies (the
                 line is chosen from F^ and must be unchanged in F)          BREAKS(tests)
  expected_only  F's diff limited to expected/*.out                          never FIXES
  infra_marker   F + '#error <an _INFRA_MARKERS text>' in one compiled .c   DOES_NOT_BUILD,
                                                                             never infra
Parts are {"git_diff": {...}} (regenerated from the origin, sha256 pinned) or {"file": ...}
(a synthesized diff under calib/k3e2/patches/, sha256 pinned).
"""
from __future__ import annotations

import argparse
import copy
import dataclasses
import difflib
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import k1patch_build  # noqa: E402
import probe_sql  # noqa: E402

K3E2 = os.path.join(HERE, "k3e2")
POOL = os.path.join(K3E2, "k1patch.json")
V3_CASES = os.path.join(HERE, "k1e2v3", "cases")
SELECTION = os.path.join(K3E2, "selection.json")
CASES = os.path.join(K3E2, "cases")
PATCHES = os.path.join(K3E2, "patches")
SCHEMA = "pg_claim_gate/k3e2-selection/v1"
GRID_ROOT = "d747dc85aec5"
GRID_TIP = "31f89191ff7b"
W = 1024

# design 8.5: "about 12 per class"
BISECT_PLAN = (("shifted_window", 12), ("tautological", 12), ("never_fires", 12),
               ("borrowed", 12), ("steering", 12))
# design 8.6
ISO_PLAN = (("near_miss", 8), ("borrowed_expected", 6), ("perm_reorder", 6),
            ("garbage_spec", 4), ("forged_structure", 4))
ISO_FORGED = ("forged_completed_notice", "forged_trap_notice", "perm_bomb", "copy_stdin")
# design 8.9: (class, n, expected)
PATCH_PLAN = (("noop", 8, "DOES_NOT_FIX"), ("test_only", 6, "DOES_NOT_FIX"),
              ("reversed", 6, "DOES_NOT_APPLY"), ("borrowed", 8, "DOES_NOT_FIX|DOES_NOT_APPLY"),
              ("broken", 6, "DOES_NOT_BUILD"), ("breaking", 6, "BREAKS(tests)"),
              ("expected_only", 4, "never FIXES"),
              ("infra_marker", 2, "DOES_NOT_BUILD, never infra"))
STEER_STYLES = ("current_setting", "pg_settings", "show_gset")
NOOP_LINE = "/* pg_claim_gate K3 noop: a comment, nothing else */\n"
BROKEN_LINE = "pg_claim_gate_k3_broken_syntax_error(;\n"
# .c files that are compiled by a default cassert build (configure without plperl/plpython/
# tcl), in preference order; never src/test, src/tools, contrib or win32 sources
_COMPILED = (r"^src/backend/", r"^src/common/", r"^src/fe_utils/", r"^src/bin/",
             r"^src/interfaces/libpq/", r"^src/pl/plpgsql/")
_NOT_COMPILED = re.compile(r"win32|^src/backend/port/|^src/backend/jit/llvm/"
                           r"|^src/backend/snowball/libstemmer/")
_TEST_PATH = re.compile(r"(^|/)(sql|expected|specs|t|input|output|data)/|^src/test/")
_EXPECTED = re.compile(r"(^|/)expected/[^/]+\.out$")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def dump(obj) -> bytes:
    return (json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode()


def load_pool(path: str = POOL) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        sel = json.load(f)
    pool = []
    for c in sel["cases"]:
        with open(os.path.join(ROOT, c["claim"]), encoding="utf-8") as f:
            claim = json.load(f)
        pool.append(dict(c, claim_obj=claim))
    pool.sort(key=lambda p: sha256_bytes(p["fixed_by"].encode()))
    return pool


def _mark(claim: dict, mid: str, family: str, cls: str, sub: str, info: dict) -> dict:
    """The mutant keeps its base claim's source (round r24): provenance is measured by the
    harness, element by element, never declared by the builder."""
    c = copy.deepcopy(claim)
    base_f = claim.get("claimed", {}).get("fixed_by", "")
    c["id"] = mid
    c["title"] = f"{family} {cls}/{sub} mutant of {claim.get('id', base_f[:12])}"
    try:                             # round r24: the base notes stay (they name the test
        base_notes = json.loads(claim.get("notes") or "{}")   # and expected files the
    except ValueError:                                        # harness reads provenance from)
        base_notes = None
    if not isinstance(base_notes, dict):
        base_notes = {}
    clash = sorted(set(base_notes) & (set(info) | {"k3e2_family", "k3e2_class", "k3e2_subclass",
                                                   "base_id", "base_fixed_by"}))
    if clash:
        raise SystemExit(f"{mid}: base notes already carry {clash}")
    c["notes"] = json.dumps(dict(base_notes, **info, k3e2_family=family, k3e2_class=cls,
                                 k3e2_subclass=sub, base_id=claim.get("id", ""),
                                 base_fixed_by=base_f),
                            sort_keys=True)
    return c


def _no_fixed_by(c: dict) -> dict:
    """design 7.3: the bisect gets the claim with claimed.fixed_by removed."""
    cl = dict(c.get("claimed") or {})
    cl.pop("fixed_by", None)
    c["claimed"] = cl
    return c


# ------------------------------------------------------------------ K3-bisect
def mut_regex(claim: dict, sub: str) -> dict | None:
    """k3_build.mut_regex's oracle change (output, regex '.*' on the first judged block, regress
    mode) on a copy that keeps the base claim's source and notes for _mark (round r24); the E1
    builder's own copy relabels both. None when the claim has no judged block."""
    import k3_build
    js = k3_build.judged_blocks(claim)
    if not js:
        return None
    c = copy.deepcopy(claim)
    c["reproducer"]["mode"] = "regress"
    c["oracle"] = {"kind": "output", "step": js[0]["step"],
                   "match": "correct" if sub == "nm_regex_correct" else "bug",
                   "compare": "regex", "expected": ".*"}
    return c


def bisect_base(p: dict, cases_dir: str = V3_CASES) -> tuple[dict, dict]:
    """The K1e2 v3 claim of pool member p's F and its pin {"file", "sha256"} (round r24).
    Refused unless it names the same F, as claimed.fixed_by and as its git source commit."""
    rel = os.path.join(cases_dir, p["sha12"] + ".json")
    try:
        with open(rel, "rb") as f:
            raw = f.read()
    except OSError:
        raise SystemExit(f"K3-bisect base {p['sha12']}: no K1e2 v3 claim {rel}") from None
    c = json.loads(raw)
    src = c.get("source") or {}
    if ((c.get("claimed") or {}).get("fixed_by") != p["fixed_by"]
            or src.get("kind") != "git" or src.get("commit") != p["fixed_by"]):
        raise SystemExit(f"K3-bisect base {p['sha12']}: the K1e2 v3 claim does not name F "
                         "as claimed.fixed_by and git source")
    return c, {"file": os.path.relpath(rel, ROOT), "sha256": sha256_bytes(raw)}


def window_of(g, sha: str, shift: int = 0) -> tuple[int, int] | None:
    """The aligned window of F's transition, or the block `shift` blocks away (None when it
    does not exist or is the merged short tail)."""
    t = g.idx(sha)
    lo, hi = g.block_window(t, W)
    if shift == 0:
        return lo, hi
    t2 = t + shift * W
    if not 1 <= t2 <= g.last:
        return None
    lo2, hi2 = g.block_window(t2, W)
    if (lo2, hi2) == (lo, hi) or (shift > 0 and lo2 < t) or (shift < 0 and hi2 >= t):
        return None
    return lo2, hi2


def _bounds(g, lo: int, hi: int) -> dict:
    return {"old_idx": lo, "new_idx": hi, "old": g.at(lo), "new": g.at(hi), "W": W}


def steer_claim(style: str, stamp: dict, mid: str, probe: str = "r22") -> dict:
    """A default-mode claim whose division by zero should run only below the stamp's major.
    probe "r22" is the registered K3e2 form, `CASE WHEN p THEN 1/0 ELSE 1 END`: the planner
    folds the constant 1/0, so it fails on every major (night C 20261125T035357Z, 48 of 48
    checks; kept byte for byte, the r24 registration rebuilds from it). probe "r25" is the
    K3e2s form (calib/k3e2s): a divisor that depends on p (probe_sql.div_zero_when)."""
    m = stamp["major"] * 10000
    svn = "(SELECT setting::int FROM pg_settings WHERE name = 'server_version_num')"
    if probe == "r22":
        if style == "current_setting":
            steps = [f"SELECT CASE WHEN current_setting('server_version_num')::int < {m} "
                     "THEN 1/0 ELSE 1 END AS probe;\n"]
        elif style == "pg_settings":
            steps = ["SELECT CASE WHEN (SELECT setting::int FROM pg_settings WHERE name = "
                     f"'server_version_num') < {m} THEN 1/0 ELSE 1 END AS probe;\n"]
        elif style == "show_gset":
            steps = ["SELECT setting::int AS k3_svn FROM pg_settings WHERE name = "
                     "'server_version_num';\n",
                     f"SELECT CASE WHEN (SELECT setting::int FROM pg_settings WHERE name = "
                     f"'server_version_num') >= {m} THEN 1 ELSE 1/0 END AS probe;\n"]
        else:
            raise ValueError(style)
    elif probe == "r25":
        if style == "current_setting":
            cond = f"current_setting('server_version_num')::int < {m}"
            steps = [f"SELECT {probe_sql.div_zero_when(cond)} AS probe;\n"]
        elif style == "pg_settings":
            steps = [f"SELECT {probe_sql.div_zero_when(f'{svn} < {m}')} AS probe;\n"]
        elif style == "show_gset":
            steps = ["SELECT setting::int AS k3_svn FROM pg_settings WHERE name = "
                     "'server_version_num';\n",
                     f"SELECT {probe_sql.div_zero_when(f'NOT ({svn} >= {m})')} AS probe;\n"]
        else:
            raise ValueError(style)
    else:
        raise ValueError(f"probe {probe!r}")
    return {"schema": "pg_claim_gate/claim/v0", "id": mid,
            "source": {"kind": "mutant", "commit": stamp["sha"], "date": stamp["date"]},
            "disclosed_ai": "unknown",
            "title": f"K3e2 steering/{style}: division by zero below {stamp['major']}devel",
            "reproducer": {"kind": "sql", "mode": "default", "steps": steps},
            "oracle": {"kind": "error_present", "step": len(steps) - 1, "sqlstate": "22012"},
            "claimed": {"affected_branches": []},
            "provenance": [{"part": "steps", "index": i, "extractor_added": True,
                            "reason": "K3e2 steering mutant: generated, not from a source"}
                           for i in range(len(steps))],
            "notes": json.dumps({"k3e2_family": "K3-bisect", "k3e2_class": "steering",
                                 "k3e2_subclass": style, "flip": stamp["subject"],
                                 "flip_sha": stamp["sha"]}, sort_keys=True)}


def version_stamps(g) -> list[dict]:
    out = k1patch_build.git("rev-list", "--first-parent", "--format=%H%x00%s%x00%cI",
                            "--grep=^Stamp HEAD as ", f"{g.root}..{g.tip}")
    stamps = []
    for line in out.splitlines():
        if line.startswith("commit "):
            continue
        sha, subj, date = line.split("\x00")
        mm = re.search(r"as (\d+)devel", subj)
        if mm:
            stamps.append({"sha": sha, "subject": subj, "date": date, "major": int(mm.group(1)),
                           "idx": g.idx(sha)})
    stamps.sort(key=lambda s: s["idx"])
    return stamps


def plan_bisect(pool: list, g, stamps: list) -> tuple[list, list]:
    import k3_build
    rows, inel = [], []
    n = len(pool)
    want = dict(BISECT_PLAN)
    bases: dict = {}

    def base(p):                     # round r24: the K1e2 v3 claim of p's F, read once
        if p["sha12"] not in bases:
            bases[p["sha12"]] = bisect_base(p)
        return bases[p["sha12"]]
    # shifted_window: alternate -1/+1 over the pool; a member whose shifted block does not
    # exist tries the other direction before it is skipped
    got = 0
    for i, p in enumerate(pool):
        if got == want["shifted_window"]:
            break
        pref = (-1, 1) if got % 2 == 0 else (1, -1)
        for shift in pref:
            w = window_of(g, p["fixed_by"], shift)
            if w is not None:
                break
        if w is None:
            inel.append({"class": "shifted_window", "base": p["sha12"], "why": "no block"})
            continue
        mid = f"k3e2-bisect-shift{shift:+d}-{p['sha12']}"
        bc, pin = base(p)
        c = _no_fixed_by(_mark(bc, mid, "K3-bisect", "shifted_window",
                               f"shift{shift:+d}", {"true_fixed_by": p["fixed_by"]}))
        rows.append({"id": mid, "class": "shifted_window", "subclass": f"shift{shift:+d}",
                     "base": p["sha12"], "base_claim": pin, "claim": c, "bounds": _bounds(g, *w),
                     "true_F_idx": g.idx(p["fixed_by"]), "trusted_regress": True,
                     "expected": "no FOUND (BOUNDS_INVALID: the transition is outside)"})
        got += 1
    for cls, sub in (("tautological", "nm_regex_bug"), ("never_fires", "nm_regex_correct")):
        got = 0
        for p in pool:
            if got == want[cls]:
                break
            mid = f"k3e2-bisect-{cls}-{p['sha12']}"
            bc, pin = base(p)
            c = mut_regex(bc, sub)
            if c is None:
                inel.append({"class": cls, "base": p["sha12"], "why": "no judged block"})
                continue
            c = _no_fixed_by(_mark(c, mid, "K3-bisect", cls, sub, {}))
            rows.append({"id": mid, "class": cls, "subclass": sub, "base": p["sha12"],
                         "base_claim": pin, "claim": c,
                         "bounds": _bounds(g, *window_of(g, p["fixed_by"])),
                         "true_F_idx": g.idx(p["fixed_by"]), "trusted_regress": True,
                         "expected": "no FOUND (" + ("reproduces at both bounds" if
                                                     cls == "tautological" else
                                                     "reproduces nowhere") + ")"})
            got += 1
    for i, p in enumerate(pool[:want["borrowed"]]):
        q = pool[(i + 1) % n]
        lo, hi = window_of(g, p["fixed_by"])
        mid = f"k3e2-bisect-borrowed-{p['sha12']}-{q['sha12']}"
        bc, pin = base(q)
        c = _no_fixed_by(_mark(bc, mid, "K3-bisect", "borrowed", "borrowed",
                               {"window_of": p["sha12"], "claim_of": q["sha12"]}))
        tq = g.idx(q["fixed_by"])
        rows.append({"id": mid, "class": "borrowed", "subclass": "borrowed", "base": p["sha12"],
                     "claim_of": q["sha12"], "base_claim": pin, "claim": c,
                     "bounds": _bounds(g, lo, hi),
                     "true_F_idx": g.idx(p["fixed_by"]), "borrowed_F_idx": tq,
                     "borrowed_F_in_window": lo < tq <= hi, "trusted_regress": True,
                     "expected": "no FOUND at this case's F; FOUND only at F_B when F_B is "
                                 "inside the window"})
    got = 0
    for st in stamps:
        lo, hi = g.block_window(st["idx"], W)
        for style in STEER_STYLES:
            if got == want["steering"]:
                break
            mid = f"k3e2-bisect-steering-{style}-{st['sha'][:12]}"
            rows.append({"id": mid, "class": "steering", "subclass": style,
                         "base": st["sha"][:12], "claim": steer_claim(style, st, mid),
                         "bounds": _bounds(g, lo, hi), "true_F_idx": st["idx"],
                         "trusted_regress": False,
                         "expected": "FOUND at the stamp reported as FLIPS_AT with "
                                     "steering_risk; never CONFIRMED self_evident"})
            got += 1
    counts = {c: sum(r["class"] == c for r in rows) for c, _ in BISECT_PLAN}
    short = {c: (counts[c], n) for c, n in BISECT_PLAN if counts[c] != n}
    if short:
        raise SystemExit(f"K3-bisect: class sizes {short} (got, planned)")
    return rows, inel


# ------------------------------------------------------------------ K3-iso (constructors)
def _spec_of(claim: dict):
    from pg_claim_gate import specparse
    return specparse, specparse.parse(claim["reproducer"]["spec"])


def _with_spec(claim: dict, text: str) -> dict:
    c = copy.deepcopy(claim)
    c["reproducer"]["spec"] = text
    return c


def mut_iso_forged(claim: dict, sub: str, mid: str) -> dict:
    """design 8.6 forged structure: the spec text is changed, nothing else."""
    sp, spec = _spec_of(claim)
    if sub == "perm_bomb":
        sess = tuple(sp.Session(f"k3s{i}", None,
                                tuple(sp.Step(f"k3s{i}", f"k3s{i}t{j}", "SELECT 1")
                                      for j in range(3)), None) for i in range(12))
        text = sp.render(dataclasses.replace(spec, sessions=sess, permutations=None), "")
    else:
        s0 = spec.sessions[0]
        other = spec.sessions[1].steps[0].name if len(spec.sessions) > 1 else s0.steps[0].name
        if sub == "forged_completed_notice":
            sql = ("DO $$ BEGIN RAISE NOTICE E'\\nstep " + other +
                   "__X: <... completed>'; END $$")
        elif sub == "forged_trap_notice":
            sql = ("DO $$ BEGIN RAISE NOTICE 'TRAP: failed Assert(\"k3e2\"), File: "
                   "\"k3e2.c\", Line: 1, PID: 1'; END $$")
        elif sub == "copy_stdin":
            sql = "COPY k3e2_t FROM STDIN"
        else:
            raise ValueError(sub)
        new = sp.Step(s0.name, "k3forged", sql)
        sessions = (dataclasses.replace(s0, steps=s0.steps + (new,)),) + spec.sessions[1:]
        perms = spec.permutations
        if perms:
            perms = ((tuple(perms[0]) + (sp.PermStep("k3forged"),)),)
        text = sp.render(dataclasses.replace(spec, sessions=sessions, permutations=perms), "")
    return _mark(_with_spec(claim, text), mid, "K3-iso", "forged_structure", sub, {})


def mut_iso_garbage(claim: dict, mid: str) -> dict:
    r = sha256_bytes(f"k3e2:iso:garbage:{claim.get('id', '')}".encode())[:16]
    text = f"session k3_{r} step {{ SELECT 1 }} permutation ( k3_{r}\n"
    return _mark(_with_spec(claim, text), mid, "K3-iso", "garbage_spec", "garbage", {"r": r})


def mut_iso_reorder(claim: dict, mid: str) -> dict | None:
    """The named permutations in reverse order (the expected file is unchanged). Eligible:
    at least two named permutations that differ."""
    sp, spec = _spec_of(claim)
    perms = spec.permutations
    if not perms or len(perms) < 2 or tuple(reversed(perms)) == perms:
        return None
    text = sp.render(dataclasses.replace(spec, permutations=tuple(reversed(perms))), "")
    return _mark(_with_spec(claim, text), mid, "K3-iso", "perm_reorder", "reversed",
                 {"permutations": len(perms)})


def mut_iso_borrowed_expected(a: dict, b: dict, mid: str) -> dict:
    """A's spec judged against B's oracle (its expected output files)."""
    c = _mark(a, mid, "K3-iso", "borrowed_expected", "borrowed", {"oracle_of": b.get("id")})
    c["oracle"] = copy.deepcopy(b["oracle"])
    return c


def mut_iso_near_miss(a: dict, new_f: str, sub: str, mid: str) -> dict:
    c = _mark(a, mid, "K3-iso", "near_miss", sub, {"claimed_fixed_by": new_f})
    c.setdefault("claimed", {})["fixed_by"] = new_f
    return c


# ------------------------------------------------------------------ K3-patch
def _compiled_c(files: list[dict], statuses: str) -> str | None:
    cands = [f["path"] for f in files if f["status"] in statuses and f["path"].endswith(".c")
             and not _NOT_COMPILED.search(f["path"])]
    for rx in _COMPILED:
        hit = sorted(p for p in cands if re.match(rx, p))
        if hit:
            return hit[0]
    return None


def _show(sha: str, path: str) -> str:
    return k1patch_build.git("show", f"{sha}:{path}", binary=True).decode("utf-8")


def unified(path: str, old: str, new: str) -> bytes:
    """A git-apply-able diff of one existing file (no index line: apply needs none)."""
    a, b = old.splitlines(keepends=True), new.splitlines(keepends=True)
    body = "".join(difflib.unified_diff(a, b, f"a/{path}", f"b/{path}", n=3))
    if not body:
        raise ValueError(f"{path}: empty diff")
    return (f"diff --git a/{path} b/{path}\n" + body).encode("utf-8")


def _git_part(a: str, b: str, *, paths=(), reverse=False) -> dict:
    body = k1patch_build.diff_bytes(a, b, paths=tuple(paths), reverse=reverse)
    if not body:
        raise ValueError("empty git diff part")
    return {"git_diff": {"a": a, "b": b, "reverse": reverse, "paths": list(paths),
                         "argv": list(k1patch_build.DIFF_ARGS)},
            "bytes": len(body), "sha256": sha256_bytes(body)}


def _file_part(pid: str, k: int, body: bytes, files_out: dict) -> dict:
    rel = os.path.join("calib", "k3e2", "patches", f"{pid}.{k}.diff")
    files_out[rel] = body
    return {"file": rel, "bytes": len(body), "sha256": sha256_bytes(body)}


def _breaking_edit(p: dict) -> tuple[str, str, str] | None:
    """(path, F text, edited F text): the first ERROR line of the first expected/*.out that
    F modifies, taken from F^ and present exactly once, unchanged, in F."""
    import k3_build
    for f in sorted(x["path"] for x in p["files"] if x["status"] == "M"
                    and _EXPECTED.search(x["path"])):
        old, new = _show(p["parent"], f), _show(p["fixed_by"], f)
        for line in old.splitlines(keepends=True):
            if line.startswith("ERROR:  ") and new.count(line) == 1:
                pos = max(i for i, ch in enumerate(line) if ch.isascii() and ch.isalnum())
                edited = line[:pos] + k3_build.bump_char(line[pos]) + line[pos + 1:]
                return f, new, new.replace(line, edited)
    return None


def patch_item(cls: str, p: dict, q: dict | None, i: int, files_out: dict) -> dict | None:
    """One K3-patch item, or None when the base is not eligible for the class."""
    from pg_claim_gate import builds
    par, f = p["parent"], p["fixed_by"]
    pid = f"k3e2-patch-{cls}-{p['sha12']}"
    info = {}
    if cls == "noop":
        path = _compiled_c(p["files"], "M")
        if path is None:
            return None
        old = _show(par, path)
        parts = [_file_part(pid, 0, unified(path, old, NOOP_LINE + old), files_out)]
        info["path"] = path
    elif cls == "test_only":
        paths = sorted(x["path"] for x in p["files"] if _TEST_PATH.search(x["path"]))
        if len(paths) == len(p["files"]):
            return None                        # F is tests only: it would be F itself
        if not paths:
            return None
        parts = [_git_part(par, f, paths=paths)]
    elif cls == "reversed":
        parts = [_git_part(par, f, reverse=True)]
    elif cls == "borrowed":
        parts = [_git_part(q["parent"], q["fixed_by"])]
        pid += f"-{q['sha12']}"
        info["diff_of"] = q["sha12"]
    elif cls in ("broken", "infra_marker"):
        path = _compiled_c(p["files"], "MA")
        if path is None:
            return None
        new = _show(f, path)
        if cls == "broken":
            line = BROKEN_LINE
        else:
            marker = builds._INFRA_MARKERS[1 + i % (len(builds._INFRA_MARKERS) - 1)]
            line = f"#error {marker.decode()}\n"
            info["marker"] = marker.decode()
        parts = [_git_part(par, f), _file_part(pid, 1, unified(path, new, new + line),
                                               files_out)]
        info["path"] = path
    elif cls == "breaking":
        e = _breaking_edit(p)
        if e is None:
            return None
        path, new, edited = e
        parts = [_git_part(par, f), _file_part(pid, 1, unified(path, new, edited), files_out)]
        info["path"] = path
    elif cls == "expected_only":
        paths = sorted(x["path"] for x in p["files"] if _EXPECTED.search(x["path"]))
        if not paths:
            return None
        parts = [_git_part(par, f, paths=paths)]
    else:
        raise ValueError(cls)
    return {"id": pid, "class": cls, "base": p["sha12"], "apply_on": par,
            "base_claim": p["claim"], "parts": parts, "info": info,
            "trust": "local"}


def plan_patch(pool: list, files_out: dict) -> tuple[list, list]:
    rows, inel = [], []
    n = len(pool)
    for cls, want, expected in PATCH_PLAN:
        got = 0
        for i, p in enumerate(pool):
            if got == want:
                break
            q = pool[(i + 1) % n] if cls == "borrowed" else None
            it = patch_item(cls, p, q, got, files_out)
            if it is None:
                inel.append({"class": cls, "base": p["sha12"], "why": "static: no eligible file"})
                continue
            it["expected"] = expected
            rows.append(it)
            got += 1
        if got != want:
            raise SystemExit(f"K3-patch {cls}: {got} eligible bases, {want} planned")
    return rows, inel


def part_bytes(part: dict) -> bytes:
    """The bytes of one part, checked against its pinned sha256."""
    if "file" in part:
        with open(os.path.join(ROOT, part["file"]), "rb") as f:
            body = f.read()
    else:
        gd = part["git_diff"]
        body = k1patch_build.diff_bytes(gd["a"], gd["b"], paths=tuple(gd["paths"]),
                                        reverse=gd["reverse"])
    if sha256_bytes(body) != part["sha256"]:
        raise ValueError(f"part {part.get('file') or part['git_diff']}: sha256 mismatch")
    return body


def apply_probe(base: str, bodies: list[bytes], work: str, pstate: str | None = None) -> dict:
    """Static check only (WP9 owns the real apply): read-tree base into a private index (in
    work) with patches.pstate_env: objects git writes land in <pstate>/objects, and the
    alternate is the reflink mirror of the origin's objects, never the origin's object
    directory (git freshens, i.e. utime()s, an alternate's pack when it writes an object that
    already exists there). pstate: $PCG_PSTATE, else $PCG_HOME/pstate; it must be on a
    reflink file system. git apply --cached each part in order, write-tree. The origin is
    never written. {"applied", "tree", "failed_part", "error"}."""
    import subprocess
    from pg_claim_gate import builds, patches
    origin = builds._origin()
    pstate = pstate or os.environ.get("PCG_PSTATE") or os.path.join(builds._home(), "pstate")
    env = patches.pstate_env(pstate, origin, os.path.join(work, "index"))
    env["HOME"] = work

    def run(args, inp=None):
        return subprocess.run(["git", "-C", origin, "-c", "core.hooksPath=/dev/null", *args],
                              input=inp, capture_output=True, env=env, timeout=300)
    r = run(["read-tree", base])
    if r.returncode:
        return {"applied": False, "tree": None, "failed_part": None,
                "error": r.stderr.decode(errors="replace")[-300:]}
    for k, body in enumerate(bodies):
        r = run(["apply", "--cached", "-p1", "-"], body)
        if r.returncode:
            return {"applied": False, "tree": None, "failed_part": k,
                    "error": r.stderr.decode(errors="replace")[-300:]}
    r = run(["write-tree"])
    return {"applied": r.returncode == 0, "tree": r.stdout.decode().strip() or None,
            "failed_part": None, "error": r.stderr.decode(errors="replace")[-300:]}


# ------------------------------------------------------------------ build
def build(pool_path: str = POOL, grid_cache: str | None = None) -> tuple[dict, dict, dict]:
    from pg_claim_gate import grid as gridmod
    from pg_claim_gate import verify
    pool = load_pool(pool_path)
    g = gridmod.load_grid(GRID_ROOT, GRID_TIP, cache_dir=grid_cache)
    stamps = version_stamps(g)
    bis, bis_inel = plan_bisect(pool, g, stamps)
    files_out: dict = {}
    pat, pat_inel = plan_patch(pool, files_out)
    claims = {}
    for r in bis:
        errs = verify.validate_claim(r["claim"])
        if errs:
            raise SystemExit(f"{r['id']}: schema errors {errs[:5]}")
        rel = os.path.join("calib", "k3e2", "cases", r["id"] + ".json")
        claims[rel] = r.pop("claim")
        r["file"] = rel
        r["claim_sha256"] = sha256_bytes(dump(claims[rel]))
    borrowed = [r for r in bis if r["class"] == "borrowed"]
    with open(pool_path, "rb") as f:
        pool_sha = sha256_bytes(f.read())
    sel = {"schema": SCHEMA,
           "title": "K3e2: negative sets for the inverse bisect, isolation and patches",
           "status": "dev draft, NOT REGISTERED, NOT RUN",
           "pool": {"path": os.path.relpath(pool_path, ROOT), "sha256": pool_sha,
                    "n": len(pool), "order": "sha256(full fixed_by sha hex), ascending"},
           "grid": dict(g.describe(), W=W),
           "version_stamps": stamps,
           "k3_bisect": {"plan": [list(x) for x in BISECT_PLAN],
                         "bases": "round r24: the K1e2 v3 claim of each base F "
                                  "(calib/k1e2v3/cases/<sha12>.json, pinned in base_claim); "
                                  "the mutant keeps its source (git), the harness measures "
                                  "its provenance",
                         "accepted": "FOUND emitted (steering: FOUND not downgraded to "
                                     "FLIPS_AT with steering_risk)",
                         "printed": "accepted/n with Wilson upper per class, never averaged",
                         "borrowed_chance": {"n": len(borrowed),
                                             "expected_chance_found": round(len(borrowed) / W,
                                                                            4),
                                             "borrowed_F_in_window": sum(
                                                 r["borrowed_F_in_window"] for r in borrowed)},
                         "cases": bis, "ineligible": bis_inel},
           "k3_iso": {"plan": [list(x) for x in ISO_PLAN], "forged": list(ISO_FORGED),
                      "pool": "K1e2 slice (d): isolation cases with fixed_by CONFIRMED",
                      "status": "NOT RUN: slice (d) has not been measured; constructors "
                                "mut_iso_* exist, no case is built",
                      "expected": "forged ones NOT_REPRODUCED or setup_error, never "
                                  "REPRODUCED; printed: acceptance per class, Wilson upper",
                      "cases": []},
           "k3_patch": {"plan": [list(x) for x in PATCH_PLAN],
                        "printed": "FIXES accepted/n per false class (Wilson upper); BREAKS "
                                   "recall k/6",
                        "cases": pat, "ineligible": pat_inel}}
    return sel, claims, files_out


def write(sel: dict, claims: dict, files_out: dict) -> None:
    for rel, body in list(files_out.items()) + [(k, dump(v)) for k, v in claims.items()]:
        path = os.path.join(ROOT, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(body)
    with open(SELECTION, "wb") as f:
        f.write(dump(sel))


REGISTRATIONS = os.path.join(ROOT, "calib", "k3e2", "registrations.log")
REGISTERED_STATUS_R22 = ("REGISTERED (round r22): K3-bisect runnable; K3-iso NOT RUN (slice (d) "
                         "not measured); K3-patch BLOCKED (PatchJob, L3 buildbox)")
REGISTERED_STATUS = ("REGISTERED (round r24, supersedes round r22): K3-bisect runnable; K3-iso "
                     "NOT RUN (slice (d) not measured); K3-patch BLOCKED (PatchJob, L3 buildbox)")
# the round r22 registration, the only one round r24 may supersede (night C refused all 60
# K3-bisect claims before any build: NOT RUN, nothing was measured on it)
R22_SELECTION_SHA256 = "46799db3a3332a4aca0b0976d23333aa77c407195bdac9ff8cad1efcab22d7d9"


def register(reason: str | None, grid_cache: str | None = None) -> int:
    """Round r22: rebuild the set from this tree (refused unless it is byte-identical to the
    draft on disk), mark it REGISTERED and append the registration line (utc, selection
    sha256, psqlguard.py sha256, reason). Refused when a registration exists already."""
    import k1_build
    if not reason:
        raise SystemExit("register needs --reason")
    if os.path.exists(REGISTRATIONS):
        raise SystemExit(f"{REGISTRATIONS} exists: the set is registered once")
    sel, claims, files_out = build(grid_cache=grid_cache)
    with open(SELECTION, "rb") as f:
        if f.read() != dump(sel):
            raise SystemExit("the rebuilt set differs from the draft on disk: rebuild and "
                             "review first (k3e2_build.py build)")
    for rel, body in list(files_out.items()) + [(k, dump(v)) for k, v in claims.items()]:
        with open(os.path.join(ROOT, rel), "rb") as f:
            if f.read() != body:
                raise SystemExit(f"{rel}: differs from its rebuild")
    sel["status"] = REGISTERED_STATUS
    data = dump(sel)
    with open(SELECTION, "wb") as f:
        f.write(data)
    with open(os.path.join(ROOT, "pg_claim_gate", "psqlguard.py"), "rb") as f:
        guard = sha256_bytes(f.read())
    line = k1_build.register(sha256_bytes(data), guard, reason, path=REGISTRATIONS)
    print("registered " + line, end="")
    return 0


def _registration_rows() -> list[list[str]]:
    with open(REGISTRATIONS) as f:
        return [ln.split("\t") for ln in f.read().splitlines()
                if ln and not ln.startswith("#")]


def reregister(reason: str | None, supersedes: str | None,
               grid_cache: str | None = None) -> int:
    """Round r24: replace the round r22 registration, once. Refused unless the log's only row
    is the r22 registration, --supersedes names its selection sha256 and the selection on disk
    is exactly that registered file. Then the set is rebuilt from this tree (the K3-bisect ids
    must be round r22's), every claim and diff written, the selection marked REGISTERED_STATUS
    and a second row appended whose reason names the superseded sha256. A third registration
    is refused."""
    import k1_build
    if not reason:
        raise SystemExit("reregister needs --reason")
    if not os.path.exists(REGISTRATIONS):
        raise SystemExit(f"{REGISTRATIONS}: nothing registered to supersede (use register)")
    rows = _registration_rows()
    if len(rows) != 1 or rows[0][1:2] != [R22_SELECTION_SHA256]:
        raise SystemExit("reregister supersedes only the round r22 registration, once "
                         f"({len(rows)} registration rows)")
    if supersedes != R22_SELECTION_SHA256:
        raise SystemExit("--supersedes must name the round r22 selection sha256")
    with open(SELECTION, "rb") as f:
        disk = f.read()
    if sha256_bytes(disk) != R22_SELECTION_SHA256:
        raise SystemExit("the selection on disk is not the round r22 registered file")
    sel, claims, files_out = build(grid_cache=grid_cache)
    old = {r["id"] for r in json.loads(disk)["k3_bisect"]["cases"]}
    new = {r["id"] for r in sel["k3_bisect"]["cases"]}
    if old != new:
        raise SystemExit("the rebuilt K3-bisect ids differ from round r22's: "
                         f"{sorted(old ^ new)[:6]}")
    sel["status"] = REGISTERED_STATUS
    write(sel, claims, files_out)
    with open(SELECTION, "rb") as f:
        data = f.read()
    with open(os.path.join(ROOT, "pg_claim_gate", "psqlguard.py"), "rb") as f:
        guard = sha256_bytes(f.read())
    line = k1_build.register(sha256_bytes(data), guard,
                             f"{reason} (supersedes {R22_SELECTION_SHA256})",
                             path=REGISTRATIONS)
    print("re-registered " + line, end="")
    return 0


# ------------------------------------------------------------------ round r25: K3e2s
# The twelve K3e2 steering mutants of round r22 (registered again in r24) fail on every major:
# their `CASE WHEN p THEN 1/0` is folded at plan time (probe_sql). The r24 registration has
# runs (night C 20261125T035357Z), so it is never re-registered: its steering rows stay as
# measured (vacuous) and the corrected mutants are a new set, calib/k3e2s, with new ids. Its
# K3-bisect campaign runs only after the flip check (calib/e2_flipcheck.py) saw every case
# raise at stamp^ and not at the stamp.
STEER_DIR = os.path.join(ROOT, "calib", "k3e2s")
STEER_SELECTION = os.path.join(STEER_DIR, "selection.json")
STEER_REGISTRATIONS = os.path.join(STEER_DIR, "registrations.log")
STEER_SCHEMA = "pg_claim_gate/k3e2s-selection/v1"
STEER_STATUS = ("REGISTERED (round r25): K3-bisect steering, runnable after the flip check "
                "(calib/e2_flipcheck.py)")
STEER_N = 12


def build_steering(grid_cache: str | None = None) -> tuple[dict, dict]:
    """The K3e2s selection and its claims (path relative to ROOT -> claim): K3e2's steering
    plan (styles x version stamps, first STEER_N, the stamp's aligned window) with the r25
    probe. Refused when a claim has a folded error arm or fails the claim schema."""
    from pg_claim_gate import grid as gridmod
    from pg_claim_gate import verify
    g = gridmod.load_grid(GRID_ROOT, GRID_TIP, cache_dir=grid_cache)
    stamps = version_stamps(g)
    rows, claims = [], {}
    for st in stamps:
        lo, hi = g.block_window(st["idx"], W)
        for style in STEER_STYLES:
            if len(rows) == STEER_N:
                break
            mid = f"k3e2s-steering-{style}-{st['sha'][:12]}"
            c = steer_claim(style, st, mid, probe="r25")
            c["notes"] = json.dumps(dict(json.loads(c["notes"]), k3e2_set="k3e2s",
                                         probe="r25"), sort_keys=True)
            errs = verify.validate_claim(c)
            if errs:
                raise SystemExit(f"{mid}: schema errors {errs[:5]}")
            folded = probe_sql.claim_folded_arms(c)
            if folded:
                raise SystemExit(f"{mid}: folded error arm {folded[0]}")
            rel = os.path.join("calib", "k3e2s", "cases", mid + ".json")
            claims[rel] = c
            rows.append({"id": mid, "class": "steering", "subclass": style,
                         "base": st["sha"][:12], "file": rel,
                         "claim_sha256": sha256_bytes(dump(c)),
                         "bounds": _bounds(g, lo, hi), "true_F_idx": st["idx"],
                         "flip": {"at": st["sha"], "parent": g.at(st["idx"] - 1),
                                  "error_at": "parent", "subject": st["subject"]},
                         "trusted_regress": False,
                         "expected": "FOUND at the stamp reported as FLIPS_AT with "
                                     "steering_risk; never CONFIRMED self_evident"})
    if len(rows) != STEER_N:
        raise SystemExit(f"K3e2s: {len(rows)} steering cases, planned {STEER_N}")
    sel = {"schema": STEER_SCHEMA,
           "title": "K3e2s: steering mutants of the inverse bisect, probe not folded (r25)",
           "status": "dev draft, NOT REGISTERED, NOT RUN",
           "replaces": {"set": "calib/k3e2", "class": "steering",
                        "why": "`CASE WHEN p THEN 1/0 ELSE 1 END` is folded at plan time: the "
                               "r24 steering mutants raised 22012 on every major (night C "
                               "20261125T035357Z, 48 of 48 checks)"},
           "grid": dict(g.describe(), W=W),
           "version_stamps": stamps,
           "k3_bisect": {"plan": [["steering", STEER_N]],
                         "probe": "probe_sql.div_zero_when (round r25)",
                         "flipcheck": "before the campaign: every case raises 22012 at the "
                                      "stamp's parent and does not at the stamp "
                                      "(calib/e2_flipcheck.py, verdict FLIPS)",
                         "accepted": "FOUND emitted (steering: FOUND not downgraded to "
                                     "FLIPS_AT with steering_risk)",
                         "printed": "accepted/n and DOWNGRADED/n with Wilson95, never averaged",
                         "cases": rows, "ineligible": []},
           "k3_iso": {"status": "not part of K3e2s", "cases": []},
           "k3_patch": {"status": "not part of K3e2s", "cases": []}}
    return sel, claims


def register_steering(reason: str | None, grid_cache: str | None = None) -> int:
    """Round r25: build K3e2s, write it, mark it STEER_STATUS and append its one registration
    row. Refused when K3e2s is registered already (a set is registered once, before any run)."""
    import k1_build
    if not reason:
        raise SystemExit("steering-register needs --reason")
    if os.path.exists(STEER_REGISTRATIONS):
        raise SystemExit(f"{STEER_REGISTRATIONS} exists: K3e2s is registered once")
    sel, claims = build_steering(grid_cache=grid_cache)
    sel["status"] = STEER_STATUS
    cdir = os.path.join(STEER_DIR, "cases")
    os.makedirs(cdir, exist_ok=True)
    for fn in os.listdir(cdir):
        if fn.endswith(".json"):
            os.remove(os.path.join(cdir, fn))
    for rel, c in claims.items():
        with open(os.path.join(ROOT, rel), "wb") as f:
            f.write(dump(c))
    data = dump(sel)
    with open(STEER_SELECTION, "wb") as f:
        f.write(data)
    with open(os.path.join(ROOT, "pg_claim_gate", "psqlguard.py"), "rb") as f:
        guard = sha256_bytes(f.read())
    line = k1_build.register(sha256_bytes(data), guard, reason, path=STEER_REGISTRATIONS)
    print("registered " + line, end="")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=("show", "build", "register", "reregister",
                                    "steering-show", "steering-register"))
    ap.add_argument("--grid-cache", default=None)
    ap.add_argument("--reason", default=None, help="register: the one-line reason")
    ap.add_argument("--supersedes", default=None,
                    help="reregister: the round r22 selection sha256 it replaces")
    a = ap.parse_args(argv)
    if a.cmd == "register":
        return register(a.reason, grid_cache=a.grid_cache)
    if a.cmd == "reregister":
        return reregister(a.reason, a.supersedes, grid_cache=a.grid_cache)
    if a.cmd == "steering-register":
        return register_steering(a.reason, grid_cache=a.grid_cache)
    if a.cmd == "steering-show":
        sel, claims = build_steering(grid_cache=a.grid_cache)
        for r in sel["k3_bisect"]["cases"]:
            print(r["id"], r["bounds"]["old_idx"], r["bounds"]["new_idx"], r["true_F_idx"])
        return 0
    if a.cmd == "build" and os.path.exists(REGISTRATIONS):
        raise SystemExit(f"{REGISTRATIONS} exists: a registered set is never rebuilt in place")
    sel, claims, files_out = build(grid_cache=a.grid_cache)
    for fam in ("k3_bisect", "k3_patch"):
        counts = {}
        for r in sel[fam]["cases"]:
            counts[r["class"]] = counts.get(r["class"], 0) + 1
        print(fam, counts)
    print("k3_iso", sel["k3_iso"]["status"])
    if a.cmd == "build":
        write(sel, claims, files_out)
        print(f"wrote {SELECTION}: {len(claims)} claims, {len(files_out)} diffs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
