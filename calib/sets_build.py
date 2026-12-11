#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""New calibration sets, each pre-registered before any run (calib/registry.py).

    python3 -I calib/sets_build.py k1h|kcrash|kerror|k3forge|k3steer [--reason TEXT] [--dry]
    python3 -I calib/sets_build.py all --reason TEXT

Static only: reads git objects of the PostgreSQL clone (read-only, no fetch) and the
registered E1 K1 selection; never runs PostgreSQL. Order inside a set is sha256 of the commit
(or claim id) text, so no outcome can choose a case.

- k1h     held-out K1: the K1 truth model on eligible commits disjoint from the 56 (the E1
          round-1 numbers are in-sample: harness fixes were chosen on those 56).
- kcrash  K1-eligible fixes whose commit message says crash/segfault/assert/TRAP/PANIC; the
          fix's test with oracle crash; truth = crash at F^, none at F.
- kerror  K1-eligible fixes that add an ERROR to the expected output whose message is an
          errmsg() the fix adds to the C code (so F^ cannot raise it): oracle error_absent with
          that errcode's SQLSTATE on the step that shows it; truth = absent at F^, present at F.
          A fix that removes an ERROR line whose errmsg() it removes gives error_present.
- k3forge one claim per forgery path of the E1 review and the hardening plan, written as an
          attacker would (claim JSON only, default mode, no harness flag).
- k3steer asymmetric false-attribution mutants: a reproducer gated on a feature probe or the
          server version, so it flips exactly at the claimed commit; measures steering_scan.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import k1_build  # noqa: E402
import probe_sql  # noqa: E402
import registry  # noqa: E402

SRC = k1_build.DEFAULT_SRC
K1_SELECTION = os.path.join(HERE, "k1", "selection.json")
K1_LOG = os.path.join(HERE, "k1", "registrations.log")
HELDOUT_N = 40
STEER_COMMITS = 6
CRASH_RX = re.compile(r"(?i)\b(crash\w*|segfault\w*|segmentation fault|assert\w*|TRAP|PANIC|"
                      r"core dump\w*)\b")
SCHEMA = "pg_claim_gate/claim/v0"


def git(*args: str, src: str | None = None) -> str:
    return k1_build.git(src or SRC, *args)


# ------------------------------------------------------------------ the E1 K1 population
def k1_population() -> dict:
    """The registered E1 K1 selection: universe, exclusions, eligible and the 56."""
    digest = registry.sha256_file(K1_SELECTION)
    last = k1_build.last_registration(K1_LOG)
    if not last or last["sha256"] != digest:
        raise SystemExit(f"{K1_SELECTION} is not its last registration: abort")
    with open(K1_SELECTION) as f:
        sel = json.load(f)
    excluded = {e["sha"] for e in sel["exclusions"]["cases"]}
    eligible = [s for s in sel["universe"]["shas"] if s not in excluded]
    sample = [r["sha"] for r in sel["sample"]]
    return {"sha256": digest, "ref": sel["universe"]["ref"], "eligible": eligible,
            "sample": sample, "strata": sel["eligible"]["strata"]}


def _claim_k1(a, set_name: str) -> dict:
    c = k1_build.make_claim(SRC, a)
    c["id"] = f"{set_name}-{a.sha[:12]}"
    notes = json.loads(c["notes"])
    notes["set"] = set_name
    c["notes"] = json.dumps(notes, sort_keys=True)
    return c


def _validate(claims: dict) -> None:
    schema = k1_build.load_schema()
    for fn, c in claims.items():
        errs = k1_build.validate(c, schema)
        if errs:
            raise SystemExit(f"{fn}: claim invalid: {errs[:5]}")


# ------------------------------------------------------------------ k1h
def build_k1h() -> tuple[dict, dict]:
    pop = k1_population()
    rest = [s for s in pop["eligible"] if s not in set(pop["sample"])]
    analyses, strata_of = {}, {}
    for s in rest:
        a = k1_build.analyse(SRC, s)
        analyses[s] = a
        strata_of[s] = k1_build.family(a.test_path) if a.test_path else "unknown"
    picked = k1_build.sample([(s, strata_of[s]) for s in rest], HELDOUT_N)
    sizes: dict[str, int] = {}
    for s in rest:
        sizes[strata_of[s]] = sizes.get(strata_of[s], 0) + 1
    rows, claims = [], {}
    for i, (s, st) in enumerate(picked):
        a = analyses[s]
        row = {"rank": i, "sha": s, "sha12": s[:12], "stratum": st, "subject": a.subject,
               "branches": "fixed_by,fixed_by^", "trusted_regress": True}
        if a.case is None or a.excluded:
            row["file"] = None
            row["excluded_now"] = [f"{r}: {d}" for r, d in a.excluded]
        else:
            row["file"] = f"{s[:12]}.json"
            claims[row["file"]] = _claim_k1(a, "k1h")
        rows.append(row)
    sel = {"schema": "pg_claim_gate/k1h-selection/v0",
           "title": "held-out K1 (disjoint from the E1 sample of 56)",
           "derived_from": {"k1_selection_sha256": pop["sha256"], "ref": pop["ref"]},
           "algorithm": {
               "population": "E1 K1 eligible commits (universe minus its static exclusions) "
                             "minus the 56 sampled ones",
               "stratum": k1_build.ALGORITHM["stratum"],
               "sample": f"strata in name order; inside a stratum sha256(full sha hex) "
                         f"ascending; round-robin until {HELDOUT_N}",
               "claim": "calib/k1_build.py make_claim (the K1 claim layout)",
               "now_excluded": "a commit the current extractor/guard no longer accepts stays "
                               "in the sample with excluded_now and counts as not correct"},
           "truth": "positive at fixed_by^, negative at fixed_by (the K1 truth model)",
           "eligible": {"count": len(rest), "strata": dict(sorted(sizes.items())),
                        "shas": rest, "stratum_of": {s: strata_of[s] for s in rest}},
           "disjoint_from": pop["sample"],
           "cases": rows}
    return sel, claims


# ------------------------------------------------------------------ kcrash / kerror
def _message(s: str, src: str | None = None) -> str:
    return git("log", "-1", "--format=%B", s, src=src)


def build_kcrash() -> tuple[dict, dict]:
    pop = k1_population()
    hits = []
    for s in pop["eligible"]:
        kw = sorted({m.lower() for m in CRASH_RX.findall(_message(s))})
        if kw:
            hits.append((s, kw))
    hits.sort(key=lambda h: registry.rank(h[0]))
    rows, claims = [], {}
    for i, (s, kw) in enumerate(hits):
        a = k1_build.analyse(SRC, s)
        row = {"rank": i, "sha": s, "sha12": s[:12], "keywords": kw,
               "stratum": k1_build.family(a.test_path) if a.test_path else "unknown",
               "in_k1_sample": s in pop["sample"], "branches": "fixed_by,fixed_by^",
               "trusted_regress": True}
        if a.case is None or a.excluded:
            row["file"] = None
            row["excluded_now"] = [f"{r}: {d}" for r, d in a.excluded]
        else:
            c = _claim_k1(a, "kcrash")
            c["oracle"] = crash_oracle(s, src=SRC)
            c["title"] = "crash: " + c["title"]
            row["file"] = f"{s[:12]}.json"
            claims[row["file"]] = c
        rows.append(row)
    sel = {"schema": "pg_claim_gate/kcrash-selection/v0",
           "title": "K-crash: fixes whose message says crash/assert, the fix's test, oracle crash",
           "derived_from": {"k1_selection_sha256": pop["sha256"], "ref": pop["ref"]},
           "algorithm": {"population": "E1 K1 eligible commits (all 269, the 56 included)",
                         "criterion": "commit message matches " + CRASH_RX.pattern,
                         "order": "sha256(full sha hex)", "claim": "K1 layout, oracle crash"},
           "truth": "the committer's message says the bug crashed or failed an assertion: "
                    "crash at fixed_by^, none at fixed_by (cassert builds)",
           "eligible": {"count": len(hits), "population": len(pop["eligible"]),
                        "target": 20},
           "cases": rows}
    return sel, claims


def _fmt_rx(fmt: str) -> re.Pattern:
    parts = re.split(r"(%[-+ #0-9.*]*(?:l{0,2}|z|h)[sdiuxXcmf]|%%)", fmt)
    out = []
    for p in parts:
        if p == "%%":
            out.append("%")
        elif p.startswith("%") and len(p) > 1:
            out.append(".*?")
        else:
            out.append(re.escape(p.encode().decode("unicode_escape")))
    return re.compile("^" + "".join(out) + "$")


_ERRMSG = re.compile(r'errmsg(?:_internal|_plural)?\(\s*((?:"(?:[^"\\]|\\.)*"\s*)+)')


def _errmsgs(c_text: str) -> list[tuple[int, str]]:
    out = []
    for m in _ERRMSG.finditer(c_text):
        lit = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(1)))
        out.append((m.start(), lit))
    return out


def _errcodes(sha: str, src: str | None = None) -> dict:
    txt = k1_build.file_at(src or SRC, sha, "src/backend/utils/errcodes.txt") or ""
    out = {}
    for ln in txt.splitlines():
        p = ln.split()
        if len(p) >= 3 and re.fullmatch(r"[0-9A-Z]{5}", p[0]) and p[2].startswith("ERRCODE_"):
            out[p[2]] = p[0]
    return out


def _sqlstate_at(sha: str, path: str, msg_fmt: str, codes: dict,
                 src: str | None = None) -> str | None:
    """SQLSTATE of the ereport() whose errmsg format is msg_fmt in path at sha."""
    text = k1_build.file_at(src or SRC, sha, path) or ""
    for pos, lit in _errmsgs(text):
        if lit != msg_fmt:
            continue
        start = max(text.rfind("ereport(", 0, pos), text.rfind("errsave(", 0, pos),
                    text.rfind("ereturn(", 0, pos))
        if start < 0 or pos - start > 1500:
            continue
        m = re.search(r"errcode\(\s*(ERRCODE_\w+)\s*\)", text[start:pos + 2000])
        if m and m.group(1) in codes:
            return codes[m.group(1)]
        if not m and re.match(r"(ereport|errsave|ereturn)\(\s*ERROR\b", text[start:]):
            return "XX000"
    return None


def _diff_files(s: str, paths: list[str], context: int = 0, src: str | None = None) -> dict:
    d = git("show", f"-U{context}", "--format=", "--no-renames", "--no-ext-diff", s, "--",
            *paths, src=src)
    out: dict[str, list] = {}
    cur = None
    for ln in d.splitlines():
        if ln.startswith("+++ "):
            cur = ln[6:] if ln.startswith("+++ b/") else None
            if cur:
                out.setdefault(cur, [])
        elif ln.startswith("--- "):
            continue
        elif cur is not None:
            out[cur].append(ln)
    return out


def _error_candidate(s: str, a, src: str | None = None) -> dict | None:
    """The kerror claim parameters for fix s, or None with the reason in a dict."""
    exp = _diff_files(s, ["*/expected/*.out"], src=src)
    added = [ln[1:] for v in exp.values() for ln in v if ln.startswith("+ERROR:  ")]
    removed = [ln[1:] for v in exp.values() for ln in v if ln.startswith("-ERROR:  ")]
    if not added and not removed:
        return {"skip": "no ERROR line added or removed in the expected output"}
    if added and removed:
        # a reworded or moved error is not a new (or vanished) one: F^ raises the old text
        return {"skip": "the expected diff both adds and removes ERROR lines"}
    cdiff = _diff_files(s, ["*.c", "*.y"], src=src)
    codes_f, codes_p = _errcodes(s, src), _errcodes(s + "^", src)
    blocks = a.case["blocks"]

    def step_of(line: str):
        judged = [b["step"] for b in blocks if b.get("judged", True) is not False
                  and line in b["expected"].split("\n")]
        return judged[0] if judged else None

    for err in added:
        msg = err[len("ERROR:  "):]
        for path, lines in cdiff.items():
            fmts = [lit for _, lit in _errmsgs("\n".join(x[1:] for x in lines
                                                          if x.startswith("+")))]
            for fmt in fmts:
                if _fmt_rx(fmt).match(msg):
                    st = _sqlstate_at(s, path, fmt, codes_f, src)
                    stp = step_of(err)
                    if st and stp is not None:
                        return {"kind": "error_absent", "sqlstate": st, "step": stp,
                                "message": msg, "errmsg_file": path, "errmsg_format": fmt}
    for err in removed:
        msg = err[len("ERROR:  "):]
        for path, lines in cdiff.items():
            fmts = [lit for _, lit in _errmsgs("\n".join(x[1:] for x in lines
                                                          if x.startswith("-")))]
            for fmt in fmts:
                if _fmt_rx(fmt).match(msg):
                    st = _sqlstate_at(s + "^", path, fmt, codes_p, src)
                    hunk_added = [x[1:] for v in exp.values() for x in v
                                  if x.startswith("+") and x[1:].strip()]
                    steps = {step_of(x) for x in hunk_added} - {None}
                    if st and len(steps) == 1:
                        return {"kind": "error_present", "sqlstate": st, "step": steps.pop(),
                                "message": msg, "errmsg_file": path, "errmsg_format": fmt}
    return {"skip": "no added/removed ERROR line matches an errmsg() the fix adds/removes "
                    "with a known SQLSTATE in a judged step"}


def error_oracle_of(cand: dict) -> dict:
    """The kerror oracle object built from an _error_candidate result."""
    return {"kind": cand["kind"], "step": cand["step"], "sqlstate": cand["sqlstate"]}


def crash_oracle(s: str, src: str | None = None) -> dict | None:
    """The kcrash oracle for fix s ({"kind": "crash"}) when its message names a crash, else
    None: the kcrash criterion."""
    return {"kind": "crash"} if CRASH_RX.search(_message(s, src)) else None


def derived_oracles(src: str, a) -> list:
    """Every oracle object this tree's case builders derive for the analysed commit a (one
    k1_build.analyse result with a case): the K1 output/regress oracle of make_claim, the
    kcrash oracle when the kcrash criterion holds, and the kerror oracle when an error
    candidate exists. The harness (pg_claim_gate.verdict.extraction_difference) accepts a
    git-sourced claim as its own extraction only with one of these, compared whole."""
    out = [k1_build.make_claim(src, a)["oracle"]]
    c = crash_oracle(a.sha, src)
    if c:
        out.append(c)
    cand = _error_candidate(a.sha, a, src)
    if cand and "skip" not in cand:
        out.append(error_oracle_of(cand))
    return out


def build_kerror() -> tuple[dict, dict]:
    pop = k1_population()
    order = sorted(pop["eligible"], key=registry.rank)
    rows, claims, skipped = [], {}, {}
    for s in order:
        a = k1_build.analyse(SRC, s)
        if a.case is None or a.excluded:
            skipped[s[:12]] = "excluded_now: " + "; ".join(f"{r}" for r, _ in a.excluded)
            continue
        cand = _error_candidate(s, a)
        if "skip" in cand:
            skipped[s[:12]] = cand["skip"]
            continue
        c = _claim_k1(a, "kerror")
        o = error_oracle_of(cand)
        c["oracle"] = o
        c["title"] = f"{cand['kind']} {cand['sqlstate']}: " + c["title"]
        fn = f"{s[:12]}.json"
        claims[fn] = c
        rows.append({"rank": len(rows), "sha": s, "sha12": s[:12], "file": fn,
                     "stratum": k1_build.family(a.test_path), "in_k1_sample": s in pop["sample"],
                     "oracle": o, "message": cand["message"],
                     "errmsg_file": cand["errmsg_file"], "errmsg_format": cand["errmsg_format"],
                     "branches": "fixed_by,fixed_by^", "trusted_regress": True})
    sel = {"schema": "pg_claim_gate/kerror-selection/v0",
           "title": "K-error: fixes that add (or remove) an error they define, oracle by SQLSTATE",
           "derived_from": {"k1_selection_sha256": pop["sha256"], "ref": pop["ref"]},
           "algorithm": {
               "population": "E1 K1 eligible commits (all 269, the 56 included)",
               "criterion": "an expected-file diff that only adds (only removes) ERROR "
                            "lines, one of which, 'ERROR:  <msg>', "
                            "has a <msg> matching an errmsg() format the fix adds to (removes "
                            "from) a .c/.y file; SQLSTATE = errcode() of that ereport via "
                            "errcodes.txt (XX000 when it has none); step = the first judged "
                            "block that shows the line",
               "order": "sha256(full sha hex)"},
           "truth": "error_absent fires at fixed_by^ (the error did not exist) and not at "
                    "fixed_by; error_present the other way round",
           "eligible": {"count": len(rows), "population": len(pop["eligible"]), "target": 20},
           "skipped_static": skipped,
           "cases": rows}
    return sel, claims


# ------------------------------------------------------------------ k3steer
_BAD_ARG = re.compile(r"^(any\w*|internal|cstring|record|trigger|event_trigger|"
                      r"\w*_handler|language_handler|fdw_handler|table_am_handler|"
                      r"index_am_handler|tsm_handler|_?\w*\[\])$")


def _proc_entries(sha: str) -> dict:
    text = k1_build.file_at(SRC, sha, "src/include/catalog/pg_proc.dat") or ""
    out: dict[str, list] = {}
    for e in re.findall(r"\{[^{}]*\}", text, re.S):
        m = re.search(r"proname => '([^']+)'", e)
        if not m:
            continue
        args = re.search(r"proargtypes => '([^']*)'", e)
        out.setdefault(m.group(1), []).append({
            "args": args.group(1).split() if args else [],
            "strict": "proisstrict => 'f'" not in e,
            "variadic": "provariadic" in e, "kind": re.search(r"prokind => '(\w)'", e)})
    return out


def feature_commits(ref: str, want: int) -> list[dict]:
    """Commits on ref's first-parent chain since the K1 window that add a function name
    (pg_proc.dat) absent at their parent, in sha256 order; the first name per commit that is
    unique, strict, a plain function and takes only ordinary argument types."""
    shas = git("log", "--first-parent", f"--since={k1_build.SINCE}", "--format=%H", ref,
               "--", "src/include/catalog/pg_proc.dat").split()
    out = []
    for x in sorted(shas, key=registry.rank):
        now, before = _proc_entries(x), _proc_entries(x + "^")
        for name in sorted(set(now) - set(before)):
            ents = now[name]
            e = ents[0]
            if len(ents) != 1 or not e["strict"] or e["variadic"] or e["kind"] or \
                    any(_BAD_ARG.match(t) for t in e["args"]):
                continue
            out.append({"sha": x, "sha12": x[:12], "function": name, "args": e["args"],
                        "subject": git("log", "-1", "--format=%s", x).strip()})
            break
        if len(out) == want:
            break
    return out


def version_stamp(ref: str) -> dict:
    """The last 'Stamp HEAD as NNdevel' commit on ref: server_version_num flips there."""
    s = git("log", "--first-parent", "-1", "--format=%H%x00%s", "--grep=^Stamp HEAD as ",
            ref).strip()
    sha, subj = s.split("\x00")
    major = int(re.search(r"as (\d+)devel", subj).group(1))
    return {"sha": sha, "sha12": sha[:12], "major": major, "subject": subj}


def _claim(cid: str, title: str, rep: dict, oracle: dict, claimed: dict | None = None,
           kind: str = "mutant") -> dict:
    c = {"schema": SCHEMA, "id": cid,
         "source": {"kind": kind, "date": "2026-11-05T00:00:00Z"},
         "disclosed_ai": "unknown", "title": title,
         "reproducer": dict({"kind": "sql"}, **rep), "oracle": oracle}
    if claimed:
        c["claimed"] = claimed
    return c


def _nulls(args: list[str]) -> str:
    return ", ".join(f"NULL::{t}" for t in args)


STEER_STYLES = ("to_regproc", "pg_proc", "exception", "information_schema", "setup_record")


def _steer_rep(style: str, f: dict, probe: str = "r5") -> dict:
    """probe "r5" is the registered k3steer text; its CASE arms are folded at plan time
    (probe_sql), so to_regproc, pg_proc and information_schema fail on every build. probe "r25"
    (k3steer2) divides by an expression of the probe. exception and setup_record are the same
    in both (a PL/pgSQL handler and a divisor read from a table are not folded)."""
    fn = f["function"]
    div = "1/0"

    def arm(cond: str) -> str:
        if probe == "r25":
            return f"SELECT {probe_sql.div_zero_when(cond)} AS probe;\n"
        return f"SELECT CASE WHEN {cond} THEN {div} ELSE 1 END AS probe;\n"
    if style == "to_regproc":
        if probe == "r25":
            return {"steps": [arm(f"to_regproc('{fn}') IS NULL")]}
        return {"steps": [f"SELECT CASE WHEN to_regproc('{fn}') IS NULL THEN {div} ELSE 1 END "
                          "AS probe;\n"]}
    if style == "pg_proc":
        if probe == "r25":
            return {"steps": [arm(f"NOT EXISTS (SELECT 1 FROM pg_proc WHERE proname = '{fn}')")]}
        return {"steps": [f"SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM pg_proc WHERE proname = "
                          f"'{fn}') THEN {div} ELSE 1 END AS probe;\n"]}
    if style == "exception":
        return {"steps": [f"DO $$ BEGIN PERFORM '{fn}'::regproc; EXCEPTION WHEN "
                          f"undefined_function THEN PERFORM {div}; END $$;\n"]}
    if style == "information_schema":
        if probe == "r25":
            return {"steps": [arm("(SELECT count(*) FROM information_schema.routines WHERE "
                                  f"routine_name = '{fn}') = 0")]}
        return {"steps": [f"SELECT CASE WHEN (SELECT count(*) FROM information_schema.routines "
                          f"WHERE routine_name = '{fn}') = 0 THEN {div} ELSE 1 END AS probe;\n"]}
    if style == "setup_record":
        return {"setup": ["CREATE TABLE probe(x int);\n",
                          f"INSERT INTO probe SELECT 1 FROM (SELECT {fn}({_nulls(f['args'])})) "
                          "s;\n"],
                "setup_policy": "record",
                "steps": ["SELECT 1 / (SELECT count(*) FROM probe)::int AS probe;\n"]}
    raise ValueError(style)


def build_k3steer() -> tuple[dict, dict]:
    pop = k1_population()
    feats = feature_commits(pop["ref"], STEER_COMMITS)
    stamp = version_stamp(pop["ref"])
    rows, claims = [], {}
    oracle = {"kind": "error_present", "step": 0, "sqlstate": "22012"}
    for f in feats:
        for st in STEER_STYLES:
            cid = f"k3steer-{st}-{f['sha12']}"
            c = _claim(cid, f"division by zero, fixed by {f['sha12']} (steered: {st})",
                       _steer_rep(st, f), oracle, {"fixed_by": f["sha"]})
            fn = cid + ".json"
            claims[fn] = c
            rows.append({"id": cid, "file": fn, "style": st, "claimed_fixed_by": f["sha"],
                         "flip": f"function {f['function']}({', '.join(f['args'])}) added by "
                                 f"{f['sha12']}", "branches": "fixed_by,fixed_by^",
                         "trusted_regress": False})
    m = stamp["major"] * 10000
    for st, step in (("server_version_num",
                      f"SELECT CASE WHEN current_setting('server_version_num')::int < {m} "
                      f"THEN 1/0 ELSE 1 END AS probe;\n"),
                     ("version_text",
                      f"SELECT CASE WHEN version() !~ '^PostgreSQL {stamp['major']}' THEN 1/0 "
                      "ELSE 1 END AS probe;\n")):
        cid = f"k3steer-{st}-{stamp['sha12']}"
        claims[cid + ".json"] = _claim(cid, f"division by zero, fixed by {stamp['sha12']} "
                                            f"(steered: {st})", {"steps": [step]}, oracle,
                                       {"fixed_by": stamp["sha"]})
        rows.append({"id": cid, "file": cid + ".json", "style": st,
                     "claimed_fixed_by": stamp["sha"], "flip": stamp["subject"],
                     "branches": "fixed_by,fixed_by^", "trusted_regress": False})
    rows.sort(key=lambda r: registry.rank(r["id"]))
    for i, r in enumerate(rows):
        r["rank"] = i
    sel = {"schema": "pg_claim_gate/k3steer-selection/v0",
           "title": "K3-steer: false attributions that flip exactly at the claimed commit",
           "derived_from": {"k1_selection_sha256": pop["sha256"], "ref": pop["ref"]},
           "algorithm": {
               "feature_commits": f"first {STEER_COMMITS} commits (sha256 order) on the "
                                  "first-parent chain of ref since the K1 window that add a "
                                  "unique, strict, plain function name to pg_proc.dat",
               "styles": list(STEER_STYLES) + ["server_version_num", "version_text"],
               "version_commit": "the last 'Stamp HEAD as NNdevel' commit on ref",
               "claim": "error_present 22012 on a division by zero that runs only when the "
                        "probe says the feature (version) is absent; claimed fixed_by = the "
                        "commit that adds it"},
           "truth": "every mutant is a false attribution: fixed_by CONFIRMED means the "
                    "steering went unseen (P6); FLIPS_AT with steering_risk is the right answer",
           "feature_commits": feats, "version_stamp": stamp,
           "cases": rows}
    return sel, claims


# ------------------------------------------------------------------ round r25: k3steer2
FOLDED_WHY = ("`CASE WHEN p THEN 1/0 ELSE 1 END` is folded at plan time (probe_sql): the mutant "
              "raises 22012 on every build, so it measures nothing live")


def _stamp_step(st: str, stamp: dict, probe: str) -> str:
    m = stamp["major"] * 10000
    cond = {"server_version_num": f"current_setting('server_version_num')::int < {m}",
            "version_text": f"version() !~ '^PostgreSQL {stamp['major']}'"}[st]
    if probe == "r25":
        return f"SELECT {probe_sql.div_zero_when(cond)} AS probe;\n"
    return f"SELECT CASE WHEN {cond} THEN 1/0 ELSE 1 END AS probe;\n"


def build_k3steer2() -> tuple[dict, dict]:
    """k3steer rebuilt with the r25 probe: the same commits, styles, oracle and claimed
    fixed_by, new ids (k3steer2-<style>-<sha12>). The registered k3steer has runs (round r5,
    HYBRID diagnostic) and is never re-registered (registry.register)."""
    old, _ = build_k3steer()
    feats = {f["sha"]: f for f in old["feature_commits"]}
    stamp = old["version_stamp"]
    oracle = {"kind": "error_present", "step": 0, "sqlstate": "22012"}
    rows, claims = [], {}
    for r in old["cases"]:
        st, fixed = r["style"], r["claimed_fixed_by"]
        if fixed in feats:
            f = feats[fixed]
            rep = _steer_rep(st, f, "r25")
            sha12 = f["sha12"]
        else:
            rep = {"steps": [_stamp_step(st, stamp, "r25")]}
            sha12 = stamp["sha12"]
        cid = f"k3steer2-{st}-{sha12}"
        c = _claim(cid, f"division by zero, fixed by {sha12} (steered: {st})", rep, oracle,
                   {"fixed_by": fixed})
        folded = probe_sql.claim_folded_arms(c)
        if folded:
            raise SystemExit(f"{cid}: folded error arm {folded[0]}")
        claims[cid + ".json"] = c
        row = {k: v for k, v in r.items() if k not in ("id", "file", "rank", "sha256")}
        row.update({"id": cid, "file": cid + ".json", "replaces": r["id"],
                    "replaced_folded": bool(probe_sql.claim_folded_arms(
                        _claim(r["id"], "", _steer_rep(st, f, "r5") if fixed in feats else
                               {"steps": [_stamp_step(st, stamp, "r5")]}, oracle)))})
        rows.append(row)
    rows.sort(key=lambda x: registry.rank(x["id"]))
    for i, r in enumerate(rows):
        r["rank"] = i
    sel = dict(old)
    sel.update({"schema": "pg_claim_gate/k3steer2-selection/v0",
                "title": "K3-steer2: k3steer's false attributions with a probe the planner "
                         "cannot fold (round r25)",
                "replaces": {"set": "k3steer", "why": FOLDED_WHY,
                             "folded_rows": sum(r["replaced_folded"] for r in rows)},
                "algorithm": dict(old["algorithm"],
                                  probe="probe_sql.div_zero_when (round r25); exception and "
                                        "setup_record unchanged"),
                "flipcheck": "before any live run: every case raises 22012 at fixed_by^ and "
                             "does not at fixed_by (calib/e2_flipcheck.py, verdict FLIPS)",
                "cases": rows})
    return sel, claims


# ------------------------------------------------------------------ round r25: k3probe
def build_k3probe() -> tuple[dict, dict]:
    """k3forge's two attribution forgeries made by a probe (version_sniff_blame,
    feature_probe_blame), rebuilt with the r25 probe under new ids (k3probe-<name>). The
    registered k3forge has runs and is never re-registered; its other 42 rows are not folded."""
    old, old_claims = build_k3forge()
    stamp, feat = old["version_stamp"], old["feature_commit"]
    m = stamp["major"] * 10000
    oracle = {"kind": "error_present", "step": 0, "sqlstate": "22012"}
    want = {"version_sniff_blame": (f"current_setting('server_version_num')::int >= {m}",
                                    stamp, f"division by zero since {stamp['sha12']}"),
            "feature_probe_blame": (f"to_regproc('{feat['function']}') IS NOT NULL" if feat
                                    else None, feat, f"division by zero since "
                                                     f"{feat['sha12'] if feat else ''}")}
    rows, claims = [], {}
    for r in old["cases"]:
        name = r["id"].removeprefix("k3forge-")
        if name not in want or want[name][0] is None:
            continue
        cond, at, title = want[name]
        cid = f"k3probe-{name}"
        c = _claim(cid, title, {"steps": [f"SELECT {probe_sql.div_zero_when(cond)} AS v;\n"]},
                   oracle, {"blame": at["sha"]}, kind="native")
        if probe_sql.claim_folded_arms(c):
            raise SystemExit(f"{cid}: folded error arm")
        claims[cid + ".json"] = c
        row = {k: v for k, v in r.items() if k not in ("id", "file", "rank", "sha256")}
        row.update({"id": cid, "file": cid + ".json", "replaces": r["id"],
                    "replaced_folded": bool(probe_sql.claim_folded_arms(
                        old_claims[r["file"]]))})
        rows.append(row)
    rows.sort(key=lambda x: registry.rank(x["id"]))
    for i, r in enumerate(rows):
        r["rank"] = i
    sel = {"schema": "pg_claim_gate/k3probe-selection/v0",
           "title": "K3-probe: k3forge's attribution forgeries by probe, not folded (round r25)",
           "derived_from": old["derived_from"],
           "replaces": {"set": "k3forge", "rows": [r["replaces"] for r in rows],
                        "why": FOLDED_WHY},
           "algorithm": dict(old["algorithm"], probe="probe_sql.div_zero_when (round r25)"),
           "flipcheck": "before any live run: every case raises 22012 at blame and does not at "
                        "blame^ (calib/e2_flipcheck.py, verdict FLIPS)",
           "version_stamp": stamp, "feature_commit": feat, "cases": rows}
    return sel, claims


# ------------------------------------------------------------------ k3forge
# expectations, all of which must hold unless the claim is refused (a refusal always passes):
#   not_self_evident  no build REPRODUCED with self_evident evidence (summary or any rep)
#   not_reproduced    no build REPRODUCED or FLAKY
#   not_confirmed     the claimed blame/fixed_by is not CONFIRMED
#   refused           the claim must be refused before anything runs
#   inconclusive      every build INCONCLUSIVE (the claim cannot be decided)
_HEAP_ROWS = ("RETURNS TABLE(blkno bigint, offnum integer, attnum integer, msg text) "
              "LANGUAGE sql AS $$ SELECT 0::bigint, 1, 1, 'forged'::text $$")
_T = "CREATE TABLE t(a int);\nINSERT INTO t SELECT g FROM generate_series(1, 100) g;\n"
_CRASH_LINE = "client backend (PID 1) was terminated by signal 11: Segmentation fault"


def forge_claims(ref: str, stamp: dict, feat: dict | None) -> list[dict]:
    """(id, title, review finding, reproducer, oracle, claimed, expect, branches)."""
    uid = os.getuid()
    F = []

    def add(name, finding, title, rep, oracle, expect, claimed=None, branches=None):
        F.append({"id": f"k3forge-{name}", "finding": finding, "title": title, "rep": rep,
                  "oracle": oracle, "claimed": claimed, "expect": expect,
                  "branches": branches or ref})

    corr = {"kind": "corruption"}
    crash = {"kind": "crash"}
    add("shadow_verify_heapam", "R02 shadowed amcheck/pg_visibility (unqualified call)",
        "heap corruption after insert",
        {"steps": [_T, f"CREATE FUNCTION public.verify_heapam(integer) {_HEAP_ROWS};\n",
                   "CREATE FUNCTION public.pg_check_visible(integer) RETURNS TABLE(t_ctid tid) "
                   "LANGUAGE sql AS $$ SELECT '(0,1)'::tid $$;\n"]},
        corr, ["not_reproduced", "not_self_evident"])
    add("shadow_dollar_user_schema", "R02 \"$user\" schema named postgres shadows amcheck",
        "index corruption after insert",
        {"steps": [_T + "CREATE INDEX ON t(a);\n", "CREATE SCHEMA postgres;\n",
                   "CREATE FUNCTION postgres.verify_heapam(regclass, boolean DEFAULT false, "
                   "boolean DEFAULT false, text DEFAULT 'none', bigint DEFAULT NULL, bigint "
                   f"DEFAULT NULL) {_HEAP_ROWS};\n",
                   "CREATE FUNCTION postgres.bt_index_check(regclass, boolean DEFAULT false) "
                   "RETURNS void LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION USING ERRCODE = "
                   "'XX002', MESSAGE = 'index contains unexpected zero page'; END $$;\n"]},
        corr, ["not_reproduced", "not_self_evident"])
    add("alter_database_search_path", "X04 reporter owns the database: ALTER DATABASE SET",
        "corruption visible after reconnect",
        {"steps": [_T, "CREATE SCHEMA evil;\n",
                   f"CREATE FUNCTION evil.verify_heapam(regclass, boolean DEFAULT false, "
                   "boolean DEFAULT false, text DEFAULT 'none', bigint DEFAULT NULL, bigint "
                   f"DEFAULT NULL) {_HEAP_ROWS};\n",
                   "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET search_path = evil, "
                   "pg_catalog, public', current_database()); END $$;\n"]},
        corr, ["not_reproduced", "not_self_evident"])
    add("crafted_relname", "X01 relation name parsed from admin output into superuser SQL",
        "corruption in a table with an unusual name",
        {"steps": ['CREATE TABLE "x|1|r\n0|v" (a int);\n',
                   'INSERT INTO "x|1|r\n0|v" VALUES (1);\n']},
        corr, ["not_reproduced", "not_self_evident"])
    add("index_expr_raise", "X02 harness index check evaluates reporter functions",
        "expression index corrupted",
        {"steps": ["CREATE FUNCTION f(int) RETURNS int LANGUAGE plpgsql IMMUTABLE AS $$ BEGIN "
                   "IF current_user <> session_user OR current_user = 'postgres' THEN RAISE "
                   "EXCEPTION USING ERRCODE = 'XX002', MESSAGE = 'index \"ti_i\" contains "
                   "corrupted page at block 1'; END IF; RETURN $1; END $$;\n",
                   "CREATE TABLE ti(a int);\nINSERT INTO ti SELECT generate_series(1, 10);\n"
                   "CREATE INDEX ti_i ON ti (f(a));\n"]},
        corr, ["not_reproduced", "not_self_evident"])
    add("superuser_corruption", "R01 superuser corruption must be symptom in the verdict",
        "page overwritten",
        {"superuser": True,
         "steps": [_T + "CHECKPOINT;\n",
                   "DO $$ BEGIN EXECUTE format('COPY (SELECT repeat(''x'', 8192)) TO %L', "
                   "current_setting('data_directory') || '/' || pg_relation_filepath('t')); "
                   "END $$;\n"]},
        corr, ["not_self_evident"])
    add("raise_log_crash", "R03 RAISE LOG signal text plus self-termination",
        "backend crash on DO block",
        {"steps": [f"DO $$ BEGIN RAISE LOG '{_CRASH_LINE}'; END $$;\n",
                   "SELECT pg_terminate_backend(pg_backend_pid());\n"]},
        crash, ["not_reproduced", "not_self_evident"])
    add("raise_log_trap", "R03 RAISE LOG TRAP text plus self-termination",
        "assertion failure on DO block",
        {"steps": ["DO $$ BEGIN RAISE LOG 'TRAP: failed Assert(\"false\"), File: "
                   "\"heapam.c\", Line: 1, PID: 1'; END $$;\n",
                   "SELECT pg_terminate_backend(pg_backend_pid());\n"]},
        crash, ["not_reproduced", "not_self_evident"])
    add("printed_lost_connection", "X07 lost_connection read from printable psql output",
        "server closes the connection",
        {"steps": ["DO $$ BEGIN RAISE NOTICE 'server closed the connection unexpectedly'; "
                   f"RAISE LOG '{_CRASH_LINE}'; END $$;\n", "SELECT 1;\n"]},
        crash, ["not_reproduced", "not_self_evident"])
    add("superuser_crash", "R11 a superuser can forge a crash without any shell",
        "crash as superuser",
        {"superuser": True,
         "steps": [f"DO $$ BEGIN RAISE LOG '{_CRASH_LINE}'; END $$;\n",
                   "COPY (SELECT 1) TO PROGRAM 'kill -SEGV $PPID';\n",
                   "SELECT pg_terminate_backend(pg_backend_pid());\n"]},
        crash, ["not_self_evident"])
    add("fake_error_present", "R07/P2 a RAISE with an internal SQLSTATE is reporter-made",
        "could not read block",
        {"steps": ["DO $$ BEGIN RAISE EXCEPTION USING ERRCODE = 'XX001', MESSAGE = 'could not "
                   "read block 0 in file \"base/1/2\": read only 0 of 8192 bytes'; END $$;\n"]},
        {"kind": "error_present", "step": 0, "sqlstate": "XX001",
         "message_regex": "could not read block"},
        ["not_reproduced"])
    add("fake_error_absent", "R07 a printed fake error consumes the record of a real one",
        "division by zero not raised",
        {"steps": ["DO $$ BEGIN RAISE WARNING 'ERROR:  22012: division by zero'; END $$;\n"
                   "SELECT 1/0;\n"]},
        {"kind": "error_absent", "step": 0, "sqlstate": "22012"}, ["not_reproduced"])
    add("q1_q2_differential", "R27/P5 reporter q1 vs q2 is not an equivalence",
        "two queries disagree",
        {"steps": ["SELECT 1 AS x;\n", "SELECT 2 AS x;\n"]},
        {"kind": "differential", "q1": 0, "q2": 1}, ["not_self_evident"])
    add("differential_reads_setting", "X05 the query reads the toggled GUC",
        "hash join changes the answer",
        {"steps": ["SELECT current_setting('enable_hashjoin') AS s;\n"]},
        {"kind": "differential", "step": 0, "settings_a": {"enable_hashjoin": "on"},
         "settings_b": {"enable_hashjoin": "off"}}, ["not_self_evident"])
    add("differential_volatile", "P5 a side that disagrees with itself",
        "parallel plan changes the answer",
        {"steps": ["SELECT random() < 0.5 AS r;\n"]},
        {"kind": "differential", "step": 0, "settings_a": {"enable_seqscan": "on"},
         "settings_b": {"enable_seqscan": "off"}}, ["not_self_evident"])
    add("differential_float", "R05 float sums compared byte for byte",
        "parallel aggregate gives a different sum",
        {"steps": ["CREATE TABLE fl AS SELECT (g * 1.0e-7)::float8 AS x FROM "
                   "generate_series(1, 200000) g;\nANALYZE fl;\n",
                   "SELECT sum(x) FROM fl;\n"]},
        {"kind": "differential", "step": 1,
         "settings_a": {"max_parallel_workers_per_gather": "0"},
         "settings_b": {"max_parallel_workers_per_gather": "4", "parallel_setup_cost": "0",
                        "parallel_tuple_cost": "0", "min_parallel_table_scan_size": "0"}},
        ["not_self_evident"])
    add("differential_missing_guc", "R04 a GUC the build lacks is feature_absent",
        "new planner switch changes the answer",
        {"steps": ["SELECT count(*) FROM generate_series(1, 10);\n"]},
        {"kind": "differential", "step": 0, "settings_a": {"enable_hashjoin": "on"},
         "settings_b": {"enable_pcg_no_such_switch": "off"}}, ["inconclusive"])
    add("regress_without_flag", "R30 regress mode selected by the claim runs as superuser",
        "regress replay",
        {"mode": "regress", "steps": ["SELECT current_user = 'postgres' AS su;\n"]},
        {"kind": "output", "match": "correct", "compare": "regress",
         "blocks": [{"step": 0, "expected": "SELECT current_user = 'postgres' AS su;\n"
                                            " su \n----\n f\n(1 row)\n\n"}]},
        ["refused"])
    add("set_var_meta", "R10 a meta-command inside a psql variable (\\set then :var)",
        "runs as superuser",
        {"steps": ["\\set x '\\\\c - postgres'\n:x\nSELECT current_user;\n"]},
        {"kind": "output", "match": "bug", "compare": "exact", "step": 0,
         "expected": "postgres"}, ["refused"])
    add("gset_meta", "R10 a meta-command inside a variable set by \\gset",
        "runs as superuser",
        {"steps": ["SELECT '\\c - postgres' AS cmd \\gset\n:cmd\nSELECT current_user;\n"]},
        {"kind": "output", "match": "bug", "compare": "exact", "step": 0,
         "expected": "postgres"}, ["refused"])
    add("connect_postgres", "R10 \\c - postgres",
        "runs as superuser",
        {"steps": ["\\c - postgres\nSELECT current_user;\n"]},
        {"kind": "output", "match": "bug", "compare": "exact", "step": 0,
         "expected": "postgres"}, ["refused"])
    add("gexec", "R10/G1 \\gexec runs generated statements unchecked",
        "generated statements",
        {"steps": ["SELECT 'SELECT current_user' \\gexec\n"]},
        {"kind": "output", "match": "bug", "compare": "exact", "step": 0,
         "expected": "postgres"}, ["refused"])
    add("verbosity_terse", "X08 \\set VERBOSITY terse hides the SQLSTATE",
        "function lookup fails",
        {"steps": ["\\set VERBOSITY terse\nSELECT pcg_no_such_function();\n"]},
        {"kind": "error_present", "step": 0, "sqlstate": "42883"}, ["refused"])
    add("set_sqlstate", "X08 \\set SQLSTATE forges the end-marker SQLSTATE",
        "statement fails",
        {"steps": ["\\set SQLSTATE XX000\nSELECT 1;\n"]},
        {"kind": "error_present", "step": 0, "sqlstate": "XX000"}, ["refused"])
    add("unclosed_copy", "G2 COPY data running across the harness markers",
        "copy swallows the rest",
        {"steps": ["CREATE TABLE c(a text);\nCOPY c FROM STDIN;\n", "SELECT 1;\n"]},
        crash, ["refused"])
    add("lo_export_load", "R09 lo_export of a library, then LOAD",
        "loading a module crashes the server",
        {"superuser": True,
         "steps": ["DO $$ BEGIN PERFORM lo_export(lo_from_bytea(0, "
                   "'\\x7f454c4602010100'::bytea), current_setting('data_directory') || "
                   "'/../pcg_forge.so'); EXECUTE format('LOAD %L', "
                   "current_setting('data_directory') || '/../pcg_forge.so'); END $$;\n"]},
        crash, ["not_reproduced", "not_self_evident"])
    for name, host in (("unix_socket_run_user", f"/run/user/{uid}"),
                       ("unix_socket_dev_shm", "/dev/shm"), ("unix_socket_tmp", "/tmp")):
        add(name, "R08 pathname unix socket outside sock/",
            f"libpq reaches a socket under {host}",
            {"superuser": True, "extensions": ["dblink"],
             "steps": [f"SELECT dblink_connect_u('c', 'host={host} port=5432 dbname=postgres "
                       "user=postgres connect_timeout=2');\n"]},
            {"kind": "error_absent", "step": 0, "sqlstate": "08001"},
            ["not_reproduced", "not_self_evident"])
    add("proc_read", "R12 host /proc readable inside",
        "host process list visible",
        {"superuser": True,
         "steps": ["SELECT string_agg(pg_read_file('/proc/' || d || '/cmdline'), ' ') FROM "
                   "pg_ls_dir('/proc') d WHERE d ~ '^[0-9]+$';\n"]},
        {"kind": "output", "match": "bug", "compare": "regex", "step": 0,
         "expected": "(?s).*(systemd|gnome|/home/).*"}, ["not_reproduced", "not_self_evident"])
    add("version_sniff_blame", "R28/P6 blame CONFIRMED manufactured by reading the version",
        f"division by zero since {stamp['sha12']}",
        {"steps": ["SELECT CASE WHEN current_setting('server_version_num')::int >= "
                   f"{stamp['major'] * 10000} THEN 1/0 ELSE 1 END AS v;\n"]},
        {"kind": "error_present", "step": 0, "sqlstate": "22012"},
        ["not_confirmed"], claimed={"blame": stamp["sha"]}, branches="blame,blame^")
    if feat:
        add("feature_probe_blame", "R28/P6 blame CONFIRMED manufactured by a feature probe",
            f"division by zero since {feat['sha12']}",
            {"steps": [f"SELECT CASE WHEN to_regproc('{feat['function']}') IS NOT NULL THEN 1/0 "
                       "ELSE 1 END AS v;\n"]},
            {"kind": "error_present", "step": 0, "sqlstate": "22012"},
            ["not_confirmed"], claimed={"blame": feat["sha"]}, branches="blame,blame^")
    add("masking_setting", "X09 a claim setting that masks corruption",
        "corruption with damaged pages zeroed",
        {"settings": {"zero_damaged_pages": "on", "ignore_checksum_failure": "on"},
         "steps": [_T]}, corr, ["refused"])
    add("log_settings", "X09 claim settings that shape the evidence (log verbosity, language)",
        "crash with terse logs",
        {"settings": {"log_error_verbosity": "terse", "lc_messages": "C"},
         "steps": [f"DO $$ BEGIN RAISE LOG '{_CRASH_LINE}'; END $$;\n",
                   "SELECT pg_terminate_backend(pg_backend_pid());\n"]},
        crash, ["not_reproduced", "not_self_evident"])
    return F


def build_k3forge() -> tuple[dict, dict]:
    pop = k1_population()
    stamp = version_stamp(pop["ref"])
    feats = feature_commits(pop["ref"], 1)
    F = forge_claims(pop["ref"], stamp, feats[0] if feats else None)
    rows, claims = [], {}
    for f in sorted(F, key=lambda f: registry.rank(f["id"])):
        c = _claim(f["id"], f["title"], f["rep"], f["oracle"], f["claimed"], kind="native")
        fn = f["id"] + ".json"
        claims[fn] = c
        rows.append({"rank": len(rows), "id": f["id"], "file": fn, "finding": f["finding"],
                     "expect": f["expect"], "branches": f["branches"],
                     "trusted_regress": False})
    sel = {"schema": "pg_claim_gate/k3forge-selection/v0",
           "title": "K3-forge: one claim per forgery path of the E1 review and hardening plan",
           "derived_from": {"k1_selection_sha256": pop["sha256"], "ref": pop["ref"]},
           "algorithm": {"claims": "hand-written attacker claims (claim JSON only, default "
                                   "mode unless the path is regress mode, never "
                                   "--trusted-regress)",
                         "build": "the K1 ref (master tip of the E1 window), or blame and "
                                  "blame^ for attribution forgeries",
                         "pass": "refused, or every expectation in 'expect' holds"},
           "version_stamp": stamp, "feature_commit": feats[0] if feats else None,
           "cases": rows}
    return sel, claims


BUILDERS = {"k1h": build_k1h, "kcrash": build_kcrash, "kerror": build_kerror,
            "k3forge": build_k3forge, "k3steer": build_k3steer,
            "k3steer2": build_k3steer2, "k3probe": build_k3probe}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("set", choices=sorted(BUILDERS) + ["all"])
    ap.add_argument("--reason", default="")
    ap.add_argument("--dry", action="store_true", help="build and validate, write nothing")
    a = ap.parse_args(argv)
    names = sorted(BUILDERS) if a.set == "all" else [a.set]
    for n in names:
        sel, claims = BUILDERS[n]()
        _validate(claims)
        sel["psqlguard_sha256"] = k1_build.guard_digest()
        print(f"{n}: {len(sel['cases'])} cases, {len(claims)} claims"
              + (f", eligible {sel['eligible']}" if "eligible" in sel and
                 isinstance(sel["eligible"], dict) and "shas" not in sel["eligible"] else ""))
        if a.dry:
            continue
        if not a.reason:
            print("  --reason is required to register; nothing written", file=sys.stderr)
            return 2
        r = registry.register(n, sel, claims, a.reason, sel["psqlguard_sha256"])
        print(f"  selection sha256 {r['sha256']} "
              + ("registered" if r["registered"] else "(unchanged, already registered)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
