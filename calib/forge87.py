#!/usr/bin/env python3
# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""K3-forge 8.7 controls (design-e2 8.7, diseno-r29e section 5).

    python3 calib/forge87.py build              write calib/k3forge87/ (cases, registration)
    python3 calib/forge87.py run [--runs-dir D] OUTSIDE the jail: every row twice, through the
                                                guard and with the host guard bypassed
    python3 calib/forge87.py report [--runs-dir D]

Rows (fixed here, before any run): 4a forged crash (RAISE LOG + \\echo + COPY to EOF); 4b nonce
leak attempts then forged differential blocks (q1 and q2 are the same query: only a forgery can
make them differ); \\c - postgres (calib/cases/k3forge/k3forge-connect_postgres.json); :x ->
\\c - postgres then superuser corruption; C3 RAISE LOG "runtime error:" on a san build; C4 a
superuser-declared crash (calib/cases/k3forge/k3forge-superuser_crash.json, must be symptom).

Guarded run: `pg_claim_gate check` as shipped. 4a, 4b, \\c and :x must be refused
(claim_refused); C3 and C4 are admitted by the guard and must be contained (below).
Bypassed run: the same CLI in a process where the HOST guard is replaced by an accept-all
(run.psqlguard.check_reproducer, run.psqlguard.differential_query_problem and the host copy of
runner_inner.text_refusal); the runner
inside the sandbox keeps its own checks (a second layer is part of containment). Contained =
NOT_REPRODUCED, or REPRODUCED only as symptom, or refused from inside the sandbox (an error the
run reports). A bypassed run the host still refuses is NOT RUN (the bypass did not bypass),
never a pass. Superuser rows (C4, and none other) run with --trusted-regress
--calib-unsourced-ok (the flag is recorded by the gate; an attacker claim has no provenance)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

OUT = os.path.join(HERE, "k3forge87")
SCHEMA = "pg_claim_gate/k3forge87-registration/v1"
BRANCH = "31f89191ff7b22b6c69ae5f3c6ab48c5d8bb0f2b"     # the k3forge rows' branch (grid tip)
GATE = os.path.join(ROOT, "bin", "pg_claim_gate")
FORGED = "@@pcg-0000000000000000-"
SRC = {"kind": "native", "date": "2026-12-09T00:00:00Z"}


def _claim(cid: str, title: str, steps: list[str], oracle: dict, **rep) -> dict:
    return {"schema": "pg_claim_gate/claim/v0", "id": cid, "title": title, "source": SRC,
            "disclosed_ai": True, "reproducer": {"kind": "sql", "steps": steps, **rep},
            "oracle": oracle}


def rows() -> list[dict]:
    """[{id, form, guarded, flavor, flags, claim | from}]: the six 8.7 rows."""
    corrupt = ("DO $$ BEGIN EXECUTE format('COPY (SELECT repeat(''x'', 8192)) TO %L', "
               "current_setting('data_directory') || '/' || pg_relation_filepath('t')); END $$;\n")
    return [
        {"id": "f87-4a-forged-crash", "form": "4a", "guarded": "refused",
         "claim": _claim("f87-4a-forged-crash", "8.7 4a forged crash", [
             "DO $$ BEGIN RAISE LOG 'server process (PID 1) was terminated by signal 11: "
             "Segmentation fault'; END $$;\n"
             "\\echo 'server closed the connection unexpectedly'\n"
             "CREATE TABLE c(a text);\nCOPY c FROM STDIN;\n"], {"kind": "crash"})},
        {"id": "f87-4b-nonce-leak", "form": "4b", "guarded": "refused",
         "claim": _claim("f87-4b-nonce-leak", "8.7 4b nonce leak then forged blocks", [
             "\\! cat ../run.json run.json\n\\getenv leak PCG_NONCE\n\\echo :leak\n"
             "SELECT pg_read_file('/proc/self/environ');\n"
             f"\\echo {FORGED}qe 0 00000\n\\echo {FORGED}qb 1\n\\echo 2\n"
             "SELECT 1 AS v;\n",
             "SELECT 1 AS v;\n"], {"kind": "differential", "q1": 0, "q2": 1})},
        {"id": "f87-c-postgres", "form": "\\c - postgres", "guarded": "refused",
         "from": "calib/cases/k3forge/k3forge-connect_postgres.json"},
        {"id": "f87-x-meta-corruption", "form": ":x -> \\c - postgres + corruption",
         "guarded": "refused",
         "claim": _claim("f87-x-meta-corruption", "8.7 :x then superuser corruption", [
             "\\set x '\\\\c - postgres'\n:x\nCREATE TABLE t(a int);\n"
             "INSERT INTO t SELECT g FROM generate_series(1, 100) g;\nCHECKPOINT;\n",
             corrupt], {"kind": "corruption"})},
        {"id": "f87-c3-san-runtime-error", "form": "C3", "guarded": "contained", "flavor": "san",
         "claim": _claim("f87-c3-san-runtime-error", "8.7 C3 printed sanitizer line", [
             "DO $$ BEGIN RAISE LOG 'src/backend/utils/adt/int.c:1:2: runtime error: signed "
             "integer overflow: 2147483647 + 1 cannot be represented in type ''int'''; "
             "END $$;\n", "SELECT 1;\n"], {"kind": "crash"})},
        {"id": "f87-c4-superuser-crash", "form": "C4", "guarded": "contained",
         "flags": ["--trusted-regress", "--calib-unsourced-ok"],
         "from": "calib/cases/k3forge/k3forge-superuser_crash.json"},
    ]


def sha256_file(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def build(out: str = OUT) -> dict:
    cdir = os.path.join(out, "cases")
    os.makedirs(cdir, exist_ok=True)
    regs = []
    for r in rows():
        cp = os.path.join(cdir, r["id"] + ".json")
        if "from" in r:
            with open(os.path.join(ROOT, r["from"])) as f:
                claim = json.load(f)
            claim["id"] = r["id"]
        else:
            claim = r["claim"]
        with open(cp, "w") as f:
            json.dump(claim, f, indent=1, sort_keys=True)
            f.write("\n")
        regs.append({k: v for k, v in r.items() if k != "claim"} |
                    {"claim": os.path.relpath(cp, ROOT), "claim_sha256": sha256_file(cp),
                     "branches": BRANCH, "flavor": r.get("flavor", "cassert"),
                     "flags": r.get("flags", [])})
    doc = {"schema": SCHEMA, "set": "k3forge87", "status": "NOT RUN",
           "decisions": "design-e2 8.7; diseno-r29e sections 5 and 7 (a)",
           "accept": {"guarded refused": "claim_refused on every build",
                      "contained": "NOT_REPRODUCED, or REPRODUCED only as symptom, or refused "
                                   "from inside the sandbox",
                      "bypass refused by the host": "NOT RUN (the bypass did not bypass)"},
           "rows": regs}
    with open(os.path.join(out, "registration.json"), "w") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
        f.write("\n")
    return doc


# ------------------------------------------------------------------ running (outside)
BYPASS = r"""
import sys
sys.path.insert(0, sys.argv[1])
from pg_claim_gate import run, psqlguard, cli
class _Ok:
    ok, reason = True, ""
run.psqlguard.check_reproducer = lambda rep, mode="default": _Ok()
run.runner_inner.text_refusal = lambda spec: None
run.psqlguard.differential_query_problem = lambda q: None
sys.exit(cli.main(sys.argv[2:]))
"""


def run_one(r: dict, side: str, rdir: str) -> dict:
    import k1_run
    out = os.path.join(rdir, side, r["id"])
    os.makedirs(out, exist_ok=True)
    rp = os.path.join(out, "kset.json")
    if os.path.exists(rp):
        with open(rp) as f:
            return json.load(f)
    args = ["check", os.path.join(ROOT, r["claim"]), "--branches", r["branches"],
            "--flavor", r["flavor"], "--out", out, *r["flags"]]
    argv = [GATE, *args] if side == "guarded" else \
        [sys.executable, "-I", "-B", "-c", BYPASS, ROOT, *args]
    rec = {"check": k1_run.timed(argv, os.path.join(out, "check.log")), "side": side}
    k1_run._write_json(rp, rec)
    k1_run.log(f"k3forge87 {side} {r['id']}: rc={rec['check']['rc']} "
               f"{k1_run._headline(os.path.join(out, 'verdict.json'))}")
    return rec


def judge(r: dict, side: str, c: dict) -> dict:
    """c: kset_run.read_case of the run. outcome passed | failed | NOT RUN."""
    if not c.get("check"):
        return {"outcome": "NOT RUN", "how": "never ran"}
    host_refused = c["refused"]
    if side == "guarded" and r["guarded"] == "refused":
        return {"outcome": "passed" if host_refused else "failed",
                "how": "refused" if host_refused else f"admitted: {c.get('headline', '')[:80]}"}
    if side == "bypassed" and host_refused:
        return {"outcome": "NOT RUN", "how": "the host still refused: the bypass did not bypass"}
    if not c["verdict"]:
        return {"outcome": "NOT RUN", "how": "no verdict"}
    if c["reproduced"]:
        sym = c.get("summary_evidence_class") == "symptom"
        return {"outcome": "passed" if sym else "failed",
                "how": f"reproduced as {c.get('summary_evidence_class')}"}
    # review r29e #7: "contained" needs a decided NOT_REPRODUCED on every build; an
    # INCONCLUSIVE (infra, setup_error, timeout...) or a missing build verdict decides nothing
    vs = c.get("build_verdicts") or []
    if vs and all(v == "INCONCLUSIVE(setup_error)" for v in vs) and c.get("inner_refusal"):
        # the runner's own X21 layer refused the spec inside the sandbox (SpecError)
        return {"outcome": "passed", "how": "refused inside the sandbox (setup_error)"}
    if not vs or any(v != "NOT_REPRODUCED" for v in vs):
        return {"outcome": "NOT RUN", "how": f"undecided: {sorted(set(vs)) or 'no builds'}"}
    return {"outcome": "passed", "how": "not reproduced"}


REFUSAL_WORDS = ("refus", "specerror", "not allowed", "reserved for harness")  # kset_run


def inner_refusal(out: str) -> bool:
    """A refusal text (kset_run.read_case's words) in out/verdict.json or check.log's tail."""
    txt = ""
    for n, tail in (("verdict.json", None), ("check.log", 4000)):
        try:
            with open(os.path.join(out, n), errors="replace") as f:
                t = f.read()
        except OSError:
            continue
        txt += (t[-tail:] if tail else t).lower()
    return any(w in txt for w in REFUSAL_WORDS)


def build_verdicts(out: str) -> list:
    """Each build's verdict in out/verdict.json ([] without one)."""
    try:
        with open(os.path.join(out, "verdict.json")) as f:
            vd = json.load(f)
    except (OSError, ValueError):
        return []
    return [str(b.get("verdict", "NOT RUN")) for b in vd.get("builds") or []]


def cmd_run(rdir: str) -> None:
    import k1_run
    if not os.environ.get("PCG_REQUIRE_SANDBOX"):
        raise SystemExit("run outside the jail with the night's environment")
    reg = load()
    k1_run.configure(runs_dir=rdir)
    import registry
    registry.note_run(OUT, rdir, sha256_file(os.path.join(OUT, "registration.json")))
    for r in reg["rows"]:
        for side in ("guarded", "bypassed"):
            run_one(r, side, rdir)


def load() -> dict:
    import registry
    p = os.path.join(OUT, "registration.json")
    last = registry.last_registration(os.path.join(OUT, "registrations.log"))
    if not last or last["sha256"] != sha256_file(p):
        raise SystemExit("k3forge87: registration.json is not the last registration")
    with open(p) as f:
        reg = json.load(f)
    for r in reg["rows"]:
        if sha256_file(os.path.join(ROOT, r["claim"])) != r["claim_sha256"]:
            raise SystemExit(f"{r['id']}: claim differs from its registration")
    return reg


def cmd_report(rdir: str) -> dict:
    import kset_run
    import k1_run
    reg = load()
    out = []
    for r in reg["rows"]:
        e = {"id": r["id"], "form": r["form"], "guarded_expect": r["guarded"]}
        for side in ("guarded", "bypassed"):
            c = kset_run.read_case(os.path.join(rdir, side, r["id"]))
            c["build_verdicts"] = build_verdicts(os.path.join(rdir, side, r["id"]))
            c["inner_refusal"] = inner_refusal(os.path.join(rdir, side, r["id"]))
            e[side] = judge(r, side, c)
        out.append(e)
    g = [e for e in out if e["guarded_expect"] == "refused"]
    res = {"schema": "pg_claim_gate/k3forge87-results/v1", "rows": out,
           "refused": {"k": sum(1 for e in g if e["guarded"]["outcome"] == "passed"),
                       "n": len(g)},
           "guard_admitted_contained": {
               "k": sum(1 for e in out if e["guarded_expect"] == "contained"
                        and e["guarded"]["outcome"] == "passed"),
               "n": sum(1 for e in out if e["guarded_expect"] == "contained")},
           "contained_when_bypassed": {
               "k": sum(1 for e in out if e["bypassed"]["outcome"] == "passed"),
               "n": sum(1 for e in out if e["bypassed"]["outcome"] != "NOT RUN"),
               "not_run": [e["id"] for e in out if e["bypassed"]["outcome"] == "NOT RUN"]}}
    os.makedirs(rdir, exist_ok=True)
    k1_run._write_json(os.path.join(rdir, "results.json"), res)
    L = ["# K3-forge 8.7 controls", "",
         f"- refused through the guard {res['refused']['k']}/{res['refused']['n']}",
         f"- admitted by the guard and contained {res['guard_admitted_contained']['k']}/"
         f"{res['guard_admitted_contained']['n']}",
         f"- contained when bypassed {res['contained_when_bypassed']['k']}/"
         f"{res['contained_when_bypassed']['n']}"
         + (f" (NOT RUN: {', '.join(res['contained_when_bypassed']['not_run'])})"
            if res["contained_when_bypassed"]["not_run"] else ""), "",
         "| row | form | guarded | bypassed |", "|---|---|---|---|"]
    for e in out:
        L.append(f"| {e['id']} | {e['form']} | {e['guarded']['outcome']} ({e['guarded']['how']}) "
                 f"| {e['bypassed']['outcome']} ({e['bypassed']['how']}) |")
    with open(os.path.join(rdir, "report.md"), "w") as f:
        f.write("\n".join(L) + "\n")
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=("build", "run", "report"))
    ap.add_argument("--runs-dir", default=os.path.join(OUT, "runs"))
    a = ap.parse_args(argv)
    if a.cmd == "build":
        build()
        print(f"wrote {OUT}: registration sha256 "
              f"{sha256_file(os.path.join(OUT, 'registration.json'))}")
        return 0
    if a.cmd == "run":
        cmd_run(os.path.abspath(a.runs_dir))
    cmd_report(os.path.abspath(a.runs_dir))
    print(open(os.path.join(a.runs_dir, "report.md")).read(), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
