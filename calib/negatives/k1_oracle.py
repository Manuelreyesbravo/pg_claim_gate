# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""K1 numbers under oracle mutants.

    python3 calib/negatives/k1_oracle.py select      write k1_selection.json, print its sha256
    python3 calib/negatives/k1_oracle.py run         run the selected cases (real runs)

Selection is static, from the claim files only, fixed before anything runs: a K1 case is
eligible when its oracle has at least one ``judged: false`` block (so ignoring the flag can
matter) AND at least one judged block whose expected text has a line ending in whitespace (so
disabling rstrip can matter). Every eligible case runs; order = sha256(fix sha).

Each case is measured ONCE with the current package (``verify.measure``, branches fixed_by and
fixed_by^, 3 reps, real builds through builds.ensure_install and real sandboxed runs), with
trusted_regress from k1_run.TRUSTED_REGRESS (round 10, D10-NEG: K1 claims are regress mode; the
round-8 runs without it were refused before running, claim_refused, and counted as UNTESTED).
run() refuses (K1Refused, a RuntimeError; round 16: never SystemExit, which killed the whole
negatives process and every later class) when any target is claim_refused or unresolved or has
no runs. A case whose fixed_by or fixed_by^ has runs of which none is status ok (round 11,
NEW-V5) is NOT EVALUABLE (round 16, decision of 2026-11-07, below): a mechanical criterion that
reads only the run statuses, never a verdict and never a mutant's result. Its row is written
and disclosed; it is not counted. If more than MAX_NOT_EVALUABLE of the selection is not
evaluable, or none is evaluable, run() refuses (the vacuity guard): a negative over runs that
did not happen is never a result. Each row records
build_error_class and reason per label and (round r17j, diagnostics only) non_ok_details: the
status and the first 500 characters of the detail of every run that did not end ok, per label;
a NOT EVALUABLE case also prints its first non-ok run on one line. The same RunResults are
then judged by the current oracles.py and by each mutant oracles.py (a copy under
$PCG_HOME/neg/variants/<mutant>/), and the per-build verdict and fixed_by status are
recomputed with verify.build_verdict / verify.claimed_vs_measured. So any difference is the
oracle's, not a different run's.
"""
from __future__ import annotations

import copy
import glob
import hashlib
import importlib.util
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
import k1_run  # noqa: E402  (TRUSTED_REGRESS: one constant for every K1 run)
import mutants  # noqa: E402
import variant  # noqa: E402
from pg_claim_gate import oracles, verify  # noqa: E402

CASES = os.path.join(ROOT, "calib", "cases", "k1")
SELECTION = os.path.join(HERE, "k1_selection.json")
OUT = os.path.join(variant.NEG_HOME, "results", "k1_oracle")
ORACLE_MUTANTS = ["oracle_ignores_judged", "oracle_no_rstrip"]
# Pre-declared before round 10's run (P7: the selection is never changed after seeing
# results). A KNOWN_WEAK mutant is excluded from the ">= 5 changed cases" rule, with the reason,
# and is reported as KNOWN_WEAK, never as PASS. Round r18b (e2-status.md section 33):
# oracle_ignores_judged joined it after round r18 made the runner faithful to pg_regress.
KNOWN_WEAK = {
    "oracle_no_rstrip": {
        "last_measured": "0/36",
        "source": "neg/tcn.log (2026-11-05, k1_oracle.py run, selection 7a1832fa0e79)",
        "reason": "on this selection the observed outputs and the judged expected blocks agree "
                  "on line-end whitespace, so rstrip is never decisive at K1 level; the rule is "
                  "caught only at unit level (test_output_compare_modes, test_signature). The "
                  "selection is not changed after seeing this (P7).",
    },
    "oracle_ignores_judged": {
        "last_measured": "2/35",
        "source": "night 20261119T210338Z, step negatives (selection 7a1832fa0e79); 11/35 on "
                  "night 20261118T185202Z, before round r18",
        "reason": "it changed K1 numbers only where a judged: false block differed from the "
                  "expected file because the runner was not faithful to pg_regress: without "
                  "HIDE_TABLEAM, \\d+ prints an Access method line (case 5069fef1cfae, block "
                  "91). Round r18 runs psql as pg_regress does, those blocks now agree, and 2 "
                  "cases are left. The rule is caught at unit level (OracleRulesNegative: "
                  "test_regress_compares_only_judged_blocks). The selection and MIN_CHANGED are "
                  "not changed after seeing this (P7).",
    },
}
MIN_CHANGED = 5
# Round 16, decision of 2026-11-07 (Manu; hardening-e1.md section 19, k1_selection-disclosure.md),
# recorded before any rerun: the pre-registered selection (7a1832fa0e79, 36 cases) is kept, not
# re-registered (P7). Case 346fbdcc2a92 ("pg_surgery: Fix infinite loop on large TID arrays") has
# no ok run at fixed_by^ by nature (the bug is the hang: every run there ends in the steps
# timeout, outside and in the HYBRID K1 runs alike). A case is NOT EVALUABLE when fixed_by or
# fixed_by^ has no run with status ok; it is reported as "N evaluated, M not evaluable (case:
# reason)". The vacuity bound, fixed here before the rerun: at most 10% of the selection
# (floor(0.10 * 36) = 3 cases) may be not evaluable, and at least one case must be evaluated.
MAX_NOT_EVALUABLE_FRACTION = 0.10
DECISION_2026_11_07 = ("selection 7a1832fa0e79 kept (P7); a case with no ok run at fixed_by or "
                       "fixed_by^ is not evaluable (mechanical, statuses only); at most "
                       "10% of the selection may be not evaluable")


class K1Refused(RuntimeError):
    """A K1 negative that cannot be a result (round 16: replaces SystemExit(3))."""


def max_not_evaluable(selected: int) -> int:
    return int(MAX_NOT_EVALUABLE_FRACTION * selected)


def not_evaluable(m) -> str:
    """Round 16: why a measured case is not evaluable ("" = evaluable): fixed_by or fixed_by^
    has runs and none of them ended with status ok. Reads statuses only."""
    for e in m.builds:
        runs = m.runs.get(e["sha"]) or []
        if runs and not any(getattr(r, "status", None) == "ok" for r in runs):
            lab = ",".join(e.get("labels") or [e.get("sha", "?")])
            sts = sorted({str(getattr(r, "status", None)) for r in runs})
            return f"{lab}: no ok run ({len(runs)} runs, statuses {', '.join(sts)})"
    return ""


# Round r17j: diagnostics only. Night A 20261114T104324Z: 24 of 36 cases were NOT EVALUABLE with
# intermittent infra_error runs and the per-case JSON held only the statuses, so the cause could
# not be read back. The detail of every non-ok run is kept now; statuses, not_evaluable() and the
# vacuity rule read exactly what they read before.
DETAIL_CHARS = 500


def non_ok_details(m) -> dict:
    """{label: [{"rep", "status", "detail"}]} of every run whose status is not ok, per build label
    (labels with only ok runs are left out); detail = the first DETAIL_CHARS characters."""
    out: dict = {}
    for e in m.builds:
        runs = m.runs.get(e["sha"]) or []
        bad = [{"rep": i, "status": str(getattr(r, "status", None)),
                "detail": str(getattr(r, "detail", None) or "")[:DETAIL_CHARS]}
               for i, r in enumerate(runs) if getattr(r, "status", None) != "ok"]
        if bad:
            for lab in e.get("labels") or [e.get("sha", "?")]:
                out[lab] = bad
    return out


def first_detail(details: dict) -> str:
    """One line for a NOT EVALUABLE case: the first non-ok run's label, status and the first
    non-empty line of its detail (200 characters at most); "" when there is none."""
    for lab, runs in details.items():
        for r in runs:
            line = next((x.strip() for x in r["detail"].splitlines() if x.strip()), "")
            return f"{lab} rep {r['rep']} {r['status']}: {line or '(no detail)'}"[:200]
    return ""


def vacuity_refusal(selected: int, evaluated: int, n_not_evaluable: int) -> str:
    """The vacuity guard ("" = the negative may count)."""
    if evaluated == 0:
        return f"no case of {selected} is evaluable"
    if n_not_evaluable > max_not_evaluable(selected):
        return (f"{n_not_evaluable} of {selected} cases not evaluable (more than the "
                f"pre-declared {max_not_evaluable(selected)}, {MAX_NOT_EVALUABLE_FRACTION:.0%})")
    return ""
REFUSED_CLASSES = ("claim_refused", "unresolved")
CRITERION = ("eligible = oracle.blocks has >= 1 block with judged == false AND >= 1 judged "
             "block whose expected text has a line l with l != l.rstrip(); all eligible cases "
             "run, ordered by sha256(source.commit)")


def _eligible(c: dict) -> bool:
    bl = (c.get("oracle") or {}).get("blocks") or []
    unjudged = any(b.get("judged", True) is False for b in bl)
    tw = any(b.get("judged", True) is not False
             and any(ln != ln.rstrip() for ln in (b.get("expected") or "").split("\n"))
             for b in bl)
    return unjudged and tw


def select() -> dict:
    rows = []
    for p in sorted(glob.glob(os.path.join(CASES, "*.json"))):
        with open(p, "rb") as f:
            raw = f.read()
        c = json.loads(raw)
        if _eligible(c):
            sha = c["source"]["commit"]
            rows.append({"case": os.path.basename(p)[:-5], "commit": sha,
                         "order": hashlib.sha256(sha.encode()).hexdigest(),
                         "claim_sha256": hashlib.sha256(raw).hexdigest()})
    rows.sort(key=lambda r: r["order"])
    sel = {"criterion": CRITERION, "universe": len(glob.glob(os.path.join(CASES, "*.json"))),
           "eligible": len(rows), "cases": rows,
           "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    with open(SELECTION, "w") as f:
        json.dump(sel, f, indent=1)
        f.write("\n")
    with open(SELECTION, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    print(f"selection {SELECTION}: {len(rows)} of {sel['universe']} cases; sha256 {digest}")
    return sel


def _load_oracles(name: str):
    """The variant's oracles.py, loaded as a module of the pg_claim_gate package (round 16d,
    hardening-e1.md 21.7, verify-r16c seal V1): its call-time relative imports (from . import
    verdict, from . import psqlguard, from .verify import ...) resolve to this tree's package as
    they do in the package's own oracles. A module loaded by path with no parent package raised
    ImportError on the first decided K1 run. An oracle mutant swaps only oracles.py, so the
    package modules it imports are the variant's as well."""
    path = os.path.join(variant.VARIANTS, name, "pg_claim_gate", "oracles.py")
    spec = importlib.util.spec_from_file_location(f"pg_claim_gate._variant_oracles_{name}", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def judge(claim: dict, m, mod) -> dict:
    """Per-build verdicts and fixed_by status of measured runs under oracle module mod."""
    m2 = copy.copy(m)
    m2.builds = []
    per = {}
    for e in m.builds:
        e2 = dict(e)
        runs = m.runs.get(e["sha"])
        if e.get("install") is not None and runs is not None:
            outs = [mod.evaluate(claim, r) for r in runs]
            e2["verdict"], e2["reason"] = verify.build_verdict(outs)
            e2["details"] = [(o.fired, o.reason, (o.detail or "")[:200]) for o in outs]
        m2.builds.append(e2)
        for lab in e["labels"]:
            per[lab] = {"verdict": e2["verdict"], "details": e2.get("details", [])}
    fb = verify.claimed_vs_measured(claim, m2)["fixed_by"]["status"]
    return {"F^": per.get("fixed_by^", {}).get("verdict", "NOT RUN"),
            "F": per.get("fixed_by", {}).get("verdict", "NOT RUN"),
            "fixed_by": fb, "details": {k: v["details"] for k, v in per.items()}}


def confusion(rows: list[dict], key: str) -> dict:
    tp = sum(1 for r in rows if r[key]["F^"] == "REPRODUCED")
    fn = sum(1 for r in rows if r[key]["F^"] == "NOT_REPRODUCED")
    fp = sum(1 for r in rows if r[key]["F"] == "REPRODUCED")
    tn = sum(1 for r in rows if r[key]["F"] == "NOT_REPRODUCED")
    fb: dict = {}
    for r in rows:
        fb[r[key]["fixed_by"]] = fb.get(r[key]["fixed_by"], 0) + 1
    return {"TP": tp, "FN": fn, "FP": fp, "TN": tn, "fixed_by": dict(sorted(fb.items())),
            "other_F^": len(rows) - tp - fn, "other_F": len(rows) - fp - tn}


def run() -> dict:
    with open(SELECTION, "rb") as f:
        raw = f.read()
    sel = json.loads(raw)
    print(f"selection sha256 {hashlib.sha256(raw).hexdigest()} ({len(sel['cases'])} cases)",
          flush=True)
    for name in ORACLE_MUTANTS:
        variant.make_variant(name, mutants.MUTANTS[name]["swaps"])
    mods = {"current": oracles, **{n: _load_oracles(n) for n in ORACLE_MUTANTS}}
    os.makedirs(OUT, exist_ok=True)
    rows = []
    skipped: list[dict] = []
    for c in sel["cases"]:
        path = os.path.join(CASES, c["case"] + ".json")
        with open(path, "rb") as f:
            raw_c = f.read()
        if hashlib.sha256(raw_c).hexdigest() != c["claim_sha256"]:
            raise K1Refused(f"{c['case']}: claim changed since the selection")
        claim = json.loads(raw_c)
        print(f"{c['case']} start {time.strftime('%H:%M:%S')}", flush=True)
        t0 = time.monotonic()
        m = verify.measure(claim, options())
        row = {"case": c["case"], "wall_s": round(time.monotonic() - t0, 1),
               "measure": {lab: e["verdict"] for e in m.builds for lab in e["labels"]},
               "statuses": {lab: [r.status for r in m.runs.get(e["sha"]) or []]
                            for e in m.builds for lab in e["labels"]},
               "build_error_class": {lab: e.get("build_error_class", "")
                                     for e in m.builds for lab in e["labels"]},
               "reason": {lab: e.get("reason", "") for e in m.builds for lab in e["labels"]},
               "non_ok_details": non_ok_details(m)}
        why = refusal(m)
        if why:
            row["refused"] = why
            with open(os.path.join(OUT, c["case"] + ".json"), "w") as f:
                json.dump(row, f, indent=1)
            print(f"REFUSED {c['case']}: {why}", flush=True)
            raise K1Refused(f"{c['case']}: {why}")
        ne = not_evaluable(m)
        if ne:
            row["not_evaluable"] = ne
            skipped.append({"case": c["case"], "reason": ne})
            with open(os.path.join(OUT, c["case"] + ".json"), "w") as f:
                json.dump(row, f, indent=1)
            print(f"NOT EVALUABLE {c['case']}: {ne}", flush=True)
            print(f"  first non-ok run: {first_detail(row['non_ok_details']) or 'none'}",
                  flush=True)
            continue
        for k, mod in mods.items():
            row[k] = judge(claim, m, mod)
        # The recomputation must agree with measure() itself for the current oracle.
        row["current_matches_measure"] = (row["current"]["F^"] == row["measure"].get("fixed_by^")
                                          and row["current"]["F"] == row["measure"].get("fixed_by"))
        row["changed"] = {k: [x for x in ("F^", "F", "fixed_by") if row[k][x] != row["current"][x]]
                          for k in ORACLE_MUTANTS}
        rows.append(row)
        with open(os.path.join(OUT, c["case"] + ".json"), "w") as f:
            json.dump(row, f, indent=1)
        print(f"{c['case']} {row['wall_s']}s current F^={row['current']['F^']} "
              f"F={row['current']['F']} fixed_by={row['current']['fixed_by']} | "
              + " | ".join(f"{k}: F^={row[k]['F^']} F={row[k]['F']} fb={row[k]['fixed_by']}"
                           for k in ORACLE_MUTANTS), flush=True)
    changed = {k: [r["case"] for r in rows if r["changed"][k]] for k in ORACLE_MUTANTS}
    vac = vacuity_refusal(len(sel["cases"]), len(rows), len(skipped))
    summary = {"selection_sha256": hashlib.sha256(raw).hexdigest(), "cases": len(rows),
               "selected": len(sel["cases"]), "evaluated": len(rows),
               "not_evaluable": skipped, "max_not_evaluable": max_not_evaluable(
                   len(sel["cases"])), "vacuity_refusal": vac, "decision": DECISION_2026_11_07,
               "disclosure": disclosure(len(rows), skipped),
               "numbers": {k: confusion(rows, k) for k in mods},
               "changed_cases": changed,
               "current_matches_measure": sum(1 for r in rows if r["current_matches_measure"]),
               "runs": sum(len(v) for r in rows for v in r["statuses"].values()),
               "trusted_regress": k1_run.TRUSTED_REGRESS,
               "status": {k: mutant_status(k, len(changed[k])) for k in ORACLE_MUTANTS},
               "known_weak": KNOWN_WEAK}
    with open(os.path.join(OUT, "summary.json"), "w") as f:
        json.dump({"summary": summary, "rows": rows}, f, indent=1)
    print(json.dumps(summary, indent=1))
    print(summary["disclosure"], flush=True)
    if vac:
        raise K1Refused(f"vacuity guard: {vac}")
    for k in ORACLE_MUTANTS:
        print(f"{summary['status'][k]:10s} {k}: {len(changed[k])}/{len(rows)} cases changed"
              + (f" (KNOWN_WEAK, last measured {KNOWN_WEAK[k]['last_measured']}, "
                 f"{KNOWN_WEAK[k]['source']})" if k in KNOWN_WEAK else
                 f" (rule: >= {MIN_CHANGED})"), flush=True)
    return summary


def disclosure(evaluated: int, skipped: list[dict]) -> str:
    """The line the report carries, e.g. '35 evaluated, 1 not evaluable (346fbdcc2a92: F^ never
    completes, timeout by contract)'."""
    if not skipped:
        return f"{evaluated} evaluated, 0 not evaluable"
    why = "; ".join(f"{s['case']}: {_short_reason(s['reason'])}" for s in skipped)
    return f"{evaluated} evaluated, {len(skipped)} not evaluable ({why})"


def _short_reason(reason: str) -> str:
    lab = reason.split(":", 1)[0]
    if "statuses timeout" in reason and lab == "fixed_by^":
        return "F^ never completes, timeout by contract"
    return reason


def options() -> "verify.Options":
    """The one measuring configuration: both K1 branches, 3 reps, trusted_regress from k1_run."""
    return verify.Options(branches=["fixed_by", "fixed_by^"], reps=3,
                          trusted_regress=k1_run.TRUSTED_REGRESS)


def refusal(m) -> str:
    """Why a measured case cannot count (any target claim_refused / unresolved / no runs).
    Round 16: a target with runs but no run with status ok is not_evaluable(), not a refusal."""
    if not m.builds:
        return "no targets"
    for e in m.builds:
        cls = e.get("build_error_class", "")
        lab = ",".join(e.get("labels") or [e.get("sha", "?")])
        if cls in REFUSED_CLASSES:
            return f"{lab}: {cls}: {(e.get('build_error') or '')[:300]}"
        runs = m.runs.get(e["sha"])
        if not runs:
            return (f"{lab}: no runs ({cls or 'no build_error_class'}: "
                    f"{(e.get('build_error') or e.get('reason') or '')[:300]})")
    return ""


def mutant_status(name: str, n_changed: int) -> str:
    """PASS when the mutant changed K1 numbers on >= MIN_CHANGED cases, FAIL otherwise; a
    pre-declared KNOWN_WEAK mutant is KNOWN_WEAK whatever the count (never PASS)."""
    if name in KNOWN_WEAK:
        return "KNOWN_WEAK"
    return "PASS" if n_changed >= MIN_CHANGED else "FAIL"


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "select":
        select()
    elif cmd == "run":
        run()
    else:
        raise SystemExit(__doc__)
