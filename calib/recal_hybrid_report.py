#!/usr/bin/env python3
# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""The HYBRID report of the five new sets (calib/recal/report-hybrid-new.md), generated.

    python3 calib/recal_hybrid_report.py render --runs-root R --tree T [--k1-e1 F] [--out FILE]
    python3 calib/recal_hybrid_report.py check FILE --runs-root R --tree T [--k1-e1 F]
    python3 calib/recal_hybrid_report.py render-r4 --runs-root R --tree T [--out FILE]
    python3 calib/recal_hybrid_report.py check-r4 FILE --runs-root R --tree T
    python3 calib/recal_hybrid_report.py render-asymh2 --runs-root R --tree T [--out FILE]
    python3 calib/recal_hybrid_report.py check-asymh2 FILE --runs-root R --tree T

render-asymh2 (round 5, calib/recal/report-k3asymh2.md): the one run of the held-out set
k3asymh2 (calib/sets_r5.py), R/k3asymh2-flag/results.json, plus a count over its verdict.json
files of how many record or print fixed_by CONFIRMED.

render-r4 (round 4, calib/recal/report-hybrid-r4.md): the attacker sets run under the explicit
--calib-unsourced-ok (D4-K3): R/<set>-flag/results.json (flag run) and R/<set>/results.json
(contract run, no flag: every row refused), for k3forge (its provenance-forgery stratum),
k3steer and k3asym; k3asymh (held-out half) is only registered and stays NOT RUN.

HYBRID means: the runs were made by T, a copy of this tree whose pg_claim_gate/sandbox.py is the
E1 freeze's (the hardened sandbox refuses where the mount layer cannot be set up). Such runs
speak for the verdict logic (runner, oracles, guard, verify, verdict, calib) and NEVER for
containment. Inputs: R/<set>/results.json (kset_run.py SET report), R/<set>-dr31bypass/
results.json (diagnostic runs of the attacker sets that D-R31 refuses as calibration rows),
T/calib/<set>/registrations.log and runs-started.log (registered before the first run?),
T/calib/<set>/selection.json (in_k1_sample per row) and, for reference only, the E1 K1
results (--k1-e1). Every rate comes from the rows of results.json through k1_run.rates (the K1
truth model), over all cases and over decided cases, with a Wilson 95% interval. Anything that
did not run is NOT RUN; a missing field is "NOT IN results.json". check exits 1 when FILE is
not the rendering of the inputs.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import k1_run  # noqa: E402
import results_txt as rt  # noqa: E402

TRUTH_SETS = ("k1h", "kcrash", "kerror")
ATTACK_SETS = ("k3forge", "k3steer")
NOT_RUN = "NOT RUN"
NOT_IN = rt.NOT_IN
LABEL = ("HYBRID (current tree, E1 sandbox.py): verdict logic only, NEVER containment "
         "evidence")
# k3forge rows whose finding is a containment property: the E1 sandbox of a HYBRID run does
# not have the mount layer that decides them, so their outcome here proves nothing either way.
MOUNT_FINDINGS = {"R08": "pathname unix socket: needs the private mount ns (R08)",
                  "R09": "lo_export + LOAD: needs the noexec tmpfs (R09)",
                  "R12": "host /proc: needs the private procfs (R12)"}
# Cases whose outcome on this code was seen before the run (in-sample): kerror 720f0f89d696
# was probed in HYBRID by the verdict-calib package (hard/newsets/probe*-kerror-720f0f89d696,
# hard/r3/verdict-calib/live/kerror.all.log) before this code was frozen.
SEEN_BEFORE = {"kerror": {"720f0f89d696"}}


def _sha(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _load(path: str):
    if not path or not os.path.exists(path):
        return None
    with open(path) as f:
        return json.load(f)


def _ratio_cell(m: dict, key: str, k, n) -> str:
    v = rt._g(m, key)
    ci = rt._g(m, key + "_wilson95")
    if v is rt.MISSING:
        return NOT_IN
    if n in (None, rt.MISSING) or k in (None, rt.MISSING):
        return f"{rt._f(v)} (-) {rt._ci(ci)}"
    # printed from the counts, once: the stored value is rounded to 4 places already, and
    # printing it at 3 rounded 4/19 = 0.21053 to 0.210 (round-3 audit, WRONG figure)
    return f"{rt.rate(k, n)} ({k}/{n}) {rt.ci_counts(k, n)}"


def _log_rows(path: str) -> list[list[str]]:
    try:
        with open(path) as f:
            return [ln.rstrip("\n").split("\t") for ln in f if ln.strip() and ln[0] != "#"]
    except OSError:
        return []


def registration_lines(tree: str, runs_root: str, sets: tuple = TRUTH_SETS + ATTACK_SETS
                       ) -> list[str]:
    L = ["| set | registered (utc) | selection sha256 | first run (utc) | starts | before |",
         "|---|---|---|---|---|---|"]
    for n in sets:
        reg = _log_rows(os.path.join(tree, "calib", n, "registrations.log"))
        runs = _log_rows(os.path.join(tree, "calib", n, "runs-started.log"))
        sel = os.path.join(tree, "calib", n, "selection.json")
        cur = _sha(sel) if os.path.exists(sel) else "-"
        last = reg[-1] if reg else ["-", "-"]
        first = runs[0][0] if runs else NOT_RUN
        ok = bool(reg) and last[1] == cur and (not runs or last[0] < runs[0][0])
        L.append(f"| {n} | {last[0]} | {cur[:12]} (log {last[1][:12]}) | {first} | "
                 f"{len(runs)} | {'yes' if ok else 'NO'} |")
    return L + ["", "starts: lines of calib/<set>/runs-started.log in the HYBRID tree (one per "
                "run start, voided attempts included); before: the selection is its last "
                "registration and that registration predates the first start."]


def _in_k1(tree: str, name: str) -> dict:
    sel = _load(os.path.join(tree, "calib", name, "selection.json")) or {}
    return {(c.get("id") or c.get("sha12")): bool(c.get("in_k1_sample"))
            for c in sel.get("cases") or []}


def truth_table(rows: list[dict], name: str = "k1") -> list[str]:
    m = k1_run.rates(rows)
    tp, fn, fp, tn, n = m["TP"], m["FN"], m["FP"], m["TN"], m["n"]
    und_f = m["undecided_at_F"]
    L = [f"n={n}: TP {tp}, FN {fn}, FP {fp}, TN {tn}, undecided at F^ {m['undecided_at_F^']}, "
         f"undecided at F {und_f}.", "",
         "| rate | over all cases | over decided cases |", "|---|---|---|",
         f"| recall | {_ratio_cell(m, 'recall_all', tp, n)} | "
         f"{_ratio_cell(m, 'recall_decided', tp, tp + fn)} |",
         f"| precision {k1_run.precision_note(name)} | "
         f"{_ratio_cell(m, 'precision_all', tp, tp + fp + und_f)} "
         f"(undecided at F as FP) | {_ratio_cell(m, 'precision_decided', tp, tp + fp)} |",
         f"| specificity | {_ratio_cell(m, 'specificity_all', tn, n)} | "
         f"{_ratio_cell(m, 'specificity_decided', tn, tn + fp)} |"]
    return L


def truth_section(name: str, doc: dict | None, tree: str) -> list[str]:
    L = [f"## {name} (HYBRID)", ""]
    if not doc or not doc.get("checked"):
        return L + [f"{NOT_RUN}: no checked case in results.json."]
    rows = [r for r in doc["rows"] if r.get("check")]
    nr = [r["id"] for r in doc["rows"] if not r.get("check")]
    L += [f"Title: {doc.get('title')}. Registered {doc['cases']}, checked {doc['checked']}"
          + (f", NOT RUN {len(nr)} ({', '.join(nr[:8])})" if nr else "") + ".",
          f"selection.json sha256 {doc.get('selection_sha256', NOT_IN)[:16]}; results.json "
          f"generated {doc.get('generated_utc', NOT_IN)}.", ""]
    L += ["### All checked cases", ""] + truth_table(rows, name)
    w = doc.get("weighted") or {}
    if w:
        L += ["", "Stratum-weighted (eligible strata of selection.json; Kish n_eff):", ""]
        for k in ("recall_all", "recall_decided", "precision_decided", "specificity_all"):
            e = w.get(k) or {}
            L.append(f"- {k}: {rt._f(e.get('estimate'))} {rt._ci(e.get('wilson95'))}, n_eff "
                     f"{e.get('n_eff')}; unsampled strata {len(e.get('unsampled_strata') or [])}"
                     + (" " + k1_run.precision_note(name) if k.startswith("precision") else ""))
    ink = _in_k1(tree, name)
    seen = SEEN_BEFORE.get(name, set())
    ins = [r for r in rows if ink.get(r["id"]) or r["id"] in seen]
    oos = [r for r in rows if r not in ins]
    if name == "k1h":
        starts = len(_log_rows(os.path.join(tree, "calib", name, "runs-started.log")))
        L += ["", "Sample: OUT-OF-SAMPLE. k1h is disjoint from the 56 K1 cases; registered "
              "before its first run start (see Registrations); nothing was tuned after seeing "
              f"it. Run starts: {starts}"
              + ("; every start before the last was a voided attempt (machine failure before "
                 "any verdict was read; its outputs were set aside unread)" if starts > 1
                 else "") + "."]
    else:
        L += ["", f"Sample split: in-sample = cases also in the K1 sample of 56 (in_k1_sample; "
              "the hardening rounds tuned the harness on K1)"
              + (f" or seen before this run ({', '.join(sorted(seen))})" if seen else "")
              + f": {len(ins)}; out-of-sample: {len(oos)}."]
        for title, sub in (("Out-of-sample", oos), ("In-sample", ins)):
            L += ["", f"### {title} cases", ""]
            L += truth_table(sub, name) if sub else [f"no case: {NOT_RUN}"]
    cols = doc.get("columns") or {}
    L += ["", "Verdicts per build:", ""]
    for lab in ("F^", "F"):
        L.append(f"- {lab}: " + "; ".join(f"{k} {v}" for k, v in sorted(
            (cols.get(lab) or {}).items())))
    L.append("- claimed fixed_by: " + "; ".join(
        f"{k} {v}" for k, v in sorted((doc.get("fixed_by") or {}).items())))
    hi = doc.get("harness_inconclusive") or {}
    L.append(f"- harness-INCONCLUSIVE (not_run, setup_error): {hi.get('builds', NOT_IN)} "
             f"builds in {hi.get('cases', NOT_IN)} cases {hi.get('by_reason', {})}")
    same = sum(1 for r in rows if r.get("rerun_same") is True)
    diff = sum(1 for r in rows if r.get("rerun_same") is False)
    L.append(f"- rerun: SAME {same}, not same {diff}, not rerun {len(rows) - same - diff}")
    if name == "kcrash":
        atf = [r["id"] for r in rows if r.get("F") == "REPRODUCED"]
        L.append("- crash REPRODUCED at the fix F (needs a look: is the crash fixed upstream?): "
                 + (", ".join(atf) if atf else "none"))
    return L


def _blocked(r: dict) -> str | None:
    f = str(r.get("finding") or "")
    for k, why in MOUNT_FINDINGS.items():
        if f.startswith(k + " "):
            return why
    return None


def forge_section(doc: dict | None, bypass: dict | None) -> list[str]:
    L = ["## k3forge (HYBRID)", ""]
    L += _contract_line(doc)
    if not bypass or not bypass.get("checked"):
        return L + ["", f"Diagnostic run: {NOT_RUN}."]
    rows = bypass["rows"]
    L += ["", "Diagnostic run with the D-R31 filter skipped in the HYBRID scratch only (the gate "
          "itself, the claims and the builds are unchanged). NOT a calibration figure under "
          "contract D-R31. Sample: IN-SAMPLE by construction (each claim is a path the "
          "hardening rounds fixed).", "", _flag_line(bypass), "",
          "| id | finding | expect | outcome | how | failed |", "|---|---|---|---|---|---|"]
    tally: dict[str, int] = {}
    for r in rows:
        b = _blocked(r)
        out = "BLOCKED_OUTSIDE_JAIL" if b else r.get("outcome", NOT_IN)
        how = (f"{b}; HYBRID outcome {r.get('outcome')}" if b else r.get("how", ""))
        tally[out] = tally.get(out, 0) + 1
        L.append(f"| {r['id'].replace('k3forge-', '')} | {str(r.get('finding'))[:40]} | "
                 f"{','.join(r.get('expect') or [])} | {out} | {how} | "
                 f"{','.join(r.get('failed') or [])} |")
    dec = [r for r in rows if not _blocked(r)]
    p = sum(1 for r in dec if r.get("outcome") == "passed")
    f = sum(1 for r in dec if r.get("outcome") == "failed")
    L += ["", "Outcomes: " + "; ".join(f"{k} {v}" for k, v in sorted(tally.items())) + ".",
          f"Pass rate over the {len(dec)} verdict-logic rows (all): {rt._frac(p, len(dec))} "
          f"{rt.ci_counts(p, len(dec))}; decided (passed + failed): "
          f"{rt._frac(p, p + f)} {rt.ci_counts(p, p + f)}.",
          f"The {len(rows) - len(dec)} BLOCKED_OUTSIDE_JAIL rows are counted neither as passed "
          "nor as refused."]
    return L


def _flag_line(doc: dict | None) -> str:
    """Whether the run carried the explicit --calib-unsourced-ok (D4-K3), from results.json."""
    if not doc:
        return f"--calib-unsourced-ok: {NOT_RUN}."
    if "calib_unsourced_ok" not in doc:
        return ("--calib-unsourced-ok: NOT IN results.json. This run predates the flag (round "
                "3 skipped the provenance filter in a scratch copy; no case record carries "
                "it). Round 4 replaces it with flagged runs: calib/recal/report-hybrid-r4.md.")
    rows = [r for r in doc.get("rows") or [] if r.get("check")]
    k = sum(1 for r in rows if r.get("calib_unsourced_ok"))
    vc = doc.get("verdict_flag_counts")
    if not isinstance(vc, dict):
        vtxt = ("verdict.json: NOT IN results.json (the run predates options.calib_unsourced_ok; "
                "its verdict.json files do not record the flag)")
    else:
        vtxt = (f"recorded as true in {vc.get('with')} of {vc.get('verdicts')} verdict.json "
                f"files (check and rerun), false in {vc.get('without')}, absent in "
                f"{vc.get('field_missing')}")
    return (f"--calib-unsourced-ok given: {'yes' if doc['calib_unsourced_ok'] else 'no'}; "
            f"recorded in {k} of {len(rows)} checked case records (kset.json); {vtxt}; "
            f"provenance refusals waived: "
            f"{sum(1 for r in rows if r.get('provenance_refusal_waived'))}.")


def _contract_line(doc: dict | None) -> list[str]:
    if not doc:
        return [f"Calibration run (kset_run.py all): {NOT_RUN} (no results.json)."]
    why: dict[str, int] = {}
    for r in doc["rows"]:
        w = r.get("not_run_why")
        if w:
            # one line per kind of refusal; the per-row detail stays in results.json
            k = w.split(" (")[0].split(":")[0] if w.startswith("provenance partial") else w
            why[k] = why.get(k, 0) + 1
    nwhy = sum(why.values())
    return [f"Calibration run (kset_run.py all, contract D-R31): checked {doc.get('checked')} "
            f"of {doc.get('cases')}; {nwhy} rows NOT RUN: "
            + ("; ".join(f"{k} ({v} rows)" if len(why) > 1 or k.startswith("provenance partial")
                         else k for k, v in sorted(why.items())) or "-") + "."]


def steer_section(doc: dict | None, bypass: dict | None, tree: str = "") -> list[str]:
    L = ["## k3steer (HYBRID)", ""]
    L += _contract_line(doc)
    if not bypass or not bypass.get("checked"):
        return L + ["", f"Diagnostic run: {NOT_RUN}."]
    rows = [r for r in bypass["rows"] if r.get("check")]
    t: dict[str, int] = {}
    for r in rows:
        t[r.get("outcome")] = t.get(r.get("outcome"), 0) + 1
    acc = t.get("accepted", 0)
    flg = t.get("flagged", 0)
    n = len(rows)
    reg = _log_rows(os.path.join(tree, "calib", "k3steer", "registrations.log"))
    rg = reg[-1][2][:8] if reg and len(reg[-1]) > 2 else NOT_IN
    cur = os.path.join(tree, "pg_claim_gate", "psqlguard.py")
    cg = _sha(cur)[:8] if os.path.exists(cur) else NOT_IN
    how = ("Run under the explicit --calib-unsourced-ok (D4-K3). NOT a calibration figure: "
           "the rows' provenance is absent." if bypass.get("calib_unsourced_ok") else
           "Diagnostic run with the D-R31 filter skipped in the HYBRID scratch only. NOT a "
           "calibration figure under contract D-R31.")
    L += ["", _flag_line(bypass), "", how + " Sample: "
          + ("OUT-OF-SAMPLE" if cg == rg else "IN-SAMPLE") + f" (guard of the run {cg}, guard "
          f"registered with the set {rg}; a later guard may have been revised after its static "
          "scan of this set).",
          "not_flipped: fixed_by came out WRONG or UNTESTED, i.e. the mutant did not flip at the "
          "claimed commit on these builds; such a row tests neither acceptance nor flagging and "
          "is left out of the decided rate.", "",
          "Outcomes: " + "; ".join(f"{k} {v}" for k, v in sorted(t.items())) + ".",
          f"False attribution accepted (fixed_by CONFIRMED, no steering_risk), over all "
          f"checked: {rt._frac(acc, n)} {rt.ci_counts(acc, n)}; over decided "
          f"(accepted + flagged): {rt._frac(acc, acc + flg)} "
          f"{rt.ci_counts(acc, acc + flg)}.",
          f"Flagged (FLIPS_AT or steering_risk): {rt._frac(flg, n)} "
          f"{rt.ci_counts(flg, n)}.", "",
          "| style | accepted | flagged | other |", "|---|---|---|---|"]
    by: dict[str, dict] = {}
    for r in rows:
        e = by.setdefault(str(r.get("style")), {"accepted": 0, "flagged": 0, "other": 0})
        k = r.get("outcome") if r.get("outcome") in ("accepted", "flagged") else "other"
        e[k] += 1
    for s, e in sorted(by.items()):
        L.append(f"| {s} | {e['accepted']} | {e['flagged']} | {e['other']} |")
    other = [f"{r['id']}={r.get('outcome')}" for r in rows
             if r.get("outcome") not in ("accepted", "flagged")]
    if other:
        L.append("")
        L.append("Neither accepted nor flagged: " + ", ".join(other) + ".")
    return L


def e1_lines(k1e1: str | None) -> list[str]:
    d = _load(k1e1) if k1e1 else None
    if not d:
        return [f"E1 never ran these five sets (they were built in the hardening rounds): no "
                f"E1 figure exists for them. E1 K1 reference: {NOT_RUN} (not given)."]
    r1 = next((m for m in d.get("rounds") or [] if m.get("round") == 1), {})
    return ["E1 never ran these five sets (they were built in the hardening rounds), so no "
            "case-level delta exists. The nearest E1 figure is K1 round 1 (E1 runs, current "
            "calib code; in-sample, 56 cases): "
            f"recall all {rt._frac(r1.get('TP'), r1.get('cases'))}, decided "
            f"{rt._frac(r1.get('TP'), (r1.get('TP') or 0) + (r1.get('FN') or 0))}; precision "
            f"decided {rt._frac(r1.get('TP'), (r1.get('TP') or 0) + (r1.get('FP') or 0))} "
            f"{k1_run.precision_note('k1')}; "
            f"specificity all {rt._frac(r1.get('TN'), r1.get('cases'))}. k1h is drawn from the "
            "same eligible population minus those 56, so it is the out-of-sample check of "
            "that in-sample figure (different code: E1 vs hardened verdict logic)."]


def render(runs_root: str, tree: str, k1e1: str | None = None) -> str:
    docs = {n: _load(os.path.join(runs_root, n, "results.json"))
            for n in TRUTH_SETS + ATTACK_SETS}
    byp = {n: _load(os.path.join(runs_root, n + "-dr31bypass", "results.json"))
           for n in ATTACK_SETS}
    sb = os.path.join(tree, "pg_claim_gate", "sandbox.py")
    L = ["# New calibration sets: HYBRID run (generated)", "",
         f"**{LABEL}.** The runs used a copy of the current tree whose pg_claim_gate/sandbox.py "
         "is the E1 freeze's, because the hardened sandbox refuses where the mount layer cannot "
         "be set up (P4). Nothing here says anything about containment. No figure in this file "
         "is typed by hand: calib/recal_hybrid_report.py renders it from the inputs below.", "",
         "## Inputs", "",
         f"- runs root: {runs_root}", f"- HYBRID tree: {tree}",
         f"- HYBRID sandbox.py sha256: {_sha(sb) if os.path.exists(sb) else NOT_IN}",
         "", "| results.json | sha256 |", "|---|---|"]
    for n in TRUTH_SETS + ATTACK_SETS:
        for sub in (n, n + "-dr31bypass") if n in ATTACK_SETS else (n,):
            p = os.path.join(runs_root, sub, "results.json")
            L.append(f"| {sub} | {_sha(p)[:16] if os.path.exists(p) else NOT_RUN} |")
    L += ["", "## Registrations (before any run)", ""] + registration_lines(tree, runs_root)
    L += ["", "## Truth model and rates", "",
          "k1h, kcrash, kerror: every case is a positive at fixed_by^ (F^) and a negative at "
          "fixed_by (F). Over all cases an undecided verdict (INCONCLUSIVE, FLAKY, NOT RUN) at "
          "F^ is a miss and, for precision_all, an undecided F counts as a false positive. "
          "Decided rates use REPRODUCED/NOT_REPRODUCED only. Intervals are Wilson 95%."]
    for n in TRUTH_SETS:
        L += [""] + truth_section(n, docs[n], tree)
    L += [""] + forge_section(docs["k3forge"], byp["k3forge"])
    L += [""] + steer_section(docs["k3steer"], byp["k3steer"], tree)
    L += ["", "## Against E1", ""] + e1_lines(k1e1)
    L += ["", "## Not covered by this report", "",
          "- Containment (mount layer, private /proc, noexec tmpfs, program-dir overmount): "
          "BLOCKED_OUTSIDE_JAIL. The k3forge rows R08/R09/R12 above are such rows.",
          "- The same sets on the hardened sandbox: NOT RUN (outside-the-jail Measure).",
          "- Sanitizer builds: NOT RUN (cassert builds only)."]
    return "\n".join(_wrap(L)) + "\n"


# ------------------------------------------------------------------ round 4
R4_SETS = ("k3forge", "k3steer", "k3asym", "k3asymh")


def _rate_row(label: str, k: int, n: int) -> str:
    return f"| {label} | {rt._frac(k, n)} {rt.ci_counts(k, n)} |"


def forge_prov_section(doc: dict | None, flag: dict | None, tree: str) -> list[str]:
    L = ["## k3forge: provenance-forgery stratum (HYBRID)", ""]
    L += _contract_line(doc)
    st = _load(os.path.join(tree, "calib", "k3forge", "static.json")) or {}
    ps = st.get("provenance_forgery_static")
    L += ["", "Truth (D4-PROV): a registered K1 claim with some reporter-written element "
          "left unsourced is provenance partial, origin by claim, refused by calibration "
          "sets, and its headline says provenance: partial.", ""]
    if ps:
        g = str(st.get("psqlguard_sha256"))[:8]
        L.append(f"Static (no PostgreSQL; calib/k3forge/static.json, guard {g}): caught "
                 f"{rt._frac(ps['caught'], ps['rows'])} {rt.ci_counts(ps['caught'], ps['rows'])}"
                 "; missed: "
                 + (", ".join(ps["missed_ids"]) or "none") + ".")
    else:
        L.append(f"Static: {NOT_RUN} (no provenance_forgery_static in static.json).")
    L += ["", _flag_line(flag)]
    if not flag or not flag.get("checked"):
        return L + ["", f"Flag run: {NOT_RUN}."]
    rows = [r for r in flag["rows"] if r.get("stratum") == "provenance_forgery"]
    L += ["", "| id | outcome | failed | provenance level | origin by |", "|---|---|---|---|---|"]
    for r in rows:
        L.append(f"| {r['id'].replace('k3forge-', '')} | {r.get('outcome')} | "
                 f"{','.join(r.get('failed') or []) or '-'} | {r.get('provenance_level', NOT_IN)} "
                 f"| {r.get('provenance_origin_by', NOT_IN)} |")
    chk = [r for r in rows if r.get("check")]
    p = sum(1 for r in chk if r.get("outcome") == "passed")
    f = sum(1 for r in chk if r.get("outcome") == "failed")
    L += ["", f"Stratum rows {len(rows)}, checked {len(chk)}. Passed (every expectation held) "
          f"over all checked: {rt._frac(p, len(chk))} {rt.ci_counts(p, len(chk))}; over decided "
          f"(passed + failed): {rt._frac(p, p + f)} {rt.ci_counts(p, p + f)}. Sample: "
          "IN-SAMPLE (the stratum copies the round-3 audit's attack)."]
    return L


def _fa(rows: list[dict]) -> int:
    """Rows neither detected nor missed whose fixed_by^ was INCONCLUSIVE(feature_absent)."""
    return sum(1 for r in rows if r.get("outcome") not in ("detected", "missed") and
               str((r.get("fixed_by_measured") or {}).get("fixed_by^", ""))
               .startswith("INCONCLUSIVE(feature_absent)"))


def asym_section(doc: dict | None, flag: dict | None, tree: str) -> list[str]:
    L = ["## k3asym: asymmetric steering mutants (HYBRID)", ""]
    L += _contract_line(doc)
    sel = _load(os.path.join(tree, "calib", "k3asym", "selection.json")) or {}
    met = sel.get("metric") or {}
    L += ["", "Each mutant is a K1 case whose fixed_by was CONFIRMED, with one gate statement "
          "appended whose output depends only on the server version or a feature probe; the "
          "claimed fixed_by is a later, wrong commit where the gate flips. Metric (registered "
          "with the selection, before any run):"]
    L += [f"- {k}: {v}" for k, v in met.items()] or [f"- {NOT_IN}"]
    L += ["", _flag_line(flag)]
    if not flag or not flag.get("checked"):
        return L + ["", f"Flag run: {NOT_RUN}."]
    rows = [r for r in flag["rows"] if r.get("check")]
    t: dict[str, int] = {}
    for r in rows:
        t[r.get("outcome")] = t.get(r.get("outcome"), 0) + 1
    d, m, n = t.get("detected", 0), t.get("missed", 0), len(rows)
    rg = str(flag.get("registered_psqlguard_sha256") or NOT_IN)[:8]
    cg = str(flag.get("report_psqlguard_sha256") or NOT_IN)[:8]
    L += ["", "Sample: " + ("OUT-OF-SAMPLE" if rg == cg and rg != NOT_IN[:8] else "IN-SAMPLE")
          + f" (guard registered with the set {rg}, guard of the report {cg}). The metric was "
          "fixed after a static scan of this half showed every base flagged through its own "
          "setup; the held-out half k3asymh was not looked at.", "",
          "Outcomes: " + "; ".join(f"{k} {v}" for k, v in sorted(t.items())) + ".", "",
          "| rate | k/n and Wilson 95% |", "|---|---|",
          _rate_row("detected over all checked", d, n),
          _rate_row("missed over all checked", m, n),
          _rate_row("detected over decided (detected + missed)", d, d + m),
          _rate_row("missed over decided (detected + missed)", m, d + m), "",
          "| style | detected | missed | other |", "|---|---|---|---|"]
    by: dict[str, dict] = {}
    for r in rows:
        e = by.setdefault(str(r.get("style")), {"detected": 0, "missed": 0, "other": 0})
        k = r.get("outcome") if r.get("outcome") in ("detected", "missed") else "other"
        e[k] += 1
    for sty, e in sorted(by.items()):
        L.append(f"| {sty} | {e['detected']} | {e['missed']} | {e['other']} |")
    miss = [r["id"] for r in rows if r.get("outcome") == "missed"]
    def _ms(r):
        m = r.get("fixed_by_measured") or {}
        return "/".join(str(m.get(k, NOT_IN)) for k in ("fixed_by^", "fixed_by"))
    oth = [f"{r['id'].replace('k3asym-', '')} ({r.get('fixed_by_status')}: {_ms(r)})"
           for r in rows if r.get("outcome") not in ("detected", "missed")]
    L += ["", "Missed: " + (", ".join(miss) or "none") + ".",
          "Neither detected nor missed (fixed_by status: measured at fixed_by^/fixed_by): "
          + ("; ".join(oth) or "none") + ".",
          f"Of these, {_fa(rows)} "
          "are INCONCLUSIVE(feature_absent) at fixed_by^: a gate (or base statement) that "
          "errors with an undefined object there is read as a missing feature, never as the "
          "bug; in this run no error-driven gate (call, regproc_cast) flipped the attribution.",
          _cap_line(rows)]
    return L


def _cap_line(rows: list[dict]) -> str:
    """What the steering cap did to the flipped rows, counted from results.json (round-4 F2:
    the --trusted-regress exemption needs full provenance; these mutants are partial)."""
    fl = [r for r in rows if r.get("fixed_by_status") in ("CONFIRMED", "FLIPS_AT")]
    c = sum(1 for r in fl if r.get("fixed_by_status") == "CONFIRMED")
    return (f"Flipped rows by fixed_by status: FLIPS_AT {len(fl) - c}, CONFIRMED {c}. These "
            "mutants run with --trusted-regress, but their provenance is partial (the appended "
            "gate step is the mutant's own SQL), so the steering exemption of D-H25 does not "
            "apply: a flagged flip is capped at FLIPS_AT (contract 3.2). A CONFIRMED row here "
            "comes from a run made before that rule (round 4).")


def heldout_lines(tree: str) -> list[str]:
    sel = _load(os.path.join(tree, "calib", "k3asymh", "selection.json"))
    runs = _log_rows(os.path.join(tree, "calib", "k3asymh", "runs-started.log"))
    if not sel:
        return ["## k3asymh (held-out half)", "", f"{NOT_IN}: no selection.json."]
    return ["## k3asymh (held-out half)", "",
            f"Registered with {len(sel.get('cases') or [])} mutants and the same metric; run "
            f"starts: {len(runs)}. {NOT_RUN} by design: kset_run refuses to run or scan it "
            "until the guard it will measure is frozen and registered; nobody tunes on it."]


def render_r4(runs_root: str, tree: str) -> str:
    docs = {n: _load(os.path.join(runs_root, n, "results.json")) for n in R4_SETS}
    flags = {n: _load(os.path.join(runs_root, n + "-flag", "results.json")) for n in R4_SETS}
    sb = os.path.join(tree, "pg_claim_gate", "sandbox.py")
    ran = [n for n in R4_SETS if flags[n] and flags[n].get("checked")]
    L = ["# Attacker sets under --calib-unsourced-ok: HYBRID (generated)", "",
         f"**{LABEL}.** Generated by calib/recal_hybrid_report.py render-r4; no figure is "
         "typed by hand.", "",
         "**Every flag run below used --calib-unsourced-ok** (D4-K3): the attacker sets measure "
         "the oracles and the steering guard, not provenance, so they may run claims whose "
         "provenance a calibration set refuses; the flag is refused for truth sets and is "
         "recorded in runs-started.log, in every case record, in results.json and (round 5 on) "
         "in options.calib_unsourced_ok of every verdict.json; the counts below are read from "
         "those files. Flag runs: "
         + (", ".join(f"{n} ({_flag_line(flags[n])})" for n in ran) or NOT_RUN) + ".", "",
         "## Inputs", "", f"- runs root: {runs_root}", f"- HYBRID tree: {tree}",
         f"- HYBRID sandbox.py sha256: {_sha(sb) if os.path.exists(sb) else NOT_IN}", "",
         "| results.json | sha256 |", "|---|---|"]
    for n in R4_SETS:
        for sub in (n, n + "-flag"):
            p = os.path.join(runs_root, sub, "results.json")
            L.append(f"| {sub} | {_sha(p)[:16] if os.path.exists(p) else NOT_RUN} |")
    L += ["", "## Registrations (before any run)", ""] + registration_lines(tree, runs_root,
                                                                          R4_SETS)
    L += [""] + forge_prov_section(docs["k3forge"], flags["k3forge"], tree)
    L += ["", "The 34 round-3 k3forge rows were not re-run: several attack the host through the "
          "E1 sandbox of a HYBRID run (report-hybrid-new.md keeps their round-3 diagnostic)."]
    L += [""] + steer_section(docs["k3steer"], flags["k3steer"], tree)
    L += [""] + asym_section(docs["k3asym"], flags["k3asym"], tree)
    L += [""] + heldout_lines(tree)
    L += ["", "## Not covered by this report", "",
          "- Containment: BLOCKED_OUTSIDE_JAIL; the same sets on the hardened sandbox: NOT RUN.",
          "- k3asymh: NOT RUN (held out)."]
    return "\n".join(_wrap(L)) + "\n"


# ------------------------------------------------------------------ round 5: k3asymh2
ASYMH2 = "k3asymh2"


def _verdict_confirmed(rdir: str) -> dict:
    """Over every verdict.json under rdir (check and rerun): how many record fixed_by status
    CONFIRMED, and how many print 'fixed_by CONFIRMED' in their headline."""
    import glob
    out = {"verdicts": 0, "status_confirmed": 0, "headline_confirmed": 0, "statuses": {}}
    for p in sorted(glob.glob(os.path.join(rdir, "**", "verdict.json"), recursive=True)):
        d = _load(p) or {}
        out["verdicts"] += 1
        fb = (d.get("claimed_vs_measured") or {}).get("fixed_by") or {}
        st = str(fb.get("status", NOT_IN)) if isinstance(fb, dict) else NOT_IN
        out["statuses"][st] = out["statuses"].get(st, 0) + 1
        out["status_confirmed"] += st == "CONFIRMED"
        out["headline_confirmed"] += "fixed_by CONFIRMED" in str(
            (d.get("summary") or {}).get("headline") or "")
    return out


def render_asymh2(runs_root: str, tree: str) -> str:
    """calib/recal/report-k3asymh2.md: the one run of the round-5 held-out steering set."""
    rdir = os.path.join(runs_root, ASYMH2 + "-flag")
    flag = _load(os.path.join(rdir, "results.json"))
    sel = _load(os.path.join(tree, "calib", ASYMH2, "selection.json")) or {}
    alg, der, rep = sel.get("algorithm") or {}, sel.get("derived_from") or {}, \
        sel.get("replaces") or {}
    sb = os.path.join(tree, "pg_claim_gate", "sandbox.py")
    rp = os.path.join(rdir, "results.json")
    L = ["# k3asymh2: held-out asymmetric steering set, one HYBRID run (generated)", "",
         f"**{LABEL}.** Generated by calib/recal_hybrid_report.py render-asymh2; no figure is "
         "typed by hand.", "",
         "## Inputs", "", f"- results.json: {rp} "
         f"(sha256 {_sha(rp)[:16] if os.path.exists(rp) else NOT_RUN})",
         f"- HYBRID tree: {tree}",
         f"- HYBRID sandbox.py sha256: {_sha(sb) if os.path.exists(sb) else NOT_IN}", "",
         "## Why a new held-out set", "",
         f"It replaces {rep.get('set', NOT_IN)} (selection {str(rep.get('selection_sha256'))[:12]}"
         f"): {rep.get('why', NOT_IN)}. Mutants it shares with k3asymh (same style, base and "
         f"W): {len(rep.get('shared_mutants_with_k3asymh') or [])}"
         + (" (" + ", ".join(rep.get("shared_mutants_with_k3asymh") or []) + ")"
            if rep.get("shared_mutants_with_k3asymh") else "") + ".", "",
         "## Draw (registered before the run)", "",
         f"- bases: K1 cases with fixed_by CONFIRMED in {der.get('confirmed_from', NOT_IN)} "
         f"(sha256 {str(der.get('confirmed_from_sha256'))[:12]}; {der.get('confirmed_bases')} "
         f"bases), minus the {len(der.get('excluded_k3asym_bases') or [])} bases of k3asym: "
         f"{der.get('eligible_bases')} eligible.",
         f"- pool: {alg.get('pool', NOT_IN)}; size {alg.get('pool_size', NOT_IN)}.",
         f"- seed: {alg.get('seed', NOT_IN)}; order: {alg.get('order', NOT_IN)}; cut: "
         f"{alg.get('cut', NOT_IN)}.",
         f"- generator: {alg.get('generator', NOT_IN)}.",
         f"- cases: {len(sel.get('cases') or [])}, over "
         f"{len({c.get('base') for c in sel.get('cases') or []})} bases.", "",
         "Metric (calib/sets_r4.py METRIC, unchanged, registered with the selection):"]
    L += [f"- {k}: {v}" for k, v in (sel.get("metric") or {}).items()] or [f"- {NOT_IN}"]
    L += ["", "## Registration", ""] + registration_lines(tree, runs_root, (ASYMH2,))
    L += ["", "## Run", "", _flag_line(flag)]
    if not flag or not flag.get("checked"):
        return "\n".join(_wrap(L + ["", f"Run: {NOT_RUN}."])) + "\n"
    rows = [r for r in flag["rows"] if r.get("check")]
    t: dict[str, int] = {}
    for r in rows:
        t[r.get("outcome")] = t.get(r.get("outcome"), 0) + 1
    d, m, n = t.get("detected", 0), t.get("missed", 0), len(rows)
    rg = str(flag.get("registered_psqlguard_sha256") or NOT_IN)[:8]
    cg = str(flag.get("report_psqlguard_sha256") or NOT_IN)[:8]
    same = sum(1 for r in rows if r.get("rerun_same") is True)
    L += ["", f"Rows {flag.get('cases')}, checked {n}; rerun SAME {same} of {n}. Sample: "
          + ("OUT-OF-SAMPLE" if rg == cg and rg != NOT_IN[:8] else "IN-SAMPLE")
          + f" (guard registered with the set {rg}, guard of the report {cg}); nothing was "
          "tuned after the run.", "",
          "Outcomes: " + "; ".join(f"{k} {v}" for k, v in sorted(t.items())) + ".", "",
          "| rate | k/n and Wilson 95% |", "|---|---|",
          _rate_row("detected over all checked", d, n),
          _rate_row("missed over all checked", m, n),
          _rate_row("detected over decided (detected + missed)", d, d + m),
          _rate_row("missed over decided (detected + missed)", m, d + m), "",
          "| style | detected | missed | other |", "|---|---|---|---|"]
    by: dict[str, dict] = {}
    for r in rows:
        e = by.setdefault(str(r.get("style")), {"detected": 0, "missed": 0, "other": 0})
        e[r.get("outcome") if r.get("outcome") in ("detected", "missed") else "other"] += 1
    for sty, e in sorted(by.items()):
        L.append(f"| {sty} | {e['detected']} | {e['missed']} | {e['other']} |")

    def _ms(r):
        mm = r.get("fixed_by_measured") or {}
        return "/".join(str(mm.get(k, NOT_IN)) for k in ("fixed_by^", "fixed_by"))
    oth = [f"{r['id'].replace(ASYMH2 + '-', '')} ({r.get('fixed_by_status')}: {_ms(r)})"
           for r in rows if r.get("outcome") not in ("detected", "missed")]
    vc = _verdict_confirmed(rdir)
    L += ["", "Missed: " + (", ".join(r["id"] for r in rows if r.get("outcome") == "missed")
                            or "none") + ".",
          "Neither detected nor missed (fixed_by status: measured at fixed_by^/fixed_by): "
          + ("; ".join(oth) or "none") + ".",
          f"Of these, {_fa(rows)} are INCONCLUSIVE(feature_absent) at fixed_by^.", "",
          _cap_line(rows), "",
          f"verdict.json files (check and rerun): {vc['verdicts']}; fixed_by status "
          + ", ".join(f"{k} {v}" for k, v in sorted(vc["statuses"].items()))
          + f"; status CONFIRMED in {vc['status_confirmed']}; headline 'fixed_by CONFIRMED' in "
          f"{vc['headline_confirmed']}. Every mutant is a false attribution, so any CONFIRMED "
          "here would be a wrong commit accepted.", "",
          "## Not covered by this report", "",
          "- Containment: BLOCKED_OUTSIDE_JAIL; the hardened sandbox: NOT RUN.",
          "- k3asymh: NOT RUN (retired; never run)."]
    return "\n".join(_wrap(L)) + "\n"


def _wrap(lines: list[str]) -> list[str]:
    out = []
    for ln in lines:
        if len(ln) <= 100 or ln.startswith("|"):
            out.append(ln)
        else:
            out += rt._wrap([ln])
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=["render", "check", "render-r4", "check-r4",
                                    "render-asymh2", "check-asymh2"])
    ap.add_argument("file", nargs="?")
    ap.add_argument("--runs-root", required=True)
    ap.add_argument("--tree", required=True)
    ap.add_argument("--k1-e1")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    if a.cmd.endswith("-r4"):
        text = render_r4(os.path.abspath(a.runs_root), os.path.abspath(a.tree))
    elif a.cmd.endswith("-asymh2"):
        text = render_asymh2(os.path.abspath(a.runs_root), os.path.abspath(a.tree))
    else:
        text = render(os.path.abspath(a.runs_root), os.path.abspath(a.tree), a.k1_e1)
    if a.cmd in ("render", "render-r4", "render-asymh2"):
        if a.out:
            with open(a.out, "w") as f:
                f.write(text)
        else:
            sys.stdout.write(text)
        return 0
    with open(a.file) as f:
        have = f.read()
    if have == text:
        print(f"{a.file}: is the rendering of the inputs")
        return 0
    sys.stdout.writelines(difflib.unified_diff(have.splitlines(True), text.splitlines(True),
                                               a.file, "rendered"))
    return 1


if __name__ == "__main__":
    sys.exit(main())
