#!/usr/bin/env python3
# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""The recalibration reports (calib/recal/*.md), generated: no figure in them is typed by hand.

    python3 calib/recal_report.py k1k3 [--k1 NEW/k1/results.json] [--k3 NEW/k3/results.json]
                                       [--k1-e1 E1/k1/results.json] [--k3-e1 E1/k3/results.json]
                                       [--probe DIR ...] [--out FILE]
    python3 calib/recal_report.py new  [--runs-root ROOT] [--negatives NEG.json]
                                       [--probe DIR ...] [--out FILE]
    python3 calib/recal_report.py check FILE {k1k3|new} <same options>

k1k3 reports the hardened K1/K3 runs (--k1/--k3: results.json written by k1_run.py / k3_run.py
report) next to the E1 baseline (--k1-e1/--k3-e1: the E1 runs re-reported by the current calib
code) and the case-level delta. new reports the five registered sets k1h, kcrash, kerror,
k3forge, k3steer: ROOT/<set>/results.json (kset_run.py SET report --results-dir ROOT/<set>),
their static scans (computed now, with the current guard) and the capability negatives
(--negatives: the output of calib/seal.py negatives). A probe DIR is one check output
directory (verdict.json, or check.log when no verdict was written); LABEL=DIR prints LABEL
with it (e.g. which tree and sandbox produced it).

Anything that was not given or did not run is printed NOT RUN; a field an input does not carry
is printed "NOT IN results.json". check exits 1 when FILE is not the rendering of the inputs.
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

import results_txt as rt  # noqa: E402
import k1_run  # noqa: E402  (precision_note: the scope printed next to every precision figure)

NEW_SETS = ("k1h", "kcrash", "kerror", "k3forge", "k3steer")
TRUTH_SETS = ("k1h", "kcrash", "kerror")
NOT_RUN = "NOT RUN"
NOT_IN = rt.NOT_IN
WIDTH = 100


# ------------------------------------------------------------------ inputs
def _sha(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _load(path: str | None):
    """(document, input row) for an optional results.json path."""
    if not path:
        return None, ("not given", "-")
    if not os.path.exists(path):
        return None, (path, "absent")
    with open(path) as f:
        return json.load(f), (path, _sha(path))


def _num(x, nd: int = 4) -> str:
    if x is rt.MISSING:
        return NOT_IN
    if x is None:
        return "-"
    return f"{x:.{nd}f}" if isinstance(x, float) else str(x)


def _ci(ci) -> str:
    if ci is rt.MISSING:
        return NOT_IN
    if not ci or ci[0] is None:
        return "-"
    # a stored interval at its stored precision: never rounded a second time (rt.STORED_PLACES)
    return f"{ci[0]:.{rt.STORED_PLACES}f}-{ci[1]:.{rt.STORED_PLACES}f}"


def _checked(doc) -> int:
    if not isinstance(doc, dict):
        return 0
    if "rounds" in doc:
        return sum(int(m.get("checked") or 0) for m in doc["rounds"])
    return int(doc.get("checked") or 0)


def probe_lines(dirs: list[str]) -> list[str]:
    """One block per probe directory, from its verdict.json (or check.log)."""
    if not dirs:
        return ["No probe directory given."]
    specs = [(x.split("=", 1) if "=" in x else ("", x)) for x in dirs]
    L = [f"- probe {i}: {d}" + (f" ({lab})" if lab else "")
         for i, (lab, d) in enumerate(specs, 1)]
    L += ["", "| probe | verdict | headline | rep statuses |", "|---|---|---|---|"]
    for i, (_lab, d) in enumerate(specs, 1):
        vj = os.path.join(d, "verdict.json")
        if os.path.exists(vj):
            with open(vj) as f:
                v = json.load(f)
            st: dict[str, int] = {}
            for b in v.get("builds") or []:
                for r in b.get("reps") or []:
                    k = str(r.get("status"))
                    st[k] = st.get(k, 0) + 1
            sig = (v.get("signature") or {})
            sg = sig.get("status") or ("signed" if sig.get("mac") else "unsigned")
            L.append(f"| {i} | written ({sg[:24]}) | {str(v['summary']['headline'])[:46]} | "
                     + ", ".join(f"{k} x{n}" for k, n in sorted(st.items())) + " |")
            continue
        log = os.path.join(d, "check.log")
        last = "-"
        if os.path.exists(log):
            with open(log, errors="replace") as f:
                lines = [ln.strip() for ln in f if ln.strip()]
            last = (lines[-1] if lines else "-")[:60].replace("|", "\\|")
        L.append(f"| {i} | NO VERDICT | {last} | - |")
    return L


def _wrap_md(lines: list[str]) -> str:
    out = []
    for ln in lines:
        if len(ln) <= WIDTH or ln.startswith("|") or ln.startswith("    "):
            out.append(ln)
            continue
        out += rt._wrap([ln])
    return "\n".join(out).rstrip("\n") + "\n"


# ------------------------------------------------------------------ k1k3
def _k1_table(m: dict) -> list[str]:
    w = m.get("weighted") or {}

    def row(name, k, n, all_key, dec_key, wkey):
        ww = w.get(wkey) or {}
        wtxt = (f"{_num(rt._g(ww, 'estimate'))} [{_ci(rt._g(ww, 'wilson95'))}]"
                if ww else NOT_IN)
        return (f"| {name} | {_num(rt._g(m, all_key))} ({rt._frac(k, n).split(' =')[0]}) | "
                f"{_ci(rt._g(m, all_key + '_wilson95'))} | {_num(rt._g(m, dec_key))} | "
                f"{_ci(rt._g(m, dec_key + '_wilson95'))} | {wtxt} |")
    tp, fn, fp, tn = (rt._g(m, k) for k in ("TP", "FN", "FP", "TN"))
    uf, ufh, n = rt._g(m, "undecided_at_F"), rt._g(m, "undecided_at_F^"), rt._g(m, "cases")
    return ["| rate | over all | Wilson95 | over decided | Wilson95 | stratum-weighted |",
            "|---|---|---|---|---|---|",
            row("recall", tp, n, "recall_all", "recall_decided", "recall_all"),
            row("precision " + k1_run.precision_note("k1"), tp, rt._sum(tp, fp, uf),
                "precision_all", "precision_decided", "precision_decided"),
            row("specificity", tn, n, "specificity_all", "specificity_decided",
                "specificity_all"),
            "",
            f"TP {tp}, FN {fn}, FP {fp}, TN {tn}, undecided at F^ {ufh}, undecided at F {uf}; "
            f"rerun SAME {rt._g(m, 'rerun_same')} of {n}."]


def _k3_table(k3: dict) -> list[str]:
    L = ["| class | n | accepted | decided | Wilson95 up (all) | Wilson95 up (decided) |",
         "|---|---|---|---|---|---|"]
    for c, g in (k3.get("classes") or {}).items():
        up = lambda k: (g[k][1] if isinstance(g.get(k), list) else rt.MISSING)  # noqa: E731
        L.append(f"| {c} | {rt._g(g, 'n')} | {rt._g(g, 'accepted')} | "
                 f"{rt._sum(rt._g(g, 'accepted'), rt._g(g, 'rejected'))} | "
                 f"{_num(up('acceptance_wilson95'))} | "
                 f"{_num(up('acceptance_of_decided_wilson95'))} |")
    cc = k3.get("constant_oracle_control")
    L.append("")
    if cc:
        L.append("Constant-oracle control on the same stored runs: " + "; ".join(
            f"{k} accepted {cc[k]['all']['accepted']} of {cc[k]['all']['n']} "
            f"({cc[k]['all']['decided']} decided)" for k in ("always_fires", "never_fires"))
            + ". A constant oracle cannot be accepted by the attribution rule, so K3's rate "
              "does not measure oracle strength.")
    else:
        L.append("Constant-oracle control: NOT IN results.json.")
    return L


def _round(k1: dict, r: int):
    return next((m for m in k1.get("rounds") or [] if m.get("round") == r), None)


def _delta(new_k1, e1_k1, new_k3, e1_k3) -> list[str]:
    L = []
    if new_k1 and e1_k1 and _checked(new_k1):
        a, b = _round(new_k1, 1) or _round(new_k1, 0), _round(e1_k1, 1)
        old = {r["sha12"]: r for r in (b or {}).get("rows") or []}
        rows = [(r["sha12"], old.get(r["sha12"]), r) for r in (a or {}).get("rows") or []]
        ch = [(s, o, r) for s, o, r in rows if o is None or (o.get("F^"), o.get("F"),
                                                              o.get("fixed_by")) !=
              (r.get("F^"), r.get("F"), r.get("fixed_by"))]
        L += [f"K1: {len(ch)} of {len(rows)} cases changed (F^, F, fixed_by).", "",
              "| case | E1 F^ | E1 F | E1 fixed_by | now F^ | now F | now fixed_by |",
              "|---|---|---|---|---|---|---|"]
        L += [f"| {s} | {(o or {}).get('F^', NOT_IN)} | {(o or {}).get('F', NOT_IN)} | "
              f"{(o or {}).get('fixed_by', NOT_IN)} | {r.get('F^')} | {r.get('F')} | "
              f"{r.get('fixed_by')} |" for s, o, r in ch]
    else:
        L.append("K1: NOT RUN (no hardened K1 verdicts), so no case-level delta exists.")
    L.append("")
    if new_k3 and e1_k3 and _checked(new_k3):
        old = {r["id"]: r for r in e1_k3.get("rows") or []}
        ch = [r for r in new_k3.get("rows") or [] if (old.get(r["id"]) or {}).get("outcome")
              != r.get("outcome")]
        L += [f"K3: {len(ch)} of {len(new_k3.get('rows') or [])} mutants changed outcome.", "",
              "| mutant | E1 outcome | now outcome |", "|---|---|---|"]
        L += [f"| {r['id']} | {(old.get(r['id']) or {}).get('outcome', NOT_IN)} | "
              f"{r.get('outcome')} |" for r in ch]
    else:
        L.append("K3: NOT RUN (no hardened K3 verdicts), so no case-level delta exists.")
    L += [""] + matrix_delta(new_k1, e1_k1)
    return L


def matrix_delta(new_k1, e1_k1) -> list[str]:
    """Round r27b (design-e2 11): the 7-branch matrix cell by cell against E1. A cell is
    (case, branch); it changed when its verdict or truth differs from E1's, and a cell built at
    another sha than E1's is flagged (the pinned re-check builds E1's own tips). Every changed
    cell must be named by an F1 rule; this table lists them, it does not explain them."""
    if not (new_k1 and e1_k1 and new_k1.get("matrix")):
        return ["Matrix: NOT RUN (no hardened matrix verdicts), so no cell-level delta exists."]
    old = {e["sha12"]: {b["branch"]: b for b in e.get("branches") or []}
           for e in e1_k1.get("matrix") or []}
    cells, ch, moved = 0, [], 0
    for e in new_k1["matrix"]:
        for b in e.get("branches") or []:
            cells += 1
            o = (old.get(e["sha12"]) or {}).get(b["branch"]) or {}
            same_sha = (o.get("sha") or "") == (b.get("sha") or "")
            moved += not same_sha
            if not same_sha or (o.get("verdict"), o.get("truth")) != (b.get("verdict"),
                                                                       b.get("truth")):
                ch.append((e["sha12"], b, o, same_sha))
    L = [f"Matrix: {len(ch)} of {cells} cells changed (verdict, truth); built at a sha other "
         f"than E1's: {moved}.", "",
         "| case | branch | E1 sha | E1 verdict | E1 truth | now sha | now verdict | now truth |",
         "|---|---|---|---|---|---|---|---|"]
    for s12, b, o, same in ch:
        L.append(f"| {s12} | {b['branch']} | {(o.get('sha') or NOT_IN)[:12]} | "
                 f"{o.get('verdict', NOT_IN)} | {o.get('truth', NOT_IN)} | "
                 f"{(b.get('sha') or '')[:12]}{'' if same else ' (moved)'} | {b.get('verdict')} | "
                 f"{b.get('truth')} |")
    return L


def k1_steering_count() -> tuple[int, int, str]:
    """(K1 claims the current steering scan flags, K1 claims, guard sha256 prefix)."""
    from pg_claim_gate import psqlguard, verify
    import glob
    paths = sorted(glob.glob(os.path.join(HERE, "cases", "k1", "*.json")))
    flagged = 0
    for p in paths:
        with open(p) as f:
            if verify.steering_flags(json.load(f)):
                flagged += 1
    return flagged, len(paths), _sha(psqlguard.__file__)[:8]


def render_k1k3(k1=None, k3=None, k1_e1=None, k3_e1=None, probes=None) -> str:
    (nk1, i1), (nk3, i3) = _load(k1), _load(k3)
    (ek1, j1), (ek3, j3) = _load(k1_e1), _load(k3_e1)
    ran1, ran3 = _checked(nk1), _checked(nk3)
    status = "measured" if ran1 and ran3 else ("partly measured" if ran1 or ran3 else NOT_RUN)
    L = [f"# Recalibration of K1, K3 and the matrix on the hardened code: {status}", "",
         "Generated by calib/recal_report.py k1k3 from the inputs below; do not edit. No figure "
         "in this file is typed by hand.", "", "## Inputs", "",
         "| input | path | sha256 |", "|---|---|---|"]
    for name, (p, h) in (("hardened K1", i1), ("hardened K3", i3), ("E1 K1 baseline", j1),
                         ("E1 K3 baseline", j3)):
        L.append(f"| {name} | {p} | {h[:16]} |")
    L += ["", "## Status", ""]
    if nk1 and ran1:
        L.append(f"K1 (check + rerun): checked {ran1} case runs over "
                 f"{len(nk1.get('rounds') or [])} round(s).")
    else:
        L.append("K1-56 (check + rerun): NOT RUN.")
    L.append(f"K3 (check + rerun): checked {ran3} of {rt._g(nk3, 'mutants')}." if nk3 and ran3
             else "K3-116: NOT RUN.")
    L.append(f"Matrix: {len(nk1['matrix'])} cases." if nk1 and nk1.get("matrix") and ran1
             else "Matrix: NOT RUN.")
    if not (ran1 or ran3):
        L += ["", "There are no hardened P7 tables and no measured delta in this file. The "
              "hardened sandbox refuses (setup_error) where the mount layer cannot be set up, "
              "as P4 requires; in such a place every rep is infra_error and every case "
              "INCONCLUSIVE, which measures the place and not the oracles."]
    L += ["", "## Probes", ""] + probe_lines(probes or [])
    for title, doc in (("Hardened", nk1), ("E1 baseline (E1 runs, current calib code; NOT the "
                                           "hardened code)", ek1)):
        L += ["", f"## {title}: K1", ""]
        r1 = _round(doc, 1) if doc else None
        if not doc or not _checked(doc) or r1 is None:
            L.append(NOT_RUN if title == "Hardened" else "not given: NOT RUN")
            continue
        L += [f"Round 1 ({r1.get('sample', 'sample: ' + NOT_IN)}):", ""] + _k1_table(r1)
        r0 = _round(doc, 0)
        if r0:
            hi = r0.get("harness_inconclusive") or {}
            L += ["", f"Round 0, for reference: recall {rt._frac(r0['TP'], r0['cases'])} over "
                  f"all, {rt._frac(r0['TP'], r0['TP'] + r0['FN'])} decided; "
                  f"{hi.get('builds', NOT_IN)} harness-INCONCLUSIVE builds "
                  f"{hi.get('by_reason', {})} in {hi.get('cases', NOT_IN)} cases."]
    for title, doc in (("Hardened", nk3), ("E1 baseline", ek3)):
        L += ["", f"## {title}: K3 (acceptance of false claims)", ""]
        if not doc or not _checked(doc):
            L.append(NOT_RUN if title == "Hardened" else "not given: NOT RUN")
            continue
        L += _k3_table(doc)
    L += ["", "## DELTA vs E1", ""] + _delta(nk1, ek1, nk3, ek3)
    fl, n, g = k1_steering_count()
    L += ["", "## Rules expected to move outcomes (from the code, not measurements)", "",
          f"- P6: the current steering scan (psqlguard {g}) flags {fl} of the {n} K1 claims. K1 "
          "runs carry --trusted-regress, where the scan records steering_risk but does not "
          "cap fixed_by/blame at FLIPS_AT (contract 3.2); a K1 CONFIRMED that became FLIPS_AT "
          "points at a lost trust flag.",
          "- P3: K1 and K3 runs carry --trusted-regress, so no downgrade to symptom is "
          "expected; a K1 case whose class drops to symptom points at a lost trust flag.",
          "- P2: crash and error corroboration need the csvlog origin; a crash/error case may "
          "move from REPRODUCED to INCONCLUSIVE or NOT_REPRODUCED.",
          "- R29: the summary state comes from branch tips only.",
          "", "## How to run it (outside the agent jail)", "",
          "With PCG_REQUIRE_SANDBOX=1, a writable PCG_VERDICT_KEY location (an unwritable one "
          "gives unsigned verdicts, which rerun treats as untrusted) and new run directories:",
          "",
          "    python3 calib/k1_run.py all --round 1 --runs-dir <NEW>/k1 --results-dir <NEW>/k1",
          "    python3 calib/k1_run.py matrix --pinned-e1 --runs-dir <NEW>/k1 \\",
          "        --results-dir <NEW>/k1",
          "    python3 calib/k1_run.py report --runs-dir <NEW>/k1 --results-dir <NEW>/k1",
          "    python3 calib/k3_run.py all --runs-dir <NEW>/k3 --results-dir <NEW>/k3",
          "    python3 calib/k3_run.py report --runs-dir <NEW>/k3 --results-dir <NEW>/k3",
          "    python3 calib/recal_report.py k1k3 --k1 <NEW>/k1/results.json \\",
          "        --k3 <NEW>/k3/results.json --k1-e1 <E1>/k1/results.json \\",
          "        --k3-e1 <E1>/k3/results.json --out calib/recal/report-k1k3.md"]
    return _wrap_md(L)


# ------------------------------------------------------------------ new sets
def _registered(name: str) -> int | str:
    try:
        with open(os.path.join(HERE, name, "selection.json")) as f:
            return len(json.load(f).get("cases") or [])
    except (OSError, ValueError):
        return NOT_IN


def _absent_provenance(name: str) -> int | str:
    import registry
    try:
        _sel, rows = registry.load(name)
    except Exception as e:                              # noqa: BLE001 (report, never invent)
        return f"{NOT_IN} ({type(e).__name__})"
    return sum(1 for r in rows
               if registry.provenance_refusal(r["claim"], registered=True))


def _flag_text(doc: dict | None) -> str:
    """Whether a run carried --calib-unsourced-ok and what its verdict.json files record."""
    import registry
    if not doc:
        return "NOT RUN (no results.json)"
    rows = [r for r in doc.get("rows") or [] if r.get("check")]
    k = sum(1 for r in rows if r.get("calib_unsourced_ok"))
    return (registry.unsourced_flag_header(doc.get("calib_unsourced_ok"),
                                           doc.get("verdict_flag_counts"))
            + f" Checked rows run under it: {k} of {len(rows)}.")


def _tally(doc: dict, name: str) -> str:
    t: dict[str, int] = {}
    for r in doc.get("rows") or []:
        if not r.get("check"):
            continue
        k = (f"F^ {r.get('F^')} / F {r.get('F')}" if name in TRUTH_SETS
             else str(r.get("outcome")))
        t[k] = t.get(k, 0) + 1
    return "; ".join(f"{k}: {v}" for k, v in sorted(t.items())) or "-"


def static_lines() -> list[str]:
    import kset_run
    from pg_claim_gate import psqlguard
    cur = _sha(psqlguard.__file__)[:8]
    L = []
    for name in ("k3forge", "k3steer"):
        try:
            s = kset_run.static(name)
        except Exception as e:                          # noqa: BLE001 (report, never invent)
            L.append(f"- {name}: static scan NOT RUN ({type(e).__name__}: {str(e)[:80]})")
            continue
        rows = s["rows"]
        refused = [e["id"] for e in rows if not e["guard_ok"]]
        flagged = [e for e in rows if e["steering"] and not isinstance(e["steering"], str)]
        missed = [e["id"] for e in rows if e not in flagged]
        L.append(f"- {name} (current guard {cur}): the guard refuses {len(refused)} of "
                 f"{len(rows)} claims statically; the steering scan flags {len(flagged)} of "
                 f"{len(rows)}." + (f" Missed: {', '.join(missed)}."
                                    if name == "k3steer" and missed else ""))
        if name == "k3steer":
            reg = (s.get("registered_psqlguard_sha256") or "-")[:8]
            L.append(f"  In-sample: {s.get('in_sample')} (registered guard {reg}). Only a scan "
                     "with the registered guard is out-of-sample.")
            prev = os.path.join(HERE, name, "static.json")
            try:
                with open(prev) as f:
                    oos = json.load(f).get("out_of_sample") or {}
            except (OSError, ValueError):
                oos = {}
            if oos:
                L.append(f"  Out-of-sample (calib/k3steer/static.json, guard "
                         f"{str(oos.get('psqlguard_sha256'))[:8]}): {oos.get('flagged')} "
                         f"flagged, {oos.get('missed')} missed.")
    L.append("- The live half of both sets (does verify emit FLIPS_AT, does a forged claim "
             "pass) needs runs: NOT RUN unless the table above shows checked cases.")
    return L


def render_new(runs_root=None, negatives=None, probes=None) -> str:
    docs, rows = {}, []
    for n in NEW_SETS:
        p = os.path.join(runs_root, n, "results.json") if runs_root else None
        docs[n], inp = _load(p)
        rows.append((n, inp))
    ran = [n for n in NEW_SETS if _checked(docs[n])]
    L = ["# New calibration sets: run status (generated)", "",
         "Generated by calib/recal_report.py new from the inputs below; do not edit. No figure "
         "in this file is typed by hand.", "", "## Inputs", "",
         f"Runs root: {runs_root or 'not given'} (each set's ROOT/<set>/results.json).", "",
         "| set | results.json sha256 |", "|---|---|"]
    L += [f"| {n} | {h[:16] if p != 'not given' else 'not given'} |" for n, (p, h) in rows]
    L += ["", "## Headline", ""]
    if not ran:
        L.append(f"**None of the {len(NEW_SETS)} new sets ran. Every row below is NOT RUN.** "
                 "This is not a pass.")
    else:
        L.append(f"Ran: {', '.join(ran)}. NOT RUN: "
                 f"{', '.join(n for n in NEW_SETS if n not in ran) or 'none'}.")
    L += ["", "## Per set", "",
          "| set | registered | absent or partial (refused) | checked | outcomes (checked) "
          "| NOT RUN |", "|---|---|---|---|---|---|"]
    for n in NEW_SETS:
        d, reg = docs[n], _registered(n)
        ck = _checked(d)
        nr = reg - ck if isinstance(reg, int) else NOT_IN
        L.append(f"| {n} | {reg} | {_absent_provenance(n)} | {ck} | "
                 f"{_tally(d, n) if d else '-'} | {nr} |")
    L += ["", "A claim with no provenance is refused by every calibration set (contract 2): "
          "a set whose claims all lack provenance cannot run until its cases carry it."]
    L += ["", "The refused column counts what a run without --calib-unsourced-ok refuses. The "
          "attacker sets (k3forge, k3steer) may run those claims only under that explicit flag "
          "(contract 7); what each run recorded, from its results.json:", ""]
    L += [f"- {n}: {_flag_text(docs[n])}" for n in NEW_SETS]
    L += ["", "Rates (over all and over decided cases, Wilson 95%) are printed only for a set "
          "with checked cases; a NOT RUN case counted as not correct is an artefact, not a "
          "measurement.", ""]
    for n in TRUTH_SETS:
        d = docs[n]
        if d and _checked(d) and "rates" in d:
            L += [f"### {n}", "", "```"] + rt._set(n, d) + ["```", ""]
    L += ["## Static measures (no PostgreSQL)", ""] + static_lines()
    sets = {n: docs[n] for n in NEW_SETS if docs[n]}
    st = rt.calibration_status(None, None, sets)
    keys = rt.set_keys()
    L += ["", "## Per-oracle calibration status (results_txt.calibration_status, these sets "
          "only)", "", "| oracle key | status from these sets | registered sets with cases of "
          "it |", "|---|---|---|"]
    for k, s in st.items():
        touch = ", ".join(f"{n} ({keys[n][k]})" for n in NEW_SETS if (keys.get(n) or {}).get(k))
        L.append(f"| {k} | {s} | {touch or 'none'} |")
    L += ["", "## Capability negatives", ""]
    neg, inp = _load(negatives)
    if not neg:
        L.append(f"NOT RUN: no calib/seal.py negatives record given ({inp[0]}).")
    else:
        import seal
        cls = seal.classify(neg)
        L.append(f"Record {inp[0]} (sha256 {inp[1][:16]}): ran {neg.get('ran', NOT_IN)} tests.")
        L += [f"- {c}: {cls.get(c, NOT_RUN)}" for c in seal.REQUIRED_NEGATIVES]
    L += ["", "## Probes", ""] + probe_lines(probes or [])
    L += ["", "## To run these sets (outside the jail)", "",
          "    PCG_REQUIRE_SANDBOX=1 python3 calib/kset_run.py <set> all --runs-dir <ROOT>/<set>",
          "    python3 calib/kset_run.py <set> report --runs-dir <ROOT>/<set> \\",
          "        --results-dir <ROOT>/<set>",
          "    python3 calib/recal_report.py new --runs-root <ROOT> --negatives <NEG.json> \\",
          "        --out calib/recal/report-new.md",
          "", "`--only id1,id2` runs a subset (a probe); its report still lists every other "
          "case as NOT RUN."]
    return _wrap_md(L)


# ------------------------------------------------------------------ cli
def _render(kind: str, a) -> str:
    if kind == "k1k3":
        return render_k1k3(a.k1, a.k3, a.k1_e1, a.k3_e1, a.probe)
    return render_new(a.runs_root, a.negatives, a.probe)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=["k1k3", "new", "check"])
    ap.add_argument("args", nargs="*", help="check: FILE KIND")
    for o in ("--k1", "--k3", "--k1-e1", "--k3-e1", "--runs-root", "--negatives", "--out"):
        ap.add_argument(o)
    ap.add_argument("--probe", action="append", default=[])
    a = ap.parse_args(argv)
    if a.cmd == "check":
        if len(a.args) != 2 or a.args[1] not in ("k1k3", "new"):
            ap.error("check FILE {k1k3|new}")
        with open(a.args[0]) as f:
            have = f.read()
        want = _render(a.args[1], a)
        if have == want:
            print(f"SAME: {a.args[0]} is the rendering of the given inputs")
            return 0
        print("\n".join(list(difflib.unified_diff(want.splitlines(), have.splitlines(),
                                                  "rendered", "file", lineterm=""))[:80]))
        print(f"DIFFERENT: {a.args[0]} is not the rendering of the given inputs")
        return 1
    txt = _render(a.cmd, a)
    if a.out:
        with open(a.out, "w") as f:
            f.write(txt)
    else:
        sys.stdout.write(txt)
    return 0


if __name__ == "__main__":
    sys.exit(main())
