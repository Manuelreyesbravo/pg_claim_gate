#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""The HYBRID recalibration report of the E1 sets (K1-56, K3-116, the 6-case matrix), generated.

    python3 calib/recal_hybrid.py changed <inputs>            list every changed case and its
                                                              rep-level evidence (to write causes)
    python3 calib/recal_hybrid.py render  <inputs> --causes C.json [--out FILE]
    python3 calib/recal_hybrid.py check FILE <inputs> --causes C.json

<inputs>: --k1 HY/k1/results.json --k3 HY/k3/results.json (k1_run.py / k3_run.py report run in
the hybrid tree), --k1-runs HY/k1/round1 --k3-runs HY/k3 (their verdict.json files),
--k1-e1 / --k3-e1 (the E1 runs re-reported by the current calib code), --k1-e1-runs /
--k3-e1-runs (the sealed E1 verdict.json files), --tree DIR --manifest FILE (the hybrid tree and
its frozen sha256 manifest).

A HYBRID tree is the current code with pg_claim_gate/sandbox.py taken from the E1 freeze: every
figure in the report speaks for the verdict logic (runner, oracles, guard, verify, verdict,
calib) and never for containment. Every figure is computed here from the inputs; the only
hand-written input is the cause file, which names, for each changed case, the rule that drove the
change. render refuses (exit 1) when a changed case has no cause or a cause names an unchanged
case. check exits 1 when FILE is not the rendering of the inputs.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import recal_report as rr  # noqa: E402
import results_txt as rt  # noqa: E402

LABEL = "HYBRID: verdict logic only; containment = E1 sandbox, not the hardened one"
NOT_RUN = "NOT RUN"
MATRIX = ["master"] + [f"REL_{n}_STABLE" for n in range(19, 13, -1)]


def _sha(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _jl(path: str):
    with open(path) as f:
        return json.load(f)


def _verdict(d: str):
    p = os.path.join(d, "verdict.json")
    return _jl(p) if os.path.exists(p) else None


def _reps(v, label: str) -> str:
    """'status[/reason] xN, ...' for the build carrying label, from a verdict.json."""
    if not v:
        return NOT_RUN
    for b in v.get("builds") or []:
        if label in b.get("labels") or []:
            t: dict[str, int] = {}
            for r in b.get("reps") or []:
                k = str(r.get("status")) + (f"/{r['reason']}" if r.get("reason") else "")
                t[k] = t.get(k, 0) + 1
            if not t and b.get("build_error_class"):
                return f"build {b['build_error_class']}"
            return ", ".join(f"{k} x{n}" for k, n in sorted(t.items())) or "no reps"
    return NOT_RUN


def _detail(v, label: str) -> str:
    """The first rep detail / oracle detail of the build carrying label (evidence text)."""
    for b in (v or {}).get("builds") or []:
        if label in b.get("labels") or []:
            for r in b.get("reps") or []:
                for k in ("detail", "oracle_detail"):
                    if r.get(k):
                        return str(r[k])[:160]
            return str(b.get("reason") or b.get("build_error") or "")[:160]
    return ""


def _cls(v) -> str:
    return str(((v or {}).get("summary") or {}).get("evidence_class", NOT_RUN))


# ------------------------------------------------------------------ changes
def k1_changes(a: dict) -> list[dict]:
    new = rr._round(a["k1"], 1) or {}
    old = {r["sha12"]: r for r in (rr._round(a["k1e1"], 1) or {}).get("rows") or []}
    out = []
    for r in new.get("rows") or []:
        s = r["sha12"]
        o = old.get(s) or {}
        vn = _verdict(os.path.join(a["k1_runs"], s))
        vo = _verdict(os.path.join(a["k1e1_runs"], s))
        key_o = (o.get("F^"), o.get("F"), o.get("fixed_by"))
        key_n = (r.get("F^"), r.get("F"), r.get("fixed_by"))
        kinds = []
        if key_o != key_n:
            kinds.append("outcome")
        if _cls(vo) != _cls(vn):
            kinds.append("class")
        if (r.get("rerun_same") is True) != (o.get("rerun_same") is True):
            kinds.append("rerun")
        if not kinds:
            continue
        out.append({"id": s, "kinds": kinds, "old": key_o, "new": key_n,
                    "cls": (_cls(vo), _cls(vn)),
                    "rerun": (o.get("rerun_same"), r.get("rerun_same")),
                    "ev": {lab: (_reps(vo, lab), _reps(vn, lab), _detail(vn, lab))
                           for lab in ("fixed_by^", "fixed_by")}})
    return out


def k3_changes(a: dict) -> list[dict]:
    old = {r["id"]: r for r in a["k3e1"].get("rows") or []}
    out = []
    for r in a["k3"].get("rows") or []:
        o = old.get(r["id"]) or {}
        key_o = (o.get("F^"), o.get("F"), o.get("fixed_by"), o.get("outcome"))
        key_n = (r.get("F^"), r.get("F"), r.get("fixed_by"), r.get("outcome"))
        if key_o == key_n:
            continue
        vn = _verdict(os.path.join(a["k3_runs"], r["id"]))
        vo = _verdict(os.path.join(a["k3e1_runs"], r["id"]))
        out.append({"id": r["id"], "kinds": ["outcome"], "old": key_o, "new": key_n,
                    "ev": {lab: (_reps(vo, lab), _reps(vn, lab), _detail(vn, lab))
                           for lab in ("fixed_by^", "fixed_by")}})
    return out


def matrix_changes(a: dict) -> list[dict]:
    old = {e["sha12"]: {b["branch"]: b for b in e["branches"]}
           for e in a["k1e1"].get("matrix") or []}
    out = []
    for e in a["k1"].get("matrix") or []:
        for b in e["branches"]:
            o = (old.get(e["sha12"]) or {}).get(b["branch"]) or {}
            if (o.get("verdict"), o.get("truth")) == (b["verdict"], b["truth"]):
                continue
            out.append({"id": f"{e['sha12']}/{b['branch']}", "kinds": ["cell"],
                        "old": (o.get("sha", "")[:12], o.get("verdict"), o.get("truth")),
                        "new": (b["sha"][:12], b["verdict"], b["truth"])})
    return out


def all_changes(a: dict) -> dict:
    return {"k1": k1_changes(a), "k3": k3_changes(a), "matrix": matrix_changes(a)}


def cause_problems(ch: dict, causes: dict) -> list[str]:
    bad = []
    for part, rows in ch.items():
        have = causes.get(part) or {}
        ids = {r["id"] for r in rows}
        bad += [f"{part}: {i}: changed, no cause given" for i in sorted(ids - set(have))]
        bad += [f"{part}: {i}: cause given for an unchanged case" for i in sorted(set(have) - ids)]
        for i, c in have.items():
            if c.get("rule") not in (causes.get("rules") or {}):
                bad.append(f"{part}: {i}: rule {c.get('rule')!r} not in rules")
    return bad


# ------------------------------------------------------------------ render
def _ab(v) -> str:
    return rt.NOT_IN if v is None else str(v).replace("INCONCLUSIVE", "I").replace(
        "NOT_REPRODUCED", "NR").replace("REPRODUCED", "R")


def _k3_rows(k3: dict) -> list[str]:
    L = ["| class | n | accepted | rate all (Wilson95) | decided | rate decided (Wilson95) | "
         "rejected | INCONCL. | FLAKY | NOT RUN |", "|---|---|---|---|---|---|---|---|---|---|"]
    for c, g in (k3.get("classes") or {}).items():
        dec = rt._sum(rt._g(g, "accepted"), rt._g(g, "rejected"))
        L.append(f"| {c} | {rt._g(g, 'n')} | {rt._g(g, 'accepted')} | "
                 f"{rr._num(rt._g(g, 'acceptance_rate'))} "
                 f"[{rr._ci(rt._g(g, 'acceptance_wilson95'))}] | {dec} | "
                 f"{rr._num(rt._g(g, 'acceptance_of_decided'))} "
                 f"[{rr._ci(rt._g(g, 'acceptance_of_decided_wilson95'))}] | "
                 f"{rt._g(g, 'rejected')} | {rt._g(g, 'INCONCLUSIVE')} | {rt._g(g, 'FLAKY')} | "
                 f"{rt._g(g, 'NOT RUN')} |")
    return L


def _k3_totals(k3: dict) -> str:
    t: dict[str, int] = {}
    for r in k3.get("rows") or []:
        t[r.get("outcome")] = t.get(r.get("outcome"), 0) + 1
    rs = sum(1 for r in k3.get("rows") or [] if (r.get("rerun") or {}).get("same") is True
             or r.get("rerun_same") is True)
    return (f"Outcomes over {len(k3.get('rows') or [])} mutants: "
            + "; ".join(f"{k} {v}" for k, v in sorted(t.items())) + f"; rerun SAME {rs}.")


def _matrix_lines(k1: dict) -> list[str]:
    m = k1.get("matrix") or []
    if not m:
        return [NOT_RUN + "."]
    tally: dict[str, int] = {}
    for e in m:
        for x in e["branches"]:
            tally[x["truth"]] = tally.get(x["truth"], 0) + 1
    L = [f"{len(m)} cases x {len(MATRIX)} branches; totals over the {sum(tally.values())} "
         "(case, branch) cells: " + "; ".join(f"{k}: {v}" for k, v in sorted(tally.items()))
         + ".", "", "| case | rerun SAME | " + " | ".join(MATRIX) + " |",
         "|---|---|" + "---|" * len(MATRIX)]
    for e in m:
        cells = {x["branch"]: f"{_ab(x['verdict'])} ({x['truth']})" for x in e["branches"]}
        L.append(f"| {e['sha12']} | {e.get('rerun_same')} | "
                 + " | ".join(cells.get(b, NOT_RUN) for b in MATRIX) + " |")
    tips = {}
    for e in m:
        for x in e["branches"]:
            tips.setdefault(x["branch"], x["sha"][:12])
    L += ["", "Branch tips: " + "; ".join(f"{b} {tips.get(b, '-')}" for b in MATRIX) + "."]
    return L


def render(a: dict, causes: dict) -> str:
    ch = all_changes(a)
    rules = causes.get("rules") or {}
    k1, k3, k1e, k3e = a["k1"], a["k3"], a["k1e1"], a["k3e1"]
    L = ["# HYBRID recalibration of the E1 sets (K1-56, K3-116, matrix) on the current logic", "",
         f"**{LABEL}.** Every number in this file carries that label: it was measured in a "
         "HYBRID tree (the current code with pg_claim_gate/sandbox.py from the E1 freeze). It "
         "speaks for the verdict logic (runner, oracles, guard, verify, verdict, calib) and "
         "never for containment. E1 resource limits apply (the E1 sandbox's Limits), not the "
         "round-3 defaults.", "",
         "Generated by calib/recal_hybrid.py render from the inputs below; do not edit. No "
         "figure is typed by hand; the only hand-written input is the cause file (one rule per "
         "changed case).", "", "## Inputs", "", "| input | path | sha256 |", "|---|---|---|"]
    for name, p in (("HYBRID K1 results", a["k1_path"]), ("HYBRID K3 results", a["k3_path"]),
                    ("E1 K1 baseline", a["k1e1_path"]), ("E1 K3 baseline", a["k3e1_path"]),
                    ("hybrid tree manifest", a["manifest"]), ("cause file", a["causes_path"])):
        L.append(f"| {name} | {p} | {_sha(p)[:16]} |")
    L += ["", f"Hybrid tree: {a['tree']}. HYBRID file: "
          + " ".join(ln.strip() for ln in a["hybrid_note"].splitlines()[:1]), ""]
    r1, e1 = rr._round(k1, 1), rr._round(k1e, 1)
    L += ["## Status", "", f"({LABEL})", "",
          f"K1: checked {rt._g(r1 or {}, 'checked')} of {rt._g(r1 or {}, 'cases')} in round 1 "
          f"(check + rerun, --trusted-regress); round 0 not run in the hybrid "
          f"(checked {rt._g(rr._round(k1, 0) or {}, 'checked')}).",
          f"K3: checked {rt._g(k3, 'checked')} of {rt._g(k3, 'mutants')}.",
          f"Matrix: {len(k1.get('matrix') or [])} cases." if k1.get("matrix") else
          "Matrix: NOT RUN."]
    L += ["", "## K1-56, round 1 (P7 table)", "", f"{LABEL}. Sample: "
          f"{(r1 or {}).get('sample', rt.NOT_IN)}.", ""] + (rr._k1_table(r1) if r1 else
                                                              [NOT_RUN])
    if r1:
        L += ["", f"fixed_by: {r1.get('fixed_by')}; per-build columns F^ "
              f"{r1['columns'].get('F^')}, F {r1['columns'].get('F')}; harness INCONCLUSIVE "
              f"{(r1.get('harness_inconclusive') or {})}; refused at run "
              f"{r1.get('refused_at_run')}; check wall s {r1.get('check_wall_s')}."]
    L += ["", "### E1 round 1, same table (E1 runs, current calib code; not HYBRID)", ""] + (
        rr._k1_table(e1) if e1 else [NOT_RUN])
    L += ["", "## K3-116 (P7 table: acceptance of false claims per class)", "", f"{LABEL}.", ""]
    L += _k3_rows(k3) + ["", _k3_totals(k3)] + rr._k3_table(k3)[-1:]
    L += ["", "### E1 K3, same table (not HYBRID)", ""] + _k3_rows(k3e) + ["", _k3_totals(k3e)]
    L += ["", "## Matrix (6 cases x 7 branches)", "", f"{LABEL}. Branch names resolve to the "
          "current origin tips, which moved since E1: a cell can change because the tip moved "
          "as well as because the logic changed.", ""] + _matrix_lines(k1)
    L += ["", "### E1 matrix (not HYBRID)", ""] + _matrix_lines(k1e)
    L += ["", "## DELTA vs E1 (case level)", "", f"{LABEL}. Change kinds for K1: outcome = "
          "(F^, F, fixed_by) differs from E1 round 1; class = summary evidence_class differs "
          "from the E1 verdict.json; rerun = rerun SAME differs. K3: (F^, F, fixed_by, outcome). "
          "Matrix: (verdict, truth) per cell. Rep columns: status/reason tallies per build, "
          "E1 -> HYBRID, from the verdict.json files.", ""]
    for part, title in (("k1", "K1"), ("k3", "K3"), ("matrix", "Matrix")):
        rows = ch[part]
        n = {"k1": len((r1 or {}).get("rows") or []), "k3": len(k3.get("rows") or []),
             "matrix": sum(len(e["branches"]) for e in k1.get("matrix") or [])}[part]
        L += [f"### {title}: {len(rows)} of {n} changed", ""]
        if not rows:
            continue
        if part == "matrix":
            L += ["| cell | E1 (tip, verdict, truth) | HYBRID (tip, verdict, truth) | rule | "
                  "cause |", "|---|---|---|---|---|"]
            for r in rows:
                c = (causes.get(part) or {}).get(r["id"]) or {}
                L.append(f"| {r['id']} | {' '.join(map(_ab, r['old']))} | "
                         f"{' '.join(map(_ab, r['new']))} | {c.get('rule', 'CAUSE MISSING')} | "
                         f"{c.get('why', '')} |")
        else:
            L += ["| case | kinds | E1 | HYBRID | F^ reps E1 -> HYBRID | F reps E1 -> HYBRID | "
                  "rule | cause |", "|---|---|---|---|---|---|---|---|"]
            for r in rows:
                c = (causes.get(part) or {}).get(r["id"]) or {}
                o, nw = "/".join(map(_ab, r["old"])), "/".join(map(_ab, r["new"]))
                if "cls" in r:
                    o += f" [{r['cls'][0]}]"
                    nw += f" [{r['cls'][1]}]"
                ev = r["ev"]
                L.append(f"| {r['id']} | {','.join(r['kinds'])} | {o} | {nw} | "
                         f"{ev['fixed_by^'][0]} -> {ev['fixed_by^'][1]} | "
                         f"{ev['fixed_by'][0]} -> {ev['fixed_by'][1]} | "
                         f"{c.get('rule', 'CAUSE MISSING')} | {c.get('why', '')} |")
        L.append("")
    used = sorted({c["rule"] for p in ("k1", "k3", "matrix")
                   for c in (causes.get(p) or {}).values()})
    L += ["## Rules that drove the changes", ""]
    for r in used:
        n = sum(1 for p in ("k1", "k3", "matrix") for c in (causes.get(p) or {}).values()
                if c["rule"] == r)
        L.append(f"- {r}: {rules[r]} ({n} case{'s' if n != 1 else ''})")
    L += ["", "## Not run here", ""] + [f"- {x}" for x in causes.get("not_run") or []]
    return rr._wrap_md(L)


# ------------------------------------------------------------------ cli
def _inputs(a) -> dict:
    d = {"k1_path": a.k1, "k3_path": a.k3, "k1e1_path": a.k1_e1, "k3e1_path": a.k3_e1,
         "k1_runs": a.k1_runs, "k3_runs": a.k3_runs, "k1e1_runs": a.k1_e1_runs,
         "k3e1_runs": a.k3_e1_runs, "tree": a.tree, "manifest": a.manifest,
         "causes_path": getattr(a, "causes", None)}
    d.update(k1=_jl(a.k1), k3=_jl(a.k3), k1e1=_jl(a.k1_e1), k3e1=_jl(a.k3_e1))
    with open(os.path.join(a.tree, "HYBRID")) as f:
        d["hybrid_note"] = f.read()
    return d


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="recal_hybrid.py")
    p.add_argument("cmd", choices=("changed", "render", "check"))
    p.add_argument("file", nargs="?")
    for k in ("k1", "k3", "k1-e1", "k3-e1", "k1-runs", "k3-runs", "k1-e1-runs", "k3-e1-runs",
              "tree", "manifest"):
        p.add_argument("--" + k, required=True)
    p.add_argument("--causes")
    p.add_argument("--out")
    a = p.parse_args(argv)
    inp = _inputs(a)
    if a.cmd == "changed":
        print(json.dumps(all_changes(inp), indent=1))
        return 0
    causes = _jl(a.causes) if a.causes else {}
    bad = cause_problems(all_changes(inp), causes)
    if bad:
        print("\n".join(bad), file=sys.stderr)
        return 1
    text = render(inp, causes)
    if a.cmd == "check":
        with open(a.file) as f:
            have = f.read()
        if have != text:
            sys.stdout.writelines(difflib.unified_diff(have.splitlines(True),
                                                       text.splitlines(True), a.file, "render"))
            return 1
        print(f"{a.file}: matches the rendering of the inputs")
        return 0
    if a.out:
        with open(a.out, "w") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
