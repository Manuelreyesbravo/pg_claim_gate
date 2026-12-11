#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo <manuelreyesbravo@gmail.com>
"""K2 report: our sent reports, re-measured by the gate (design-e2 8.10; round r26).

Rule, registered before any K2 verdict is read:
- Cells: calib/k2/selection.json threads[*].cells with scored true, no bisect, no patch (the
  base arms; patch arms are NOT RUN until the patch lanes run). Unscored cells are not counted.
- Reading of a cell: the verdict.json of its claim in <night>/runs/k2/<claim id>/, its build
  whose sha is the cell's measured_at. Missing file, signature not "signed" by
  verdict.signature_status (HMAC, this machine's key), claim sha256
  other than the selection's, or no such build: NOT RUN, with the reason.
- Expected a verdict word: agree when the build's verdict equals it. Expected "output:<sha12>":
  the build's signature when present (agree when equal); else, when the claim's
  oracle.expect_by_branch names that output at measured_at, REPRODUCED agrees and
  NOT_REPRODUCED disagrees.
- An observed FLAKY or INCONCLUSIVE (other than an expected one) goes to its own column, never
  agreement and never disagreement.
- Printed: cells agreeing / cells per thread and in total (never averaged), every disagreement
  and every FLAKY/INCONCLUSIVE/NOT RUN cell with its reading. Other nights given with --also are
  compared cell by cell (SAME / DIFF on the observed reading), never pooled.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import textwrap

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCHEMA = "pg_claim_gate/e2-report-k2/v1"


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _sig_status(doc: dict) -> str:
    """The gate's own check (HMAC with this machine's key), never the stored status field."""
    sys.path.insert(0, ROOT)
    from pg_claim_gate import verdict
    return verdict.signature_status(doc)


def cells(sel: dict) -> list:
    out = []
    for t, th in sel["threads"].items():
        for c in th["cells"]:
            if c.get("scored") and not c.get("bisect") and "patch" not in c:
                out.append(dict(c, thread=t))
    return out


def _claims(sel: dict) -> dict:
    return {c["id"]: c for c in sel["claims"]}


def read_cell(night: str, cell: dict, claim_row: dict, claim: dict) -> dict:
    """{observed, column, why} of one cell on one night."""
    p = os.path.join(night, "runs", "k2", cell["claim"], "verdict.json")
    if not os.path.isfile(p):
        return {"observed": None, "column": "NOT RUN", "why": "no verdict.json"}
    d = json.loads(open(p, "rb").read())
    st = _sig_status(d)
    if st != "signed":
        return {"observed": None, "column": "NOT RUN", "why": f"signature {st}"}
    if (d.get("claim") or {}).get("sha256") != claim_row["sha256"]:
        return {"observed": None, "column": "NOT RUN", "why": "claim sha256 is not the selection's"}
    b = next((x for x in d.get("builds") or [] if x.get("sha") == cell["measured_at"]), None)
    if b is None:
        return {"observed": None, "column": "NOT RUN", "why": "no build at measured_at"}
    exp, v = cell["expected"], b.get("verdict") or ""
    if exp.startswith("output:"):
        sig = b.get("signature")
        if sig:
            obs = sig
            agree = sig == exp
        else:
            ebb = (claim.get("oracle") or {}).get("expect_by_branch") or {}
            if ebb.get(cell["measured_at"]) != exp:
                return {"observed": v, "column": "NOT RUN",
                        "why": "no signature and the claim does not expect this output here"}
            obs = v
            if v not in ("REPRODUCED", "NOT_REPRODUCED"):
                return {"observed": v, "column": "FLAKY/INCONCLUSIVE", "why": b.get("reason", "")}
            agree = v == "REPRODUCED"
    else:
        obs = v
        if v != exp and v.startswith(("FLAKY", "INCONCLUSIVE")):
            return {"observed": v, "column": "FLAKY/INCONCLUSIVE", "why": b.get("reason", "")}
        agree = v == exp
    return {"observed": obs, "column": "agree" if agree else "disagree",
            "why": "" if agree else (b.get("reason") or ""),
            "code_sha256": (d.get("tool") or {}).get("code_sha256")}


def report(sel_path: str, night: str, also: list, generated_utc: str) -> dict:
    raw = open(sel_path, "rb").read()
    sel = json.loads(raw)
    rows = _claims(sel)
    claims = {}
    for cid, r in rows.items():
        cp = os.path.join(os.path.dirname(sel_path), r["file"])
        craw = open(cp, "rb").read()
        if _sha(craw) != r["sha256"]:
            raise SystemExit(f"{cid}: claim file is not its registered sha256")
        claims[cid] = json.loads(craw)
    out_rows, per = [], {}
    for c in cells(sel):
        rd = read_cell(night, c, rows[c["claim"]], claims[c["claim"]])
        others = {}
        for n in also:
            o = read_cell(n, c, rows[c["claim"]], claims[c["claim"]])
            others[os.path.basename(n.rstrip("/"))] = {
                "observed": o["observed"], "column": o["column"],
                "vs_primary": ("NOT RUN" if "NOT RUN" in (o["column"], rd["column"]) else
                               "SAME" if (o["observed"], o["column"]) == (rd["observed"],
                                                                          rd["column"])
                               else "DIFF")}
        out_rows.append({"thread": c["thread"], "claim": c["claim"], "label": c.get("label"),
                         "measured_at": c["measured_at"], "expected": c["expected"],
                         **rd, "also": others})
        e = per.setdefault(c["thread"], {"cells": 0, "agree": 0, "disagree": 0,
                                         "FLAKY/INCONCLUSIVE": 0, "NOT RUN": 0})
        e["cells"] += 1
        e[rd["column"]] += 1
    tot = {k: sum(e[k] for e in per.values()) for k in
           ("cells", "agree", "disagree", "FLAKY/INCONCLUSIVE", "NOT RUN")}
    return {"schema": SCHEMA, "generated_utc": generated_utc, "rule": __doc__.strip(),
            "selection": {"path": os.path.relpath(sel_path, ROOT), "sha256": _sha(raw)},
            "night": night, "also": also, "per_thread": per, "total": tot, "rows": out_rows}


def render(rep: dict) -> str:
    w = lambda s: textwrap.fill(s, 100)  # noqa: E731
    L = ["# K2: our sent reports, re-measured (base arms)", "",
         w(f"Selection `{rep['selection']['path']}` (sha256 `{rep['selection']['sha256']}`); "
           f"night `{os.path.basename(rep['night'].rstrip('/'))}`; generated "
           f"{rep['generated_utc']} by `calib/e2_k2_report.py`. Patch arms: NOT RUN (the patch "
           "lanes have not run)."), "",
         "| thread | cells | agree | disagree | FLAKY / INCONCLUSIVE | NOT RUN |",
         "|---|---:|---:|---:|---:|---:|"]
    for t, e in list(rep["per_thread"].items()) + [("total", rep["total"])]:
        L.append(f"| {t} | {e['cells']} | {e['agree']} | {e['disagree']} | "
                 f"{e['FLAKY/INCONCLUSIVE']} | {e['NOT RUN']} |")
    L += ["", "Never averaged across threads.", "",
          "## Every cell that does not agree", "",
          "| thread | claim | at | expected | observed | column | why |",
          "|---|---|---|---|---|---|---|"]
    for r in rep["rows"]:
        if r["column"] != "agree":
            L.append(f"| {r['thread']} | {r['claim']} | {r['measured_at'][:12]} | "
                     f"{r['expected']} | {r['observed'] or '-'} | {r['column']} | "
                     f"{(r['why'] or '-')[:80]} |")
    if rep["also"]:
        L += ["", "## Other nights, cell by cell (never pooled)", "",
              "| night | SAME | DIFF | NOT RUN |", "|---|---:|---:|---:|"]
        names = [os.path.basename(n.rstrip("/")) for n in rep["also"]]
        for n in names:
            vs = [r["also"][n]["vs_primary"] for r in rep["rows"]]
            L.append(f"| {n} | {vs.count('SAME')} | {vs.count('DIFF')} | {vs.count('NOT RUN')} |")
        for r in rep["rows"]:
            for n in names:
                if r["also"][n]["vs_primary"] == "DIFF":
                    L.append(w(f"- DIFF {n} {r['claim']} at {r['measured_at'][:12]}: "
                               f"{r['also'][n]['observed']} ({r['also'][n]['column']}) vs "
                               f"{r['observed']} ({r['column']})"))
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--selection", default=os.path.join(ROOT, "calib", "k2", "selection.json"))
    ap.add_argument("--night", required=True)
    ap.add_argument("--also", action="append", default=[])
    ap.add_argument("--out", required=True)
    ap.add_argument("--generated-utc", required=True)
    a = ap.parse_args(argv)
    if os.path.exists(a.out):
        print(f"refused: {a.out} exists (a report is never overwritten)", file=sys.stderr)
        return 2
    rep = report(os.path.abspath(a.selection), os.path.abspath(a.night),
                 [os.path.abspath(x) for x in a.also], a.generated_utc)
    os.makedirs(a.out)
    with open(os.path.join(a.out, "results.json"), "w") as fh:
        json.dump(rep, fh, indent=1, sort_keys=True)
        fh.write("\n")
    with open(os.path.join(a.out, "results.md"), "w") as fh:
        fh.write(render(rep))
    t = rep["total"]
    print(f"written {a.out}: agree {t['agree']} of {t['cells']}, disagree {t['disagree']}, "
          f"FLAKY/INCONCLUSIVE {t['FLAKY/INCONCLUSIVE']}, NOT RUN {t['NOT RUN']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
