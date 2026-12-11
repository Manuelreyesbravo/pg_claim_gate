#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo <manuelreyesbravo@gmail.com>
"""Night comparison (round r26, decision 4 of hard/r26/decisiones-p7.md).

Registered before any case-by-case reading: for each campaign both nights ran, every case is
compared on its final result only: status, reason, first (idx, sha) and at (idx, sha), plus
steering_risk. A case is SAME when all of these are equal, DIFF otherwise; every DIFF is listed
with both readings. No threshold, no average, no pooled rate. A case one night lacks is NOT RUN
on that night and is neither SAME nor DIFF. A campaign whose results.json is missing, unfinished
or stopped is compared on the cases it finished, and the report says so.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import textwrap

SCHEMA = "pg_claim_gate/e2-night-compare/v1"
FIELDS = ("status", "reason", "first", "at", "steering_risk")


def _pt(v):
    if not isinstance(v, dict):
        return None
    return [v.get("idx"), v.get("sha")]


def reading(r: dict) -> dict:
    """The compared part of one bisect result (nothing else is read)."""
    return {"status": r.get("status"), "reason": r.get("reason") or "",
            "first": _pt(r.get("first")), "at": _pt(r.get("at")),
            "steering_risk": bool(r.get("steering_risk"))}


def load(night: str, campaign: str) -> dict:
    p = os.path.join(night, "runs", campaign, "runs", "results.json")
    if not os.path.isfile(p):
        return {"path": p, "present": False, "results": {}}
    with open(p, "rb") as fh:
        raw = fh.read()
    d = json.loads(raw)
    res = d.get("results") or {}
    return {"path": p, "present": True, "sha256": hashlib.sha256(raw).hexdigest(),
            "campaign_sha256": d.get("campaign_sha256"), "jobs": d.get("jobs"),
            "finished": d.get("finished"), "stopped": d.get("stopped"),
            "results": {k: reading(v) for k, v in res.items()}}


def compare(a: dict, b: dict) -> dict:
    ids = sorted(set(a["results"]) | set(b["results"]))
    rows, same, diff, nr = [], 0, 0, 0
    for i in ids:
        ra, rb = a["results"].get(i), b["results"].get(i)
        if ra is None or rb is None:
            v = "NOT RUN (" + ("first" if ra is None else "second") + " night)"
            nr += 1
        elif ra == rb:
            v = "SAME"
            same += 1
        else:
            v = "DIFF"
            diff += 1
        changed = [f for f in FIELDS if ra and rb and ra[f] != rb[f]]
        rows.append({"id": i, "verdict": v, "changed": changed, "a": ra, "b": rb})
    return {"same": same, "diff": diff, "not_run": nr, "n": len(ids), "rows": rows}


def report(night_a: str, night_b: str, campaigns: list, generated_utc: str) -> dict:
    out = {"schema": SCHEMA, "generated_utc": generated_utc, "rule": __doc__.strip(),
           "night_a": night_a, "night_b": night_b, "campaigns": {}}
    for c in campaigns:
        a, b = load(night_a, c), load(night_b, c)
        meta = {k: {x: s.get(x) for x in ("path", "present", "sha256", "campaign_sha256",
                                            "jobs", "finished", "stopped")}
                for k, s in (("a", a), ("b", b))}
        if not (a["present"] and b["present"]):
            out["campaigns"][c] = {"meta": meta, "compared": False,
                                   "why": "NOT RUN: results missing on "
                                          + ("both nights" if not (a["present"] or b["present"])
                                             else ("the first" if not a["present"]
                                                   else "the second") + " night")}
            continue
        out["campaigns"][c] = {"meta": meta, "compared": True, **compare(a, b)}
    return out


def _fmt(r) -> str:
    if r is None:
        return "-"
    s = r["status"] + (f"({r['reason']})" if r["reason"] else "")
    if r["first"]:
        s += f" first {r['first'][0]} {str(r['first'][1])[:12]}"
    if r["at"]:
        s += f" at {r['at'][0]} {str(r['at'][1])[:12]}"
    if r["steering_risk"]:
        s += " steering_risk"
    return s


def render(rep: dict) -> str:
    w = lambda t: textwrap.fill(t, 100)  # noqa: E731
    L = ["# Night comparison, case by case (round r26 rule)", "",
         w(f"First night `{rep['night_a']}`, second night `{rep['night_b']}`. Generated "
           f"{rep['generated_utc']} by `calib/e2_compare.py`."), "",
         w("Rule (registered before this reading): a case is SAME when status, reason, first, "
           "at and steering_risk are equal on both nights, DIFF otherwise; every DIFF is listed "
           "with both readings; no threshold, no average. A case missing on one night is NOT "
           "RUN there."), "",
         "| campaign | n | SAME | DIFF | NOT RUN | note |", "|---|---:|---:|---:|---:|---|"]
    for c, v in rep["campaigns"].items():
        if not v["compared"]:
            L.append(f"| {c} | - | - | - | - | {v['why']} |")
            continue
        note = []
        for k in ("a", "b"):
            m = v["meta"][k]
            if m["stopped"] or m["finished"] != m["jobs"]:
                note.append(f"{k}: finished {m['finished']} of {m['jobs']}, stopped "
                            f"{m['stopped'] or 'no'}")
        L.append(f"| {c} | {v['n']} | {v['same']} | {v['diff']} | {v['not_run']} | "
                 f"{'; '.join(note) or '-'} |")
    for c, v in rep["campaigns"].items():
        if not v["compared"]:
            continue
        L += ["", f"## {c}", "", "| case | verdict | changed | first night | second night |",
              "|---|---|---|---|---|"]
        for r in v["rows"]:
            if r["verdict"] == "SAME":
                continue
            L.append(f"| {r['id']} | {r['verdict']} | {', '.join(r['changed']) or '-'} | "
                     f"{_fmt(r['a'])} | {_fmt(r['b'])} |")
        L.append("")
        L.append(f"SAME cases ({v['same']}) are not listed one by one; results.json has them.")
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--first", required=True)
    ap.add_argument("--second", required=True)
    ap.add_argument("--campaign", action="append", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--generated-utc", required=True)
    a = ap.parse_args(argv)
    if os.path.exists(a.out):
        print(f"refused: {a.out} exists (a report is never overwritten)", file=sys.stderr)
        return 2
    rep = report(os.path.abspath(a.first), os.path.abspath(a.second), a.campaign,
                 a.generated_utc)
    os.makedirs(a.out)
    with open(os.path.join(a.out, "results.json"), "w") as fh:
        json.dump(rep, fh, indent=1, sort_keys=True)
        fh.write("\n")
    with open(os.path.join(a.out, "results.md"), "w") as fh:
        fh.write(render(rep))
    tot = {c: (v.get("same"), v.get("diff")) for c, v in rep["campaigns"].items()}
    print(f"written {a.out}: " + ", ".join(f"{c} SAME {s} DIFF {d}" for c, (s, d) in tot.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
