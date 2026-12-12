#!/usr/bin/env python3
# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo <manuelreyesbravo@gmail.com>
"""K2v2 (round r26, decision 9): the json110 repro6 claims of calib/k2 without \\gset.

The sent script stores three values with \\gset (n_idx, n_seq, used) and reads them back as
psql variables; the gate refuses that in default mode (NEW-R13-1). K2v2 keeps every statement
of the registered calib/k2 claim and changes only that: a `SELECT <expr> AS <v> ... \\gset`
step becomes `CREATE TEMP TABLE k2v_<v> AS SELECT <expr> AS <v> ...;`, and every :'<v>' becomes
(SELECT format('%s', <v>) FROM k2v_<v>), which is psql's text form of the value (format %s uses
the type's output function, so a boolean prints t/f as \\gset stored it). Cells, expected
outputs and citations are the calib/k2 cells of the same case, renamed. A claim enters the set
only when calib/k2v2_equiv.py found its ORACLE line equal to the original's on one install
(equivalence of the two scripts; it never reads the expected output).
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
K2 = os.path.join(HERE, "k2")
K2V2 = os.path.join(HERE, "k2v2")
SCHEMA = "pg_claim_gate/k2v2-selection/v1"
VARS = ("n_idx", "n_seq", "used")
_GSET = re.compile(r"\A\s*SELECT\s+(?P<body>.*?)\s+AS\s+(?P<v>\w+)(?P<rest>.*?)\s*\\gset\s*\Z",
                   re.S | re.I)
_REF = re.compile(r":'(\w+)'")


def _rb(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def dump(obj) -> bytes:
    return (json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode()


def rewrite_step(s: str) -> tuple[str, list]:
    """(new step, what changed) for one step; refuses anything it does not recognise."""
    done = []
    m = _GSET.match(s)
    if "\\gset" in s:
        if not m or m.group("v") not in VARS or "," in m.group("body").split(" FROM ")[0] \
                and m.group("v") != "used":
            raise ValueError(f"unrecognised \\gset step: {s[:80]!r}")
        s = (f"CREATE TEMP TABLE k2v_{m.group('v')} AS SELECT {m.group('body')} AS "
             f"{m.group('v')}{m.group('rest')};\n")
        done.append(f"\\gset {m.group('v')} -> temp table k2v_{m.group('v')}")
    for v in sorted(set(_REF.findall(s))):
        if v not in VARS:
            raise ValueError(f"unknown psql variable :'{v}'")
        done.append(f":'{v}' -> temp table k2v_{v}")
    s = _REF.sub(lambda mm: f"(SELECT format('%s', {mm.group(1)}) FROM k2v_{mm.group(1)})", s)
    return s, done


def rewrite_claim(c: dict) -> dict:
    out = json.loads(json.dumps(c))
    out["id"] = c["id"].replace("k2-json110-", "k2v2-json110-", 1)
    out["title"] = c["title"] + " (r26: \\gset written as temp tables)"
    steps, changes = [], {}
    for i, s in enumerate(c["reproducer"]["steps"]):
        new, done = rewrite_step(s)
        steps.append(new)
        if done:
            changes[i] = done
    if not changes:
        raise ValueError(f"{c['id']}: nothing to rewrite")
    out["reproducer"]["steps"] = steps
    for p in out.get("provenance") or []:
        if p.get("part") == "steps" and p.get("index") in changes:
            p["reason"] += "; r26 rewrite (decision 9): " + ", ".join(changes[p["index"]])
    return out


def build(equiv_path: str) -> tuple[dict, dict]:
    from pg_claim_gate import psqlguard, verify
    raw = _rb(os.path.join(K2, "selection.json"))
    sel = json.loads(raw)
    eq_raw = _rb(equiv_path)
    eq = json.loads(eq_raw)
    if eq.get("k2_selection_sha256") != _sha(raw):
        raise ValueError("the equivalence run is not of this calib/k2 selection")
    files, rows, cells, excluded = {}, [], [], []
    for r in sel["claims"]:
        if r["thread"] != "json110":
            continue
        craw = _rb(os.path.join(K2, r["file"]))
        if _sha(craw) != r["sha256"]:
            raise ValueError(f"{r['id']}: claim file is not its registered sha256")
        c2 = rewrite_claim(json.loads(craw))
        e = (eq.get("claims") or {}).get(r["id"]) or {}
        if e.get("rewritten_sha256") != _sha(dump(c2)):
            raise ValueError(f"{r['id']}: the equivalence run checked another rewrite")
        if e.get("verdict") != "EQUAL":
            excluded.append({"id": c2["id"], "why": f"equivalence {e.get('verdict')}: "
                             f"{e.get('why', '')}"[:300]})
            continue
        errs = verify.validate_claim(c2)
        if errs:
            raise ValueError(f"{c2['id']}: schema errors {errs[:5]}")
        g = psqlguard.check_reproducer(c2["reproducer"], mode="default")
        if not g.ok:
            excluded.append({"id": c2["id"], "why": f"guard: {g.reason}"[:300]})
            continue
        rel = f"claims/{c2['id']}.json"
        files[rel] = dump(c2)
        rows.append({"thread": "json110", "id": c2["id"], "file": rel,
                     "sha256": _sha(files[rel]), "from": {"id": r["id"], "sha256": r["sha256"]},
                     "check_reproducer": {"ok": g.ok, "reason": g.reason}})
        for cell in sel["threads"]["json110"]["cells"]:
            if cell["claim"] == r["id"]:
                cells.append(dict(cell, claim=c2["id"]))
    out = {"schema": SCHEMA, "title": "K2v2: json110 repro6 without \\gset (round r26)",
           "status": "REGISTERED (round r26, decision 9)", "rule": __doc__.strip(),
           "from": {"selection": "calib/k2/selection.json", "sha256": _sha(raw)},
           "equivalence": {"path": os.path.relpath(equiv_path, ROOT), "sha256": _sha(eq_raw),
                           "install": eq.get("install")},
           "threads": {"json110": {"mail": sel["threads"]["json110"]["mail"],
                                   "claims": [x["id"] for x in rows], "cells": cells}},
           "claims": rows, "excluded": excluded,
           "counts": {"claims": len(rows), "excluded": len(excluded),
                      "scored_runnable_now": sum(1 for c in cells if c.get("scored")
                                                 and "patch" not in c)}}
    return out, files


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("rewrites")
    r = sub.add_parser("register")
    r.add_argument("--equiv", required=True)
    r.add_argument("--reason", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "rewrites":
        sel = json.loads(_rb(os.path.join(K2, "selection.json")))
        for r in sel["claims"]:
            if r["thread"] == "json110":
                c2 = rewrite_claim(json.load(open(os.path.join(K2, r["file"]))))
                print(r["id"], _sha(dump(c2)))
        return 0
    if os.path.exists(os.path.join(K2V2, "registrations.log")):
        print("refused: calib/k2v2 is registered already (a new set, never a re-registration)",
              file=sys.stderr)
        return 2
    sel, files = build(os.path.abspath(a.equiv))
    data = dump(sel)
    os.makedirs(os.path.join(K2V2, "claims"))
    for rel, body in files.items():
        with open(os.path.join(K2V2, rel), "wb") as f:
            f.write(body)
    with open(os.path.join(K2V2, "selection.json"), "wb") as f:
        f.write(data)
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(os.path.join(K2V2, "registrations.log"), "w") as f:
        f.write(f"{utc}\t{_sha(data)}\t{a.reason}\n")
    print(f"registered calib/k2v2: {sel['counts']} sha256 {_sha(data)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
