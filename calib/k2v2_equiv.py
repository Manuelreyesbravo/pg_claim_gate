#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo <manuelreyesbravo@gmail.com>
"""K2v2 equivalence (round r26, decision 9): the sent json110 script (with \\gset) and its K2v2
rewrite, run by plain psql on one install, each in a fresh database of one throwaway cluster,
as the sent script ran (no ON_ERROR_STOP); EQUAL when both print the same ORACLE lines byte for
byte (at least one) and the same server ERROR lines, else DIFFERENT
or ERROR with the reason. It compares the two scripts with each other only; it never reads the
expected outputs of calib/k2 (those are the K2 measurement, a separate run of the gate).
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import k2v2_build as B  # noqa: E402

SCHEMA = "pg_claim_gate/k2v2-equivalence/v1"


def script(claim: dict) -> str:
    rep = claim["reproducer"]
    return "".join(s if s.endswith("\n") else s + "\n"
                   for s in list(rep.get("setup") or []) + list(rep["steps"]))


def _env(bindir: str) -> dict:
    """The install's own libpq, never another one on the loader path."""
    return dict(os.environ, LD_LIBRARY_PATH=os.path.join(os.path.dirname(bindir), "lib"))


def run_psql(bindir: str, sock: str, db: str, text: str, timeout: int = 60) -> tuple[int, str]:
    subprocess.run([os.path.join(bindir, "createdb"), "-h", sock, "-U", "postgres", db],
                   check=True, capture_output=True, timeout=timeout, env=_env(bindir))
    # as the sent script ran: psql goes on after an ERROR (no ON_ERROR_STOP); the ORACLE line
    # reports what the statements before it did
    p = subprocess.run([os.path.join(bindir, "psql"), "-X", "-q", "-At",
                        "-h", sock, "-U", "postgres", "-d", db], input=text, text=True,
                       capture_output=True, timeout=timeout, env=_env(bindir))
    return p.returncode, p.stdout + ("\n" + p.stderr if p.stderr else "")


def oracle_lines(out: str) -> list:
    return [ln for ln in out.splitlines() if ln.startswith("ORACLE ")]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--install", required=True, help="an install prefix (bin/, share/)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--work", required=True, help="scratch dir for the throwaway cluster")
    a = ap.parse_args(argv)
    if os.path.exists(a.out):
        print(f"refused: {a.out} exists", file=sys.stderr)
        return 2
    bindir = os.path.join(os.path.abspath(a.install), "bin")
    sel_raw = _rb(os.path.join(B.K2, "selection.json"))
    sel = json.loads(sel_raw)
    os.makedirs(a.work, exist_ok=True)
    work = tempfile.mkdtemp(prefix="k2v2-eq-", dir=a.work)
    data, sock = os.path.join(work, "data"), work
    res = {}
    ver = subprocess.run([os.path.join(bindir, "postgres"), "--version"], capture_output=True,
                         text=True, env=_env(bindir)).stdout.strip()
    subprocess.run([os.path.join(bindir, "initdb"), "-D", data, "-A", "trust", "-U", "postgres",
                    "--no-sync"], check=True, capture_output=True, env=_env(bindir))
    subprocess.run([os.path.join(bindir, "pg_ctl"), "-D", data, "-l", os.path.join(work, "log"),
                    "-o", f"-c listen_addresses='' -k {sock} -c fsync=off", "-w", "start"],
                   check=True, capture_output=True, env=_env(bindir))
    try:
        for i, r in enumerate(x for x in sel["claims"] if x["thread"] == "json110"):
            craw = _rb(os.path.join(B.K2, r["file"]))
            if B._sha(craw) != r["sha256"]:
                raise SystemExit(f"{r['id']}: claim file is not its registered sha256")
            c = json.loads(craw)
            c2 = B.rewrite_claim(c)
            rc1, o1 = run_psql(bindir, sock, f"orig{i}", script(c))
            rc2, o2 = run_psql(bindir, sock, f"rewr{i}", script(c2))
            l1, l2 = oracle_lines(o1), oracle_lines(o2)
            e1 = [ln for ln in o1.splitlines() if ln.startswith("ERROR:")]
            e2 = [ln for ln in o2.splitlines() if ln.startswith("ERROR:")]
            if rc1 or rc2:
                v, why = "ERROR", f"psql rc {rc1}/{rc2}: " + (o1 if rc1 else o2)[-300:]
            elif e1 != e2:
                v, why = "DIFFERENT", f"server errors differ: {e1!r} vs {e2!r}"[:300]
            elif not l1:
                v, why = "ERROR", "no ORACLE line from the sent script"
            elif l1 == l2:
                v, why = "EQUAL", ""
            else:
                v, why = "DIFFERENT", f"{l1!r} vs {l2!r}"[:300]
            res[r["id"]] = {"verdict": v, "why": why, "original": l1, "rewritten": l2,
                            "server_errors": e1,
                            "claim_sha256": r["sha256"], "rewritten_sha256": B._sha(B.dump(c2))}
    finally:
        subprocess.run([os.path.join(bindir, "pg_ctl"), "-D", data, "-m", "fast", "-w", "stop"],
                       capture_output=True, env=_env(bindir))
        shutil.rmtree(work, ignore_errors=True)
    doc = {"schema": SCHEMA, "rule": __doc__.strip(),
           "utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "install": {"prefix": os.path.abspath(a.install), "version": ver},
           "k2_selection_sha256": hashlib.sha256(sel_raw).hexdigest(), "claims": res,
           "count": {v: sum(x["verdict"] == v for x in res.values())
                     for v in ("EQUAL", "DIFFERENT", "ERROR")}}
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
        f.write("\n")
    print(f"written {a.out}: {doc['count']} on {ver}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
