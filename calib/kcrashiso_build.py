#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo <manuelreyesbravo@gmail.com>
"""kcrashiso (round r29c; hard/r29/diseno-r29.md E, decided by Manu 2026-12-07): the crash
oracle on the K1e2 slice (d) isolation claims.

Rule, static and fixed before any run of this set: kcrash's own selection criterion (the
commit message of F matches calib/kcrash/selection.json algorithm.criterion), applied to all 17
registered slice (d) claims; each selected claim is the registered calib/k1e2iso claim with
its oracle replaced by {"kind": "crash"} (the kcrash claim shape), id kcrashiso-<sha12>.
Registered AFTER slice (d) was read on night G: the report says so. Runs as slice (d) does
(calib/k1e2iso_run.py --set-dir calib/kcrashiso: fixed_by,fixed_by^, 10 reps,
--trusted-regress).

  python3 calib/kcrashiso_build.py show
  python3 calib/kcrashiso_build.py register --reason TEXT
"""
from __future__ import annotations

import argparse
import copy
import datetime
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import k1_build as K  # noqa: E402

ISO = os.path.join(HERE, "k1e2iso")
OUT = os.path.join(HERE, "kcrashiso")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def build(src: str) -> tuple:
    with open(os.path.join(HERE, "kcrash", "selection.json")) as f:
        crit = json.load(f)["algorithm"]["criterion"]
    rx = re.compile(crit.split("matches ", 1)[1])
    with open(os.path.join(ISO, "selection.json"), "rb") as f:
        iso_raw = f.read()
    with open(os.path.join(ISO, "registration.json")) as f:
        if json.load(f)["selection_sha256"] != _sha(iso_raw):
            raise SystemExit("calib/k1e2iso is not its registration: abort")
    ids = json.loads(iso_raw)["ids"]
    picked, excluded, claims = [], [], {}
    for cid in ids:
        with open(os.path.join(ISO, "claims", cid + ".json")) as f:
            claim = json.load(f)
        sha = claim["claimed"]["fixed_by"]
        msg = K.git(src, "log", "-1", "--format=%B", sha)
        kw = sorted({m.group(0).lower() for m in rx.finditer(msg)})
        if not kw:
            excluded.append({"id": cid, "why": "commit message does not match the criterion"})
            continue
        c = copy.deepcopy(claim)
        nid = "kcrashiso-" + sha[:12]
        c["id"] = nid
        c["title"] = f"crash oracle on {cid}"
        c["oracle"] = {"kind": "crash"}
        claims[nid + ".json"] = c
        picked.append({"id": nid, "base": cid, "keywords": kw})
    sel = {"schema": "pg_claim_gate/kcrashiso-selection/v1",
           "from": {"path": "calib/k1e2iso/selection.json", "sha256": _sha(iso_raw)},
           "criterion": crit, "criterion_from": "calib/kcrash/selection.json",
           "registered_after": "K1e2 slice (d) was read on night G 20261206T183742Z",
           "ids": [p["id"] for p in picked], "cases": picked, "excluded": excluded}
    return sel, claims


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cmd", choices=("show", "register"))
    ap.add_argument("--src", default=K.DEFAULT_SRC)
    ap.add_argument("--reason", default="")
    a = ap.parse_args(argv)
    sel, claims = build(a.src)
    print(f"kcrashiso: {len(sel['ids'])} of {len(sel['ids']) + len(sel['excluded'])} "
          f"selected: {[(c['base'][8:], c['keywords']) for c in sel['cases']]}")
    if a.cmd == "show":
        return 0
    if os.path.exists(OUT):
        print(f"{OUT} exists: a set is registered once", file=sys.stderr)
        return 2
    if not a.reason or "\n" in a.reason:
        print("pass a one-line --reason", file=sys.stderr)
        return 2
    os.makedirs(os.path.join(OUT, "claims"))
    hashes = {}
    for fn, c in sorted(claims.items()):
        body = K.dump(c)
        with open(os.path.join(OUT, "claims", fn), "wb") as f:
            f.write(body)
        hashes[fn] = _sha(body)
    sbody = K.dump(sel)
    with open(os.path.join(OUT, "selection.json"), "wb") as f:
        f.write(sbody)
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    reg = {"schema": "pg_claim_gate/k1e2iso-registration/v1", "registered_utc": utc,
           "selection_sha256": _sha(sbody), "claims": hashes}
    rbody = K.dump(reg)
    with open(os.path.join(OUT, "registration.json"), "wb") as f:
        f.write(rbody)
    with open(os.path.join(OUT, "registrations.log"), "a") as f:
        f.write("# utc\tregistration.json sha256\tselection.json sha256\treason\n")
        f.write(f"{utc}\t{_sha(rbody)}\t{_sha(sbody)}\t{a.reason}\n")
    print(f"registered {OUT}: {len(claims)} claims")
    return 0


if __name__ == "__main__":
    sys.exit(main())
