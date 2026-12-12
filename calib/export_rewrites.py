# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Campaign files of a public export whose claim paths were rewritten (EXPORT.md).

A campaign pins each claim by sha256 and names it by path; the journal and results.json of its
runs name the campaign by the sha256 of its bytes. The runs saw absolute paths on the machine they
ran on. The export makes those paths relative to the campaign's directory (`claims/<name>.json`,
the form e2_run.load_campaign resolves), which changes the campaign's bytes and not its jobs.

REWRITES.json (schema below), in the export directory, lists every rewritten campaign by its path
relative to that directory with the sha256 the runs saw (`sealed_sha256`) and the sha256 of the
exported bytes (`export_sha256`). campaign_sha256() returns the sealed sha256 for a listed file
whose bytes are the exported ones, and the plain sha256 otherwise. The exported bytes cannot be
checked against the sealed sha256 here: the original path prefix is not published.

    export_rewrites.py apply DIR     rewrite every campaign.json under DIR, write DIR/REWRITES.json
"""
from __future__ import annotations

import hashlib
import json
import os
import sys

SCHEMA = "pg_claim_gate/export-rewrites/v1"
NAME = "REWRITES.json"
RULE = ("each job's absolute claim path <campaign dir>/claims/<name>.json is written as "
        "claims/<name>.json; no other byte changes")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _listing(path: str):
    """(entry, rel) from the nearest REWRITES.json above path (at most 6 levels), else None."""
    d = os.path.dirname(os.path.abspath(path))
    for _ in range(6):
        p = os.path.join(d, NAME)
        if os.path.isfile(p):
            with open(p) as f:
                doc = json.load(f)
            if doc.get("schema") != SCHEMA:
                raise ValueError(f"{p}: schema must be {SCHEMA}")
            rel = os.path.relpath(os.path.abspath(path), d)
            e = (doc.get("files") or {}).get(rel)
            return (e, rel) if e else None
        nd = os.path.dirname(d)
        if nd == d:
            break
        d = nd
    return None


def campaign_sha256(path: str, raw: bytes | None = None) -> str:
    """The sha256 a campaign's runs name: the sealed one for a listed exported copy."""
    if raw is None:
        with open(path, "rb") as f:
            raw = f.read()
    got = _sha(raw)
    hit = _listing(path)
    if hit and hit[0].get("export_sha256") == got:
        return str(hit[0]["sealed_sha256"])
    return got


def rewrite(raw: bytes, camp_dir: str) -> bytes:
    """The exported bytes of one campaign: its absolute claim paths made relative. Refuses when
    the prefix appears anywhere else, or when undoing the rewrite does not give raw back."""
    prefix = (os.path.abspath(camp_dir).rstrip("/") + "/").encode()
    quoted = b'"' + prefix + b"claims/"
    n = raw.count(prefix)
    if n != raw.count(quoted):
        raise ValueError(f"{camp_dir}: the directory prefix appears outside claim paths")
    out = raw.replace(quoted, b'"claims/')
    if out.replace(b'"claims/', quoted) != raw:
        raise ValueError(f"{camp_dir}: the rewrite is not reversible")
    camp = json.loads(out)
    if any(not str(j.get("claim", "")).startswith("claims/") for j in camp.get("jobs") or []):
        raise ValueError(f"{camp_dir}: a claim path is not under the campaign's claims/")
    return out


def apply(root: str) -> dict:
    root = os.path.abspath(root)
    files = {}
    for d, _subs, names in sorted(os.walk(root)):
        if "campaign.json" not in names or os.path.basename(d) == "runs":
            continue
        p = os.path.join(d, "campaign.json")
        with open(p, "rb") as f:
            raw = f.read()
        if not os.path.isabs(str((json.loads(raw).get("jobs") or [{}])[0].get("claim", ""))):
            continue                      # already relative (or rewritten)
        out = rewrite(raw, d)
        with open(p + ".tmp", "wb") as f:
            f.write(out)
        os.replace(p + ".tmp", p)
        files[os.path.relpath(p, root)] = {"sealed_sha256": _sha(raw), "export_sha256": _sha(out)}
    rp = os.path.join(root, NAME)
    doc = {"schema": SCHEMA, "rule": RULE, "files": {}}
    if os.path.isfile(rp):
        with open(rp) as f:
            doc = json.load(f)
    doc["files"].update(files)
    doc["files"] = dict(sorted(doc["files"].items()))
    with open(rp, "w") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
        f.write("\n")
    return files


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "apply":
        sys.exit(__doc__)
    for k, v in apply(sys.argv[2]).items():
        print(k, v["sealed_sha256"][:12], "->", v["export_sha256"][:12])
