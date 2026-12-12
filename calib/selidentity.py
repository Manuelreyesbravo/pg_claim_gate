# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Selection identity of a registered calibration selection (round 10, D10-SEL).

A selection is identified by its cases and their eligibility: every top-level field and
every algorithm field except METADATA_FIELDS. Those two record provenance, not which case is
in: psqlguard_sha256 is the guard AT REGISTRATION (build_selection writes today's) and
claim_layout describes how a case is laid out as a claim (E2 documents layout v2 while K1
stays v1 by design, vueltas-e2.md 202-206). When only they differ, the rebuild is the same
selection and each differing field is reported BY NAME (a WARN line in the kit summary,
never hidden, never a failure). Any other difference, a case, its eligibility, an exclusion
or another algorithm field, is a different selection: the comparison fails.

Stdlib only; no state. compare() needs the registered file's raw bytes and the canonical
dump of the selection builder, so "identical" means byte for byte."""
from __future__ import annotations

import copy
import json

METADATA_FIELDS = ("psqlguard_sha256", "claim_layout")


def compare(registered_raw: bytes, rebuilt: dict, dump) -> dict:
    """{"identical": bool, "drift": {field: [registered, rebuilt]}, "differs": [names]}.
    identical: the rebuilt selection, with only the METADATA_FIELDS set back to the registered
    values, dumps to registered_raw byte for byte. differs: the top-level keys (and
    algorithm.<key>) that differ beyond METADATA_FIELDS; empty when identical."""
    reg = json.loads(registered_raw)
    ra, na = reg.get("algorithm") or {}, rebuilt.get("algorithm") or {}
    drift = {f: [ra.get(f), na.get(f)] for f in METADATA_FIELDS if ra.get(f) != na.get(f)}
    patched = copy.deepcopy(rebuilt)
    pa = patched.setdefault("algorithm", {})
    for f in drift:
        if f in ra:
            pa[f] = ra[f]
        else:
            pa.pop(f, None)
    identical = dump(patched) == registered_raw
    differs = [k for k in sorted(set(reg) | set(patched)) if k != "algorithm"
               and reg.get(k) != patched.get(k)]
    differs += [f"algorithm.{k}" for k in sorted(set(ra) | set(pa)) if ra.get(k) != pa.get(k)]
    if not identical and not differs:
        differs = ["(serialisation)"]
    return {"identical": identical, "drift": drift, "differs": differs if not identical else []}


def drift_text(drift: dict) -> str:
    """One line naming each drifted metadata field (registered -> rebuilt, 12 chars each)."""
    def short(v):
        return "absent" if v is None else str(v)[:12]
    return "; ".join(f"algorithm.{f} registered {short(a)} rebuilt {short(b)}"
                     for f, (a, b) in sorted(drift.items()))
