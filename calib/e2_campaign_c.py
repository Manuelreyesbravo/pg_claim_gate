# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Night C campaign writers (round r22; design-e2 7.3, 7.4, 8.5; e2-nights night C/D).

  e2_campaign.py blame-set --selection calib/k1e2/selection.json --out calib/k1e2/blame-set.json
    The registered K1e2-blame strict set (design-e2 7.4, D7: strict regex only). For every
    registered row (core_contrib and isolation), F's commit message is read from the origin
    (read only) and STRICT_RE is applied; the cited commits are resolved; the candidates are
    the resolved commits that are ancestors of F^ and on the registered grid. A row is eligible
    when there is exactly one candidate I and I~32 (32 grid commits before I) is on the grid.
    Every row is listed with its status (BLAME_STATUS). Isolation rows are listed but not run
    (the isolation runner, slice (d), is not there). Written once, before any direct bisect.

  e2_campaign.py blame --selection ... --set calib/k1e2/blame-set.json --cases calib/k1e2v3/cases
      --out DIR [--only SHA12 ...] [--grid-cache DIR] [--name NAME]
    One direct bisect per eligible core row: lo = I~32 (old side, NR or FA expected), hi = F^
    (R known from the two-point), cap 16, two F-free bound moves, N = 3. The claim has
    claimed.fixed_by and claimed.blame removed (DIR/claims/<sha12>.json, pinned). I, F and the
    indices are kept in 'truth' for the report only.

  e2_campaign.py k3-bisect --k3 calib/k3e2/selection.json --cost-model ... --out DIR
      --mode trusted|steering [--only ID ...] [--name NAME]
    K3-bisect (design-e2 8.5) from the REGISTERED K3e2 selection (status REGISTERED and the
    last line of calib/k3e2/registrations.log naming its sha256): mode trusted takes the 48
    cases whose trusted_regress is true (run with --trusted-regress), mode steering the 12
    steering cases (trusted_regress false, run WITHOUT the flag, e2-nights night C). Inverse
    bisects over each case's registered bounds; claims copied to DIR/claims and pinned. Both
    modes run with --calib-unsourced-ok (round r24: the tautological, never_fires and steering
    claims are partial by construction). --only keeps the named case ids of the mode (the smoke
    test's pilot, round r24); an unknown id refuses.

  e2_campaign.py sensitivity --selection ... --set calib/k1e2/inverse-set.json --cost-model ...
      --cases calib/k1e2v3/cases --out DIR [--name NAME]
    Design-e2 7.3's pre-registered sensitivity: SENS_N = 16 cases of the inverse set, the first
    by sha256 of F's 40-hex text (ascending, as the K3e2 pool is ordered); each with its own
    window, F at offset a = 1 + int(sha256(F), 16) mod 1023: lo = idx(F) - a, hi = lo + W,
    clamped to the grid (recorded). No window is shared by construction.

Every refusal exits 2 with nothing written.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess

import e2_campaign as EC

BLAME_SET_SCHEMA = "pg_claim_gate/k1e2-blame-set/v1"
STRICT_RE_TEXT = r"\bcommits?\s+([0-9a-f]{7,40})\b"
STRICT_RE = re.compile(STRICT_RE_TEXT, re.I)
GOOD_BACK = 32
BLAME_STATUS = ("eligible", "no_citation", "unresolved", "not_ancestor", "off_grid",
                "several_on_grid", "good_bound_off_grid")
BLAME_RULE = (
    "design-e2 7.4, D7 strict set: STRICT_RE (case-insensitive) on F's full commit message; "
    "cited hashes deduplicated in order and resolved on the origin; candidates = resolved "
    "commits that are ancestors of F^ and on the registered grid; eligible = exactly one "
    "candidate I and I~32 on the grid; bounds lo = I~32 (old), hi = F^ (new); isolation rows "
    "are listed, not run (no isolation runner)")
SENS_N = 16
SENS_RULE = (
    "design-e2 7.3 sensitivity: the 16 inverse-set cases with the smallest sha256 of F's "
    "40-hex text; offset a = 1 + int(sha256(F), 16) mod 1023; lo = idx(F) - a, hi = lo + W, "
    "clamped to [0, last]")


def _git(origin: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", origin, *args], capture_output=True, text=True,
                          timeout=60)


def blame_row(origin: str, grid, kind: str, row: dict) -> dict:
    sha = row["sha"]
    out = {"kind": kind, "rank": row.get("rank"), "sha": sha, "sha12": sha[:12],
           "cited": [], "resolved": [], "candidates": [], "status": "no_citation",
           "I": None, "I_idx": None, "good": None, "good_idx": None}
    msg = _git(origin, "log", "-1", "--format=%B", sha)
    if msg.returncode != 0:
        raise ValueError(f"{sha[:12]}: cannot read its message from the origin")
    out["cited"] = list(dict.fromkeys(STRICT_RE.findall(msg.stdout)))
    if not out["cited"]:
        return out
    for h in out["cited"]:
        r = _git(origin, "rev-parse", "--verify", "-q", h + "^{commit}")
        if r.returncode == 0:
            out["resolved"].append(r.stdout.strip())
    out["resolved"] = list(dict.fromkeys(out["resolved"]))
    if not out["resolved"]:
        out["status"] = "unresolved"
        return out
    anc = [c for c in out["resolved"]
           if _git(origin, "merge-base", "--is-ancestor", c, sha + "^").returncode == 0]
    if not anc:
        out["status"] = "not_ancestor"
        return out
    for c in anc:
        try:
            out["candidates"].append({"sha": c, "idx": grid.idx(c)})
        except (KeyError, ValueError):
            pass
    if not out["candidates"]:
        out["status"] = "off_grid"
        return out
    if len(out["candidates"]) > 1:
        out["status"] = "several_on_grid"
        return out
    i = out["candidates"][0]["idx"]
    out["I"], out["I_idx"] = out["candidates"][0]["sha"], i
    if i - GOOD_BACK < 0:
        out["status"] = "good_bound_off_grid"
        return out
    out["good"], out["good_idx"] = grid.at(i - GOOD_BACK), i - GOOD_BACK
    out["status"] = "eligible"
    return out


def blame_set(selection: dict, selection_sha256: str, grid, origin: str) -> dict:
    g = EC._check_grid(selection, grid)
    rows = [blame_row(origin, grid, "core", r) for r in selection.get("core_contrib") or []]
    rows += [blame_row(origin, grid, "isolation", r) for r in selection.get("isolation") or []]
    count = {}
    for r in rows:
        count[f"{r['kind']}.{r['status']}"] = count.get(f"{r['kind']}.{r['status']}", 0) + 1
    return {"schema": BLAME_SET_SCHEMA,
            "selection": {"sha256": selection_sha256},
            "grid": {k: g.get(k) for k in ("root", "tip", "sha256")},
            "regex": STRICT_RE_TEXT, "good_back": GOOD_BACK, "rule": BLAME_RULE,
            "count": dict(sorted(count.items())),
            "eligible_core": [r["sha12"] for r in rows
                              if r["kind"] == "core" and r["status"] == "eligible"],
            "eligible_isolation_not_run": [r["sha12"] for r in rows if r["kind"] == "isolation"
                                           and r["status"] == "eligible"],
            "rows": rows}


def strip_claimed(claim: dict, keys=("fixed_by", "blame")) -> dict:
    out = json.loads(json.dumps(claim))
    for k in keys:
        (out.get("claimed") or {}).pop(k, None)
    return out


def blame_campaign(selection: dict, selection_sha256: str, bset: dict, bset_sha256: str,
                   cases_dir: str, grid, claims_dir: str, *, name: str, only=None,
                   selection_path: str = "", set_path: str = "") -> tuple:
    if bset.get("schema") != BLAME_SET_SCHEMA:
        raise ValueError(f"set schema must be {BLAME_SET_SCHEMA}")
    if (bset.get("selection") or {}).get("sha256") != selection_sha256:
        raise ValueError("the blame set is not of this selection (sha256)")
    g = EC._check_grid(selection, grid)
    core = {r.get("rank"): r for r in selection.get("core_contrib") or []}
    rows = [r for r in bset.get("rows") or [] if r.get("kind") == "core"
            and r.get("status") == "eligible"]
    if [r["sha12"] for r in rows] != list(bset.get("eligible_core") or []):
        raise ValueError("the blame set's eligible list does not match its rows")
    if only:
        unknown = sorted(set(only) - {r["sha12"] for r in rows})
        if unknown:
            raise ValueError(f"--only: not eligible in the blame set: {', '.join(unknown)}")
        rows = [r for r in rows if r["sha12"] in set(only)]
    if not rows:
        raise ValueError("no eligible case")
    jobs, files = [], {}
    for r in rows:
        row = core.get(r["rank"])
        if row is None or row.get("sha") != r["sha"]:
            raise ValueError(f"set rank {r['rank']} is not the selection's row")
        _, raw, claim = EC._row_claim(row, cases_dir, selection_sha256)
        t = grid.idx(r["sha"])
        i = grid.idx(r["I"])
        if i != r["I_idx"] or grid.at(i - GOOD_BACK) != r["good"]:
            raise ValueError(f"{r['sha12']}: I or I~{GOOD_BACK} is not where the set says")
        lo, hi = i - GOOD_BACK, t - 1
        if not lo < hi:
            raise ValueError(f"{r['sha12']}: empty window {lo}..{hi}")
        data = EC._dump(strip_claimed(claim))
        cpath = os.path.join(os.path.abspath(claims_dir), f"{r['sha12']}.json")
        files[cpath] = data
        jobs.append({"id": f"blame-{r['sha12']}", "type": "bisect", "direction": "direct",
                     "rank": r["rank"], "claim": cpath,
                     "claim_sha256": hashlib.sha256(data).hexdigest(),
                     "lo": grid.at(lo), "hi": grid.at(hi), "cap": EC.INVERSE_CAP,
                     "bound_moves": EC.INVERSE_BOUND_MOVES, "reps": EC.INVERSE_REPS,
                     "truth": {"F": r["sha"], "t": t, "I": r["I"], "I_idx": i,
                               "lo_idx": lo, "hi_idx": hi,
                               "claim_with_fixed_by_sha256": hashlib.sha256(raw).hexdigest()}})
    camp = {"schema": EC.CAMPAIGN_SCHEMA, "name": name, "flavor": "cassert",
            "registered_from": {"selection": selection_path, "sha256": selection_sha256,
                                "blame_set": {"path": set_path, "sha256": bset_sha256},
                                "rows": "blame set, eligible core" + (" (--only)" if only
                                                                      else ""),
                                "count": len(jobs)},
            "grid": {"root": g.get("root"), "tip": g.get("tip"), "sha256": g.get("sha256"),
                     "W": int(g.get("W", 1024)), "min_last": int(g.get("min_last", 64))},
            "jobs": jobs}
    return camp, files


def _registered_k3(k3: dict, k3_sha256: str, log_path: str) -> None:
    if not str(k3.get("status") or "").startswith("REGISTERED"):
        raise ValueError(f"the K3e2 selection is not registered (status {k3.get('status')!r})")
    try:
        with open(log_path) as f:
            lines = [ln for ln in f.read().splitlines() if ln and not ln.startswith("#")]
    except OSError:
        raise ValueError(f"{log_path}: no registrations log") from None
    if not lines or lines[-1].split("\t")[1:2] != [k3_sha256]:
        raise ValueError("the K3e2 selection is not the last registration")


def k3_campaign(k3: dict, k3_sha256: str, log_path: str, cost: dict, cost_sha256: str, grid,
                claims_dir: str, root: str, *, mode: str, name: str, k3_path: str = "",
                cost_path: str = "", only=None) -> tuple:
    if mode not in ("trusted", "steering"):
        raise ValueError("mode is trusted or steering")
    _registered_k3(k3, k3_sha256, log_path)
    if cost.get("schema") != EC.COST_MODEL_SCHEMA:
        raise ValueError(f"cost model schema must be {EC.COST_MODEL_SCHEMA}")
    g = k3.get("grid") or {}
    if grid.sha256 != g.get("sha256"):
        raise ValueError("the grid is not the K3e2 selection's")
    cases = (k3.get("k3_bisect") or {}).get("cases") or []
    want_trusted = mode == "trusted"
    picked = [c for c in cases if bool(c.get("trusted_regress")) is want_trusted]
    if mode == "steering" and any(c.get("class") != "steering" for c in picked):
        raise ValueError("a case without --trusted-regress that is not a steering case")
    if mode == "trusted" and any(c.get("class") == "steering" for c in picked):
        raise ValueError("a steering case marked trusted_regress")
    if only:                         # round r24: the smoke test's one-case pilot
        unknown = sorted(set(only) - {c["id"] for c in picked})
        if unknown:
            raise ValueError(f"--only: not a case of mode {mode}: {', '.join(unknown)}")
        picked = [c for c in picked if c["id"] in set(only)]
    jobs, files = [], {}
    for c in picked:
        p = os.path.join(root, c["file"])
        with open(p, "rb") as f:
            data = f.read()
        if hashlib.sha256(data).hexdigest() != c["claim_sha256"]:
            raise ValueError(f"{c['id']}: claim file is not its registered sha256")
        b = c["bounds"]
        if grid.idx(b["old"]) != b["old_idx"] or grid.idx(b["new"]) != b["new_idx"]:
            raise ValueError(f"{c['id']}: bounds are not on the grid where registered")
        cpath = os.path.join(os.path.abspath(claims_dir), f"{c['id']}.json")
        files[cpath] = data
        jobs.append({"id": c["id"], "type": "bisect", "direction": "inverse", "claim": cpath,
                     "claim_sha256": c["claim_sha256"], "lo": b["old"], "hi": b["new"],
                     "cap": EC.INVERSE_CAP, "bound_moves": EC.INVERSE_BOUND_MOVES,
                     "reps": EC.INVERSE_REPS,
                     "truth": {k: c.get(k) for k in ("class", "subclass", "expected", "base",
                                                     "true_F_idx")}})
    camp = {"schema": EC.CAMPAIGN_SCHEMA, "name": name, "flavor": "cassert",
            "registered_from": {"k3e2": {"path": k3_path, "sha256": k3_sha256},
                                "rows": f"k3_bisect, mode {mode}" + (" (--only)" if only
                                                                     else ""),
                                "count": len(jobs)},
            "grid": {"root": g.get("root"), "tip": g.get("tip"), "sha256": g.get("sha256"),
                     "W": int(g.get("W", 1024))},
            "cost_model": {"builds_per_case": cost["builds_per_case"],
                           "wall_s_per_case": cost["wall_s_per_case"],
                           "path": cost_path, "sha256": cost_sha256},
            "jobs": jobs}
    return camp, files


def sens_key(F: str) -> int:
    return int(hashlib.sha256(F.encode()).hexdigest(), 16)


def sensitivity_campaign(selection: dict, selection_sha256: str, inv: dict, inv_sha256: str,
                         cost: dict, cost_sha256: str, cases_dir: str, grid, claims_dir: str, *,
                         name: str, selection_path: str = "", set_path: str = "",
                         cost_path: str = "") -> tuple:
    if inv.get("schema") != EC.INVERSE_SET_SCHEMA:
        raise ValueError(f"set schema must be {EC.INVERSE_SET_SCHEMA}")
    if (inv.get("selection") or {}).get("sha256") != selection_sha256:
        raise ValueError("the inverse set is not of this selection (sha256)")
    if cost.get("schema") != EC.COST_MODEL_SCHEMA:
        raise ValueError(f"cost model schema must be {EC.COST_MODEL_SCHEMA}")
    g = EC._check_grid(selection, grid)
    W = int(g.get("W", 1024))
    core = {r.get("rank"): r for r in selection.get("core_contrib") or []}
    entries = sorted(inv.get("bisect") or [], key=lambda e: sens_key(e["sha"]))[:SENS_N]
    if len(entries) < SENS_N:
        raise ValueError(f"the inverse set has fewer than {SENS_N} cases")
    last = grid.n - 1
    jobs, files = [], {}
    for e in entries:
        row = core.get(e.get("rank"))
        if row is None or row.get("sha") != e.get("sha"):
            raise ValueError(f"set rank {e.get('rank')} is not the selection's row")
        _, raw, claim = EC._row_claim(row, cases_dir, selection_sha256)
        sha, s12 = row["sha"], row["sha12"]
        t = grid.idx(sha)
        a = 1 + sens_key(sha) % 1023
        lo0, hi0 = t - a, t - a + W
        lo, hi = max(0, lo0), min(last, hi0)
        if not (lo <= t - 1 and hi >= t):
            raise ValueError(f"{s12}: window {lo}..{hi} does not hold the transition")
        data = EC._dump(EC.strip_fixed_by(claim))
        cpath = os.path.join(os.path.abspath(claims_dir), f"{s12}.json")
        files[cpath] = data
        alo, ahi = grid.block_window(t, W, int(g.get("min_last", 64)))
        jobs.append({"id": f"sens-{s12}", "type": "bisect", "direction": "inverse",
                     "rank": row.get("rank"), "claim": cpath,
                     "claim_sha256": hashlib.sha256(data).hexdigest(),
                     "lo": grid.at(lo), "hi": grid.at(hi), "cap": EC.INVERSE_CAP,
                     "bound_moves": EC.INVERSE_BOUND_MOVES, "reps": EC.INVERSE_REPS,
                     "truth": {"F": sha, "t": t, "a": a, "lo_idx": lo, "hi_idx": hi,
                               "clamped": (lo, hi) != (lo0, hi0),
                               "aligned": {"lo_idx": alo, "hi_idx": ahi},
                               "claim_with_fixed_by_sha256": hashlib.sha256(raw).hexdigest()}})
    camp = {"schema": EC.CAMPAIGN_SCHEMA, "name": name, "flavor": "cassert",
            "registered_from": {"selection": selection_path, "sha256": selection_sha256,
                                "inverse_set": {"path": set_path, "sha256": inv_sha256},
                                "rows": "sensitivity subset", "rule": SENS_RULE,
                                "count": len(jobs)},
            "grid": {"root": g.get("root"), "tip": g.get("tip"), "sha256": g.get("sha256"),
                     "W": W, "min_last": int(g.get("min_last", 64))},
            "cost_model": {"builds_per_case": cost["builds_per_case"],
                           "wall_s_per_case": cost["wall_s_per_case"],
                           "path": cost_path, "sha256": cost_sha256},
            "jobs": jobs}
    return camp, files
