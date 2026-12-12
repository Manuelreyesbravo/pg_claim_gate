#!/usr/bin/env python3
# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Campaign writer: a registered K1e2 selection -> an e2_run campaign.json (e2-nights G2).

  e2_campaign.py twopoint --selection calib/k1e2/selection.json --range 56:128 \\
      --out DIR [--cases calib/k1e2/cases] [--grid-cache DIR] [--name NAME]

Writes DIR/campaign.json (schema pg_claim_gate/campaign/v1) with one two-point job per row of
core_contrib[a:b]: bug_at = the grid predecessor of F (F's first parent; the grid is the
first-parent history), clean_at = F = claimed.fixed_by. Each job pins its claim file by sha256
(absolute path, so the campaign may live outside the tree, for example in a kit stamp). Every
row is checked against the registration first: the claim exists, its notes carry the
selection's sha256, its fixed_by is the row's sha, F is on the registered grid (whose sha256
must equal selection.grid.sha256) and has a parent there. Any failed check refuses the whole
campaign (exit 2): rows are never dropped silently. DIR/campaign.json must not exist yet.

Round r19 (night B, design-e2 7.3 and 9.7), three more commands:

  e2_campaign.py inverse-set --selection calib/k1e2/selection.json \\
      --twopoint-report REPORT/results.json --out calib/k1e2/inverse-set.json
    The registered set of the K1e2 inverse bisect: the cases whose two-point fixed_by is
    CONFIRMED in one finished two-point report of this selection (e2_report.py twopoint), and
    the rest as not bisected with their two-point status. The report and the selection are
    pinned by sha256. It is written once, before any inverse bisect runs.

  e2_campaign.py cost-model --pilot-verdict NIGHT/pilots/inverse-bisect/verdict/verdict.json \\
      --twopoint-journal NIGHT/runs/k1e2-twopoint/runs/journal.jsonl \\
      --out calib/k1e2/inverse-cost-model.json
    The 9.7 cost model in slot-seconds. e2-nights.md: "the pilot's measured build and check
    times replace the model numbers". builds_per_case stays the design's model (9.1: about 670
    builds for about 114 cases); the times are measured:
      build_s = (pilot wall_s - pilot steps_used x pilot mean check runs_s) / pilot builds_used
      check_s = mean runs_s over the distinct checks of the two-point journal
      wall_s_per_case = builds_per_case x build_s + pilot steps_used x check_s
    Every input number and both source files' sha256 are written next to the result.

  e2_campaign.py inverse --selection calib/k1e2/selection.json \\
      --set calib/k1e2/inverse-set.json --cost-model calib/k1e2/inverse-cost-model.json \\
      --cases calib/k1e2v3/cases --out DIR [--only SHA12 ...] [--grid-cache DIR] [--name NAME]
    One inverse bisect job per case of the set (design-e2 7.3): window (lo, hi) =
    grid.block_window(idx(F), W, min_last) of the registered grid, cap 16, F-free bound moves
    (2), N = 3. The bisect gets the claim with claimed.fixed_by removed: that claim is written
    to DIR/claims/<sha12>.json and pinned by sha256. F, its index and its offset in the block
    are kept in the job's 'truth' entry for the report only; e2_run passes nothing of it to the
    bisect. --only keeps the named cases (the smoke test's one-case campaign); an unknown name
    refuses.

Exit codes: 0 written, 2 refused input.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import statistics
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for _p in (ROOT, HERE):             # round r22: calib/ too (e2_campaign_c, run with -I)
    if _p not in sys.path:
        sys.path.insert(0, _p)

CAMPAIGN_SCHEMA = "pg_claim_gate/campaign/v1"
INVERSE_SET_SCHEMA = "pg_claim_gate/k1e2-inverse-set/v1"
COST_MODEL_SCHEMA = "pg_claim_gate/cost-model/v1"
TWOPOINT_REPORT_SCHEMA = "pg_claim_gate/e2-report-twopoint/v1"
# design-e2 9.1 (model): about 670 distinct builds for about 114 cases with aligned windows
MODEL_BUILDS, MODEL_CASES = 670, 114
# design-e2 7.3: cap 16 steps, F-free bound moves (4.3: two per side), N = 3 per probe
INVERSE_CAP, INVERSE_BOUND_MOVES, INVERSE_REPS = 16, 2, 3


def _range(s: str) -> tuple[int, int]:
    try:
        a, b = (int(x) for x in s.split(":", 1))
    except ValueError:
        raise ValueError(f"--range must be A:B, got {s!r}") from None
    if not 0 <= a < b:
        raise ValueError(f"--range {s}: need 0 <= A < B")
    return a, b


def _sel_sha(claim: dict):
    notes = claim.get("notes") or "{}"
    try:
        n = json.loads(notes) if isinstance(notes, str) else notes
    except ValueError:
        return None
    return n.get("selection_sha256") if isinstance(n, dict) else None


def _read_json(path: str) -> tuple:
    """(document, sha256 of the file's bytes)."""
    with open(path, "rb") as f:
        raw = f.read()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def _dump(doc) -> bytes:
    return (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode()


def _write_new(path: str, data: bytes) -> str:
    """Write PATH atomically; it must not exist yet. Returns the sha256 written."""
    if os.path.exists(path):
        raise ValueError(f"{path} exists: a written registration is never rewritten")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
    return hashlib.sha256(data).hexdigest()


def _check_grid(selection: dict, grid) -> dict:
    g = selection.get("grid") or {}
    if g.get("sha256") and getattr(grid, "sha256", None) != g["sha256"]:
        raise ValueError(f"grid sha256 {str(getattr(grid, 'sha256', ''))[:12]} != registered "
                         f"{str(g['sha256'])[:12]}")
    return g


def _row_claim(row: dict, cases_dir: str, selection_sha256: str) -> tuple:
    """(path, raw bytes, claim) of a selection row's claim, checked against the registration."""
    sha, s12 = row.get("sha"), row.get("sha12")
    if not (isinstance(sha, str) and len(sha) == 40 and sha[:12] == s12):
        raise ValueError(f"row {row.get('rank')}: bad sha/sha12")
    path = os.path.abspath(os.path.join(cases_dir, f"{s12}.json"))
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        raise ValueError(f"row {row.get('rank')} {s12}: claim not readable ({e})") from None
    claim = json.loads(raw)
    if _sel_sha(claim) != selection_sha256:
        raise ValueError(f"{path}: selection_sha256 is not the registered selection")
    if (claim.get("claimed") or {}).get("fixed_by") != sha:
        raise ValueError(f"{path}: claimed.fixed_by != the registered row's sha")
    return path, raw, claim


def twopoint_campaign(selection: dict, selection_sha256: str, cases_dir: str, rows: tuple,
                      grid, *, name: str, selection_path: str = "") -> dict:
    """Pure apart from reading the claim files. rows = (a, b) over selection['core_contrib']."""
    core = selection.get("core_contrib")
    if not isinstance(core, list):
        raise ValueError("selection has no core_contrib list")
    a, b = rows
    if b > len(core):
        raise ValueError(f"range {a}:{b} is past the {len(core)} registered rows")
    g = _check_grid(selection, grid)
    jobs = []
    for row in core[a:b]:
        path, raw, _ = _row_claim(row, cases_dir, selection_sha256)
        sha, s12 = row["sha"], row["sha12"]
        try:
            t = grid.idx(sha)
        except (KeyError, ValueError):
            raise ValueError(f"{s12} is not on the grid") from None
        if t < 1:
            raise ValueError(f"{s12} has no parent on the grid")
        jobs.append({"id": f"tp-{s12}", "type": "twopoint", "rank": row.get("rank"),
                     "claim": path, "claim_sha256": hashlib.sha256(raw).hexdigest(),
                     "bug_at": grid.at(t - 1), "clean_at": sha})
    return {"schema": CAMPAIGN_SCHEMA, "name": name, "flavor": "cassert",
            "registered_from": {"selection": selection_path, "sha256": selection_sha256,
                                "rows": f"core_contrib[{a}:{b}]", "count": len(jobs)},
            "grid": {"root": g.get("root"), "tip": g.get("tip"), "sha256": g.get("sha256")},
            "jobs": jobs}


# ------------------------------------------------------------------ round r19: night B
def inverse_set(selection: dict, selection_sha256: str, report: dict, report_sha256: str, *,
                selection_path: str = "", report_path: str = "") -> dict:
    """design-e2 7.3 'Set' from one finished two-point report of this selection. Pure."""
    if report.get("schema") != TWOPOINT_REPORT_SCHEMA:
        raise ValueError(f"report schema must be {TWOPOINT_REPORT_SCHEMA}")
    if (report.get("selection") or {}).get("sha256") != selection_sha256:
        raise ValueError("the two-point report is not of this selection (sha256)")
    camp = report.get("campaign") or {}
    if camp.get("stopped") or not camp.get("count") or camp.get("finished") != camp.get("count"):
        raise ValueError("the two-point campaign of the report did not finish every job")
    cases = report.get("cases")
    if not isinstance(cases, list) or len(cases) != camp["count"]:
        raise ValueError("the report's cases do not match its campaign's job count")
    core = {r.get("rank"): r for r in selection.get("core_contrib") or []}
    bis, rest, seen = [], [], set()
    for c in sorted(cases, key=lambda c: c.get("rank", -1)):
        rank = c.get("rank")
        row = core.get(rank)
        if rank in seen:
            raise ValueError(f"rank {rank} appears twice in the report")
        seen.add(rank)
        if row is None or row.get("sha12") != c.get("case"):
            raise ValueError(f"report rank {rank} {c.get('case')} is not the selection's row")
        e = {"rank": rank, "sha": row["sha"], "sha12": row["sha12"],
             "twopoint": c.get("fixed_by"), "F": c.get("F"), "F^": c.get("F^")}
        (bis if c.get("fixed_by") == "CONFIRMED" else rest).append(e)
    if not bis:
        raise ValueError("no CONFIRMED case in the report: nothing to bisect")
    return {"schema": INVERSE_SET_SCHEMA,
            "design": "design-e2 7.3 Set: the cases whose two-point fixed_by is CONFIRMED; the "
                      "rest are listed as not bisected, with their two-point status",
            "selection": {"path": selection_path, "sha256": selection_sha256},
            "twopoint_report": {"path": report_path, "sha256": report_sha256,
                                "campaign": camp.get("name"),
                                "campaign_sha256": camp.get("sha256"),
                                "claim_layouts": report.get("claim_layouts"),
                                "generated_utc": report.get("generated_utc")},
            "count": {"bisect": len(bis), "not_bisected": len(rest)},
            "bisect": bis, "not_bisected": rest}


def cost_model(pilot: dict, pilot_sha256: str, journal_lines, journal_sha256: str, *,
               pilot_path: str = "", journal_path: str = "") -> dict:
    """design-e2 9.7 cost model in slot-seconds (module docstring). Pure."""
    try:
        bis = pilot["claimed_vs_measured"]["fixed_upstream"]["bisect"]
        steps, fresh = int(bis["steps_used"]), int(bis["builds_used"])
        wall = float(pilot["wall_s"])
    except (KeyError, TypeError, ValueError):
        raise ValueError("the pilot verdict has no fixed_upstream bisect with steps_used, "
                         "builds_used and wall_s") from None
    if bis.get("direction") != "inverse" or bis.get("status") != "FOUND":
        raise ValueError("the pilot's bisect is not an inverse bisect that ended FOUND")
    runs = [float(b["runs_s"]) for b in pilot.get("builds") or []
            if isinstance(b, dict) and isinstance(b.get("runs_s"), (int, float))]
    if steps < 1 or fresh < 1 or not runs:
        raise ValueError("the pilot measured no fresh build or no check")
    pilot_check_s = statistics.mean(runs)
    build_s = (wall - steps * pilot_check_s) / fresh
    if build_s <= 0:
        raise ValueError(f"derived build_s {build_s:.1f} <= 0")
    checks = {}
    for ln in journal_lines:
        ln = ln.strip()
        if not ln:
            continue
        try:
            rec = json.loads(ln)
        except ValueError:
            continue                            # a torn last line: e2_run cuts it the same way
        o = rec.get("obs") if isinstance(rec, dict) else None
        if isinstance(o, dict) and o.get("check"):
            checks[o["check"]] = float(o.get("runs_s") or 0.0)
    if not checks:
        raise ValueError("the two-point journal holds no check")
    check_s = statistics.mean(checks.values())
    bpc = MODEL_BUILDS / MODEL_CASES
    wpc = bpc * build_s + steps * check_s
    return {"schema": COST_MODEL_SCHEMA,
            "rule": "design-e2 9.7: after the first 20 inverse-bisect cases, mean builds/case "
                    "or wall/case above 2x this model stops the campaign cleanly; cost only",
            "builds_per_case": round(bpc, 3), "wall_s_per_case": round(wpc, 1),
            "derivation": {
                "builds_per_case": f"design-e2 9.1 model {MODEL_BUILDS} builds / "
                                   f"{MODEL_CASES} cases (unchanged: e2-nights.md replaces "
                                   "times, not counts)",
                "build_s": "(pilot wall_s - pilot steps_used x pilot mean check runs_s) / "
                           "pilot builds_used",
                "check_s": "mean runs_s over the distinct checks of the two-point journal",
                "wall_s_per_case": "builds_per_case x build_s + pilot steps_used x check_s",
                "pilot_wall_s": wall, "pilot_steps_used": steps, "pilot_builds_used": fresh,
                "pilot_check_runs_s": [round(x, 3) for x in runs],
                "pilot_mean_check_s": round(pilot_check_s, 3),
                "build_s": round(build_s, 2), "twopoint_checks": len(checks),
                "check_s": round(check_s, 2)},
            "sources": {"pilot_verdict": {"path": pilot_path, "sha256": pilot_sha256},
                        "twopoint_journal": {"path": journal_path, "sha256": journal_sha256}}}


def strip_fixed_by(claim: dict) -> dict:
    """design-e2 7.3: the bisect gets the claim with claimed.fixed_by removed."""
    c = json.loads(json.dumps(claim))
    (c.get("claimed") or {}).pop("fixed_by", None)
    return c


def inverse_campaign(selection: dict, selection_sha256: str, inv: dict, inv_sha256: str,
                     cost: dict, cost_sha256: str, cases_dir: str, grid, claims_dir: str, *,
                     name: str, only=None, selection_path: str = "", set_path: str = "",
                     cost_path: str = "") -> tuple:
    """(campaign, {path: bytes} of the stripped claims). Pure apart from reading claims."""
    if inv.get("schema") != INVERSE_SET_SCHEMA:
        raise ValueError(f"set schema must be {INVERSE_SET_SCHEMA}")
    if (inv.get("selection") or {}).get("sha256") != selection_sha256:
        raise ValueError("the inverse set is not of this selection (sha256)")
    if cost.get("schema") != COST_MODEL_SCHEMA or not all(
            isinstance(cost.get(k), (int, float)) and not isinstance(cost.get(k), bool)
            and cost[k] > 0 for k in ("builds_per_case", "wall_s_per_case")):
        raise ValueError("the cost model needs builds_per_case and wall_s_per_case > 0")
    g = _check_grid(selection, grid)
    W, min_last = int(g.get("W", 1024)), int(g.get("min_last", 64))
    core = {r.get("rank"): r for r in selection.get("core_contrib") or []}
    entries = inv.get("bisect")
    if not isinstance(entries, list) or not entries:
        raise ValueError("the inverse set has no case to bisect")
    if only:
        names = {e.get("sha12") for e in entries}
        unknown = sorted(set(only) - names)
        if unknown:
            raise ValueError(f"--only: not in the inverse set: {', '.join(unknown)}")
        entries = [e for e in entries if e.get("sha12") in set(only)]
    jobs, files = [], {}
    for e in entries:
        row = core.get(e.get("rank"))
        if row is None or row.get("sha") != e.get("sha"):
            raise ValueError(f"set rank {e.get('rank')} is not the selection's row")
        _, raw, claim = _row_claim(row, cases_dir, selection_sha256)
        sha, s12 = row["sha"], row["sha12"]
        try:
            t = grid.idx(sha)
        except (KeyError, ValueError):
            raise ValueError(f"{s12} is not on the grid") from None
        lo, hi = grid.block_window(t, W, min_last)
        data = _dump(strip_fixed_by(claim))
        cpath = os.path.join(os.path.abspath(claims_dir), f"{s12}.json")
        files[cpath] = data
        jobs.append({"id": f"inv-{s12}", "type": "bisect", "direction": "inverse",
                     "rank": row.get("rank"), "claim": cpath,
                     "claim_sha256": hashlib.sha256(data).hexdigest(),
                     "lo": grid.at(lo), "hi": grid.at(hi), "cap": INVERSE_CAP,
                     "bound_moves": INVERSE_BOUND_MOVES, "reps": INVERSE_REPS,
                     # for the report only: e2_run.build_jobs never reads 'truth'
                     "truth": {"F": sha, "t": t, "lo_idx": lo, "hi_idx": hi, "offset": t - lo,
                               "claim_with_fixed_by_sha256": hashlib.sha256(raw).hexdigest()}})
    camp = {"schema": CAMPAIGN_SCHEMA, "name": name, "flavor": "cassert",
            "registered_from": {"selection": selection_path, "sha256": selection_sha256,
                                "inverse_set": {"path": set_path, "sha256": inv_sha256},
                                "rows": "inverse set" + (" (--only)" if only else ""),
                                "count": len(jobs)},
            "grid": {"root": g.get("root"), "tip": g.get("tip"), "sha256": g.get("sha256"),
                     "W": W, "min_last": min_last},
            "cost_model": {"builds_per_case": cost["builds_per_case"],
                           "wall_s_per_case": cost["wall_s_per_case"],
                           "path": cost_path, "sha256": cost_sha256},
            "jobs": jobs}
    return camp, files


def _load_grid(selection: dict, cache_dir):
    from pg_claim_gate import grid as gridmod
    g = selection.get("grid") or {}
    return gridmod.load_grid(g.get("root"), g.get("tip"), cache_dir=cache_dir)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="kind", required=True)
    t = sub.add_parser("twopoint")
    t.add_argument("--selection", required=True)
    t.add_argument("--range", required=True)
    t.add_argument("--out", required=True)
    t.add_argument("--cases", default=None, help="default: <selection dir>/cases")
    t.add_argument("--grid-cache", default=None)
    t.add_argument("--name", default=None)
    s = sub.add_parser("inverse-set")
    s.add_argument("--selection", required=True)
    s.add_argument("--twopoint-report", required=True)
    s.add_argument("--out", required=True)
    c = sub.add_parser("cost-model")
    c.add_argument("--pilot-verdict", required=True)
    c.add_argument("--twopoint-journal", required=True)
    c.add_argument("--out", required=True)
    i = sub.add_parser("inverse")
    i.add_argument("--selection", required=True)
    i.add_argument("--set", required=True)
    i.add_argument("--cost-model", required=True)
    i.add_argument("--cases", required=True)
    i.add_argument("--out", required=True)
    i.add_argument("--only", nargs="+", default=None)
    i.add_argument("--grid-cache", default=None)
    i.add_argument("--name", default=None)
    # round r22 (night C): calib/e2_campaign_c.py
    b = sub.add_parser("blame-set")
    b.add_argument("--selection", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--grid-cache", default=None)
    bl = sub.add_parser("blame")
    bl.add_argument("--selection", required=True)
    bl.add_argument("--set", required=True)
    bl.add_argument("--cases", required=True)
    bl.add_argument("--out", required=True)
    bl.add_argument("--only", nargs="+", default=None)
    bl.add_argument("--grid-cache", default=None)
    bl.add_argument("--name", default=None)
    k = sub.add_parser("k3-bisect")
    k.add_argument("--k3", required=True)
    k.add_argument("--cost-model", required=True)
    k.add_argument("--mode", required=True, choices=("trusted", "steering"))
    k.add_argument("--out", required=True)
    k.add_argument("--only", nargs="+", default=None)     # round r24: the smoke test's pilot
    k.add_argument("--grid-cache", default=None)
    k.add_argument("--name", default=None)
    se = sub.add_parser("sensitivity")
    se.add_argument("--selection", required=True)
    se.add_argument("--set", required=True)
    se.add_argument("--cost-model", required=True)
    se.add_argument("--cases", required=True)
    se.add_argument("--out", required=True)
    se.add_argument("--grid-cache", default=None)
    se.add_argument("--name", default=None)
    a = ap.parse_args(argv)
    import e2_campaign_c as C
    try:
        if a.kind == "blame-set":
            sel, ssha = _read_json(a.selection)
            from pg_claim_gate import builds
            doc = C.blame_set(sel, ssha, _load_grid(sel, a.grid_cache), builds._origin())
            h = _write_new(a.out, _dump(doc))
            print(f"blame set {a.out} sha256 {h}: {json.dumps(doc['count'], sort_keys=True)}")
            return 0
        if a.kind == "k3-bisect":
            out = os.path.join(a.out, "campaign.json")
            if os.path.exists(out):
                raise ValueError(f"{out} exists: a written campaign is never rewritten")
            k3, ksha = _read_json(a.k3)
            cost, csha = _read_json(a.cost_model)
            from pg_claim_gate import grid as gridmod
            g = k3.get("grid") or {}
            grid = gridmod.load_grid(g.get("root"), g.get("tip"), cache_dir=a.grid_cache)
            camp, files = C.k3_campaign(
                k3, ksha, os.path.join(os.path.dirname(os.path.abspath(a.k3)),
                                       "registrations.log"),
                cost, csha, grid, os.path.join(a.out, "claims"), ROOT, mode=a.mode,
                name=a.name or f"k3e2-bisect-{a.mode}", k3_path=os.path.abspath(a.k3),
                cost_path=os.path.abspath(a.cost_model), only=a.only)
            return _write_campaign(a.out, camp, files, f"K3-bisect jobs (mode {a.mode})")
        if a.kind == "inverse-set":
            sel, ssha = _read_json(a.selection)
            rep, rsha = _read_json(a.twopoint_report)
            doc = inverse_set(sel, ssha, rep, rsha, selection_path=a.selection,
                              report_path=os.path.abspath(a.twopoint_report))
            h = _write_new(a.out, _dump(doc))
            print(f"inverse set {a.out} sha256 {h}: {doc['count']['bisect']} to bisect, "
                  f"{doc['count']['not_bisected']} not bisected")
            return 0
        if a.kind == "cost-model":
            pv, psha = _read_json(a.pilot_verdict)
            with open(a.twopoint_journal, "rb") as f:
                jraw = f.read()
            doc = cost_model(pv, psha, jraw.decode().splitlines(),
                             hashlib.sha256(jraw).hexdigest(),
                             pilot_path=os.path.abspath(a.pilot_verdict),
                             journal_path=os.path.abspath(a.twopoint_journal))
            h = _write_new(a.out, _dump(doc))
            print(f"cost model {a.out} sha256 {h}: builds_per_case {doc['builds_per_case']}, "
                  f"wall_s_per_case {doc['wall_s_per_case']}")
            return 0
        out = os.path.join(a.out, "campaign.json")
        if os.path.exists(out):
            raise ValueError(f"{out} exists: a written campaign is never rewritten")
        with open(a.selection, "rb") as f:
            raw = f.read()
        sel = json.loads(raw)
        ssha = hashlib.sha256(raw).hexdigest()
        grid = _load_grid(sel, a.grid_cache)
        if a.kind == "blame":
            bset, bsha = _read_json(a.set)
            camp, files = C.blame_campaign(
                sel, ssha, bset, bsha, a.cases, grid, os.path.join(a.out, "claims"),
                name=a.name or "k1e2-blame", only=a.only,
                selection_path=os.path.abspath(a.selection), set_path=os.path.abspath(a.set))
            return _write_campaign(a.out, camp, files, "direct bisect jobs (K1e2-blame)")
        if a.kind == "sensitivity":
            inv, isha = _read_json(a.set)
            cost, csha = _read_json(a.cost_model)
            camp, files = C.sensitivity_campaign(
                sel, ssha, inv, isha, cost, csha, a.cases, grid, os.path.join(a.out, "claims"),
                name=a.name or "k1e2-sensitivity", selection_path=os.path.abspath(a.selection),
                set_path=os.path.abspath(a.set), cost_path=os.path.abspath(a.cost_model))
            return _write_campaign(a.out, camp, files, "inverse bisect jobs (sensitivity)")
        if a.kind == "twopoint":
            rows = _range(a.range)
            cases = a.cases or os.path.join(os.path.dirname(os.path.abspath(a.selection)),
                                            "cases")
            camp = twopoint_campaign(sel, ssha, cases, rows, grid,
                                     name=a.name or f"k1e2-twopoint-{rows[0]}-{rows[1]}",
                                     selection_path=os.path.abspath(a.selection))
            files = {}
            what = f"two-point jobs ({camp['registered_from']['rows']})"
        else:
            inv, isha = _read_json(a.set)
            cost, csha = _read_json(a.cost_model)
            camp, files = inverse_campaign(
                sel, ssha, inv, isha, cost, csha, a.cases, grid, os.path.join(a.out, "claims"),
                name=a.name or "k1e2-inverse", only=a.only,
                selection_path=os.path.abspath(a.selection), set_path=os.path.abspath(a.set),
                cost_path=os.path.abspath(a.cost_model))
            what = (f"inverse bisect jobs (cost model {camp['cost_model']['builds_per_case']} "
                    f"builds, {camp['cost_model']['wall_s_per_case']} s per case)")
    except (ValueError, OSError, KeyError) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    return _write_campaign(a.out, camp, files, what)


def _write_campaign(out_dir: str, camp: dict, files: dict, what: str) -> int:
    out = os.path.join(out_dir, "campaign.json")
    os.makedirs(out_dir, exist_ok=True)
    for path, data in sorted(files.items()):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path + ".tmp", "wb") as f:
            f.write(data)
        os.replace(path + ".tmp", path)
    tmp = out + ".tmp"
    with open(tmp, "w") as f:
        json.dump(camp, f, indent=1, sort_keys=True)
        f.write("\n")
    os.replace(tmp, out)
    with open(out, "rb") as f:
        print(f"campaign {out} sha256 {hashlib.sha256(f.read()).hexdigest()}: "
              f"{len(camp['jobs'])} {what}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
