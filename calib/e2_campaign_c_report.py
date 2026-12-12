# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""E2 calibration reports of night C (round r23): the 7.3 sensitivity and K1e2-blame (7.4).

  e2_report.py sensitivity --dir <sensitivity campaign> --aligned-dir <k1e2-inverse campaign>
      --out <dir> [--inverse-set FILE] [--claims DIR] [--aligned-claims DIR]
  e2_report.py blame --dir <blame campaign> --out <dir> [--blame-set FILE] [--claims DIR]
      [--origin DIR]

Written and frozen before any result of night C was read. Each reads its campaign's
campaign.json, runs/journal.jsonl, runs/results.json and every check file the journal names,
checks them exactly as the inverse report does (e2_inverse_report.load_runs, replay_runs,
checked_result: campaign sha256, check files, every bisect replayed from the journal alone and
compared with results.json cost aside, bisect.replay_consistent), and writes <out>/results.json
and <out>/results.md. Any mismatch refuses: exit 2, nothing written. Neither chooses a metric,
threshold or subset beyond design-e2 7.3 and 7.4; the presentation choices are fixed here.

Sensitivity (design-e2 7.3, "both exactness values are printed"):
- The jobs must be the 16 cases e2_campaign_c.sensitivity_campaign derives from the registered
  inverse set (smallest sha256 of F's 40-hex text), each truth recomputed from the grid: t =
  idx(F), a = 1 + int(sha256(F), 16) mod 1023, lo = t - a, hi = lo + W clamped to [0, last], and
  the aligned 7.3 window grid.block_window(t, W, min_last).
- Per-case arm: the outcome rule of the inverse report (e2_inverse_report._row): EXACT, OFF,
  AMBIGUOUS, BUDGET, STOPPED, FLIPS_AT in the denominator (FLIPS_AT never EXACT); BOUNDS_INVALID,
  ABORTED and NOT RUN outside.
- Aligned arm: the same 16 Fs in the k1e2-inverse campaign given by --aligned-dir, read and
  checked whole by e2_inverse_report.collect; each row's window must be the aligned window the
  sensitivity campaign recorded. A missing F refuses.
- Printed per arm: outcomes, EXACT/denominator with Wilson95 (k1_run.wilson). No bootstrap: the
  per-case windows share no block by construction, and the aligned arm is printed over the same
  16 cases with the same statistic.
- Pairs: the cases in both denominators, counted as EXACT in both, EXACT only per-case, EXACT
  only aligned, EXACT in neither; every discordant case is listed. No test statistic (n = 16).

K1e2-blame (design-e2 7.4):
- The jobs must be direct bisects of eligible core rows of the registered blame set
  (calib/k1e2/blame-set.json, whose sha256 the campaign names), truth recomputed: t = idx(F),
  I and I_idx as the set says, lo = I_idx - 32, hi = t - 1. A row of the set's eligible core
  list without a job is NOT RUN (a campaign written with --only). The claims carry neither
  claimed.fixed_by nor claimed.blame.
- Outcome: FOUND with first == I is EXACT_STRICT when the bisect's boundary is "strict" (NR at
  I^) and EXACT_AT_FEATURE_BOUNDARY when it is "feature" (FA at I^); FOUND with first != I is
  OFF (signed distance idx(first) - I_idx, boundary, subject); FLIPS_AT is counted and never
  exact; AMBIGUOUS, BUDGET and STOPPED are themselves; BOUNDS_INVALID, ABORTED and NOT RUN are
  outside the denominator n.
- Printed: EXACT_STRICT/n and EXACT_AT_FEATURE_BOUNDARY/n on separate lines, each with its
  Wilson95, never summed.
- Backpatch-through (violation-only): the line `Backpatch-through: N` of F's commit message on
  the origin (read only; N a major version, "9.6" style accepted); the oldest named branch is
  REL_N_STABLE (REL9_6_STABLE style below 10) under refs/remotes/origin or refs/heads; its
  branch point is git merge-base of the grid tip and that branch. A case with a first commit is
  a violation when the first commit is not an ancestor of the branch point. Printed as
  violations k/n, n = cases with a first commit and a resolved branch point; the cases without
  the line, without the branch or without a first commit are listed as not checked. The same
  check on the registered I is printed beside it (information on the truth, not a result).
- Not in this campaign: the isolation rows of the set (no isolation runner) and the non-eligible
  rows, by status; rerun NOT RUN; CPU NOT RECORDED.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time

import e2_campaign_c as C
import e2_inverse_report as IR
import e2_report as base
import k1_run
from pg_claim_gate import sched

SENS_SCHEMA = "pg_claim_gate/e2-report-sensitivity/v1"
BLAME_SCHEMA = "pg_claim_gate/e2-report-blame/v1"
DEFAULT_BLAME_SET = os.path.join(base.ROOT, "calib", "k1e2", "blame-set.json")
BLAME_IN_DENOM = ("EXACT_STRICT", "EXACT_AT_FEATURE_BOUNDARY", "OFF", "AMBIGUOUS", "BUDGET",
                  "STOPPED", "FLIPS_AT", "PRESENT_SINCE")
BACKPATCH_RE = re.compile(r"^\s*Backpatch-through:\s*v?(\d+(?:\.\d+)?)\s*$", re.I | re.M)
Refused = base.Refused


def _origin(origin: str | None) -> str:
    return origin or os.environ.get("PCG_PG_ORIGIN") or os.path.expanduser(
        "~/Proyectos/postgresql")


# ------------------------------------------------------------------------- sensitivity

def collect_sensitivity(d: str, aligned_dir: str, *, inverse_set: str | None = None,
                        claims_dir: str | None = None, aligned_claims: str | None = None,
                        grid=None, subject=None) -> dict:
    subject = subject or IR._default_subject
    L = IR.load_runs(d)
    camp, res = L["campaign"], L["results"]
    reg = camp.get("registered_from") or {}
    iset_path = inverse_set or IR.DEFAULT_INVERSE_SET
    iset = base._load(iset_path)
    iset_sha = base._sha256_file(iset_path)
    if (reg.get("inverse_set") or {}).get("sha256") != iset_sha:
        raise Refused(f"campaign registered from inverse set "
                      f"{(reg.get('inverse_set') or {}).get('sha256')}, {iset_path} is {iset_sha}")
    if reg.get("sha256") != (iset.get("selection") or {}).get("sha256"):
        raise Refused("the campaign's selection is not the inverse set's selection")
    if reg.get("rule") != C.SENS_RULE:
        raise Refused("the campaign's rule is not the registered 7.3 sensitivity rule")
    jobs = camp.get("jobs") or []
    if any(j.get("type") != "bisect" or j.get("direction") != "inverse" for j in jobs):
        raise Refused("campaign holds jobs that are not inverse bisects")
    entries = sorted(iset.get("bisect") or [], key=lambda e: C.sens_key(e["sha"]))[:C.SENS_N]
    want = {e["sha"]: e for e in entries}
    got = {(j.get("truth") or {}).get("F"): j for j in jobs}
    if len(entries) < C.SENS_N or len(got) != len(jobs) or set(got) != set(want):
        raise Refused(f"campaign Fs ({len(got)}) are not the {C.SENS_N} sensitivity cases of "
                      f"the inverse set")
    grid = IR.campaign_grid(camp, grid)
    g = camp.get("grid") or {}
    W, min_last = int(g.get("W") or 0), int(g.get("min_last") or 0)
    last = grid.n - 1
    claims_cache, claims, truth = {}, {}, {}
    for j in jobs:
        tr = j["truth"]
        F = tr["F"]
        if want[F].get("rank") != j.get("rank"):
            raise Refused(f"job {j.get('id')}: rank {j.get('rank')} is not the inverse set's")
        try:
            t = grid.idx(F)
            lo, hi = grid.idx(j.get("lo") or ""), grid.idx(j.get("hi") or "")
        except (KeyError, ValueError) as e:
            raise Refused(f"job {j.get('id')}: not on the grid: {e}") from None
        a = 1 + C.sens_key(F) % 1023
        lo0, hi0 = t - a, t - a + W
        want_win = (max(0, lo0), min(last, hi0))
        alo, ahi = grid.block_window(t, W, min_last)
        if (t, a, lo, hi) != (tr.get("t"), tr.get("a"), tr.get("lo_idx"), tr.get("hi_idx")) \
                or (lo, hi) != want_win or bool(tr.get("clamped")) != (want_win != (lo0, hi0)) \
                or tr.get("aligned") != {"lo_idx": alo, "hi_idx": ahi}:
            raise Refused(f"job {j.get('id')}: truth or window does not follow from the grid")
        claim = base._claim(j, claims_dir, claims_cache)
        if "fixed_by" in (claim.get("claimed") or {}):
            raise Refused(f"job {j.get('id')}: the bisected claim still names fixed_by")
        claims[j["claim_sha256"]] = claim
        truth[j["id"]] = dict(tr, offset=t - lo)
    obs_of, fresh = IR.replay_runs(L, claims, grid)
    results = res.get("results") or {}
    rows = []
    for j in sorted(jobs, key=lambda j: j["rank"]):
        jid = j["id"]
        r = IR.checked_result(jid, fresh[jid], results.get(jid), grid)
        row = IR._row(j, truth[jid], r, recs=obs_of.get(jid) or [], grid=grid, subject=subject)
        row.update(a=truth[jid]["a"], clamped=bool(truth[jid].get("clamped")),
                   aligned=truth[jid]["aligned"])
        rows.append(row)
    A = IR.collect(aligned_dir, inverse_set=iset_path, claims_dir=aligned_claims, grid=grid,
                   subject=subject)
    if (A["campaign"].get("grid") or {}).get("sha256") != g.get("sha256"):
        raise Refused("the aligned campaign's grid is not the sensitivity campaign's")
    arows = {r["F"]: r for r in A["rows"]}
    aligned = []
    for row in rows:
        ar = arows.get(row["F"])
        if ar is None:
            raise Refused(f"{row['case']}: not in the aligned campaign")
        if (ar["lo_idx"], ar["hi_idx"]) != (row["aligned"]["lo_idx"], row["aligned"]["hi_idx"]):
            raise Refused(f"{row['case']}: the aligned campaign's window is not the recorded "
                          f"aligned window")
        aligned.append(ar)
    return {"campaign": camp, "campaign_sha256": L["campaign_sha256"], "results": res,
            "journal_records": len(L["journal"]), "trusted_regress": L["trusted_regress"],
            "inverse_set_path": iset_path, "inverse_set_sha256": iset_sha, "rows": rows,
            "aligned_rows": aligned,
            "aligned_campaign": {"dir": os.path.abspath(aligned_dir),
                                 "name": A["campaign"].get("name"),
                                 "sha256": A["campaign_sha256"],
                                 "finished": (A["results"] or {}).get("finished"),
                                 "jobs": len(A["rows"])},
            "cost_records": [x for x in L["journal"] if x.get("type") == "cost"],
            "obs": [x["obs"] for v in obs_of.values() for x in v]}


def _arm(rows: list) -> dict:
    count = {}
    for r in rows:
        count[r["outcome"]] = count.get(r["outcome"], 0) + 1
    den = [r for r in rows if r["outcome"] in IR.IN_DENOM]
    exact = sum(r["outcome"] == "EXACT" for r in den)
    flips = [r for r in rows if r["outcome"] == "FLIPS_AT"]
    return {"outcomes": dict(sorted(count.items())), "denominator": len(den), "exact": exact,
            "exactness": (exact / len(den)) if den else None,
            "wilson95": k1_run.wilson(exact, len(den)),
            "flips_at": {"n": len(flips), "at_F": sum(r["first"] == r["F"] for r in flips)},
            "ambiguous_non_monotone": sum(r["outcome"] == "AMBIGUOUS"
                                          and r["reason"] == "non_monotone" for r in rows),
            "off": [{"case": r["case"], "rank": r["rank"], "distance": r["distance"],
                     "first": r["first"], "subject": r["first_subject"]}
                    for r in rows if r["outcome"] == "OFF"],
            "outside": [{"case": r["case"], "rank": r["rank"], "outcome": r["outcome"],
                         "reason": r["reason"]} for r in rows if r["outcome"] in IR.OUTSIDE]}


def report_sensitivity(data: dict, *, generated_utc: str) -> dict:
    rows, arows, camp = data["rows"], data["aligned_rows"], data["campaign"]
    res = data["results"] or {}
    pairs = {"n": 0, "both": 0, "per_case_only": 0, "aligned_only": 0, "neither": 0}
    discordant, cases = [], []
    for r, a in zip(rows, arows):
        cases.append({"rank": r["rank"], "case": r["case"], "a": r["a"], "clamped": r["clamped"],
                      "per_case": {"lo_idx": r["lo_idx"], "hi_idx": r["hi_idx"],
                                   "outcome": r["outcome"], "distance": r["distance"],
                                   "steps_used": r["steps_used"]},
                      "aligned": {"lo_idx": a["lo_idx"], "hi_idx": a["hi_idx"],
                                  "outcome": a["outcome"], "distance": a["distance"],
                                  "steps_used": a["steps_used"]}})
        if r["outcome"] not in IR.IN_DENOM or a["outcome"] not in IR.IN_DENOM:
            continue
        pairs["n"] += 1
        pe, ae = r["outcome"] == "EXACT", a["outcome"] == "EXACT"
        key = "both" if pe and ae else "per_case_only" if pe else "aligned_only" if ae \
            else "neither"
        pairs[key] += 1
        if pe != ae:
            discordant.append({"rank": r["rank"], "case": r["case"], "per_case": r["outcome"],
                               "aligned": a["outcome"]})
    with_result = [r for r in rows if r["status"] != "NOT RUN"]
    return {
        "schema": SENS_SCHEMA, "generated_utc": generated_utc,
        "campaign": {"name": camp.get("name"), "sha256": data["campaign_sha256"],
                     "jobs": len(rows), "grid": camp.get("grid"),
                     "journal_records": data["journal_records"],
                     "trusted_regress": data["trusted_regress"],
                     "finished": res.get("finished"), "stopped": res.get("stopped"),
                     "wall_s": res.get("wall_s"), "calls": res.get("calls")},
        "inverse_set": {"path": data["inverse_set_path"], "sha256": data["inverse_set_sha256"]},
        "aligned_campaign": data["aligned_campaign"],
        "rule": C.SENS_RULE, "protocol": IR.k1_run_protocol(),
        "clamped": sum(r["clamped"] for r in rows),
        "per_case": _arm(rows), "aligned": _arm(arows),
        "pairs": pairs, "discordant": discordant,
        "steps_per_case": IR._stat([r["steps_used"] for r in with_result]),
        "builds_per_case": IR._stat([r["builds_used"] for r in with_result]),
        "cost_rule": [{k: c.get(k) for k in ("utc", "cases", "cost", "stop", "why")}
                      for c in data["cost_records"]],
        "campaign_cost": sched.case_costs([list(data["obs"])]) if data["obs"] else None,
        "rerun_same": {"status": "NOT RUN", "why": "no rerun of this campaign yet"},
        "cpu": {"status": "NOT RECORDED", "why": "the check records carry no rusage"},
        "cases": cases,
    }


def _arm_lines(name: str, a: dict) -> list:
    return [f"- {name}: EXACT {a['exact']} of {a['denominator']} = {IR._pct(a['exactness'])}; "
            f"Wilson95 {base._ci(a['wilson95'])}; outcomes "
            f"{', '.join(f'{k} {v}' for k, v in a['outcomes'].items()) or 'none'}; FLIPS_AT "
            f"{a['flips_at']['n']} (at F {a['flips_at']['at_F']}); AMBIGUOUS(non_monotone) "
            f"{a['ambiguous_non_monotone']}."]


def render_sensitivity(rep: dict) -> str:
    c, ac, p = rep["campaign"], rep["aligned_campaign"], rep["pairs"]
    L = ["# K1e2 inverse-bisect sensitivity report (per-case windows)", "",
         f"Campaign `{c['name']}` (sha256 `{c['sha256']}`), {c['jobs']} jobs, from inverse set "
         f"`{rep['inverse_set']['path']}` (sha256 `{rep['inverse_set']['sha256']}`). Aligned arm: "
         f"campaign `{ac['name']}` (sha256 `{ac['sha256']}`), the same {c['jobs']} cases of its "
         f"{ac['jobs']}.",
         f"Generated {rep['generated_utc']} by `calib/e2_report.py sensitivity`; every bisect of "
         "both campaigns was replayed from its journal and matched its results.json before any "
         "number was computed.", "",
         f"Jobs finished {c['finished']} of {c['jobs']}; stopped: {c['stopped'] or 'no'}; "
         f"journal records {c['journal_records']}; --trusted-regress "
         f"{'yes' if c['trusted_regress'] else 'no'}; wall {c['wall_s']} s.", "",
         "## Rule (registered)", "", rep["rule"], "",
         f"Windows clamped to the grid: {rep['clamped']}.", "",
         "## Exactness, both arms (design-e2 7.3)", ""]
    L += _arm_lines("Per-case windows", rep["per_case"])
    L += _arm_lines("Aligned windows (same cases)", rep["aligned"])
    L += ["- Denominator: EXACT + OFF + AMBIGUOUS + BUDGET + STOPPED + FLIPS_AT. BOUNDS_INVALID, "
          "ABORTED and NOT RUN are outside it.", "",
          "## Pairs", "",
          f"- Cases in both denominators: {p['n']}. EXACT in both {p['both']}; EXACT only with "
          f"the per-case window {p['per_case_only']}; EXACT only with the aligned window "
          f"{p['aligned_only']}; EXACT in neither {p['neither']}.",
          f"- No test statistic is computed (n = {c['jobs']}, the 7.3 subset)."]
    if rep["discordant"]:
        L += ["", "| rank | case | per-case | aligned |", "|---:|---|---|---|"]
        L += [f"| {x['rank']} | {x['case']} | {x['per_case']} | {x['aligned']} |"
              for x in rep["discordant"]]
    L += ["", "## Case by case", "",
          "| rank | case | a | per-case lo..hi | outcome | aligned lo..hi | outcome |",
          "|---:|---|---:|---|---|---|---|"]
    for x in rep["cases"]:
        pc, al = x["per_case"], x["aligned"]
        L.append(f"| {x['rank']} | {x['case']} | {x['a']}{' (clamped)' if x['clamped'] else ''} "
                 f"| {pc['lo_idx']}..{pc['hi_idx']} | {_oc(pc)} | {al['lo_idx']}..{al['hi_idx']} "
                 f"| {_oc(al)} |")
    for name, a in (("per-case", rep["per_case"]), ("aligned", rep["aligned"])):
        L += ["", f"## OFF and outside, {name} arm", ""]
        L += [f"- OFF rank {o['rank']} {o['case']}: {o['distance']:+d}, first {o['first'][:12]} "
              f"({(o['subject'] or '').replace('|', '/')})" for o in a["off"]]
        L += [f"- {o['outcome']} rank {o['rank']} {o['case']}"
              + (f" ({o['reason']})" if o["reason"] else "") for o in a["outside"]]
        if not a["off"] and not a["outside"]:
            L.append("None.")
    L += _cost_lines(rep)
    L += ["", "## Not in this campaign", "",
          f"- Rerun SAME: {rep['rerun_same']['status']} ({rep['rerun_same']['why']}).", ""]
    return "\n".join(base._wrap(L)) + "\n"


def _oc(x: dict) -> str:
    return x["outcome"] + (f" ({x['distance']:+d})" if x["outcome"] == "OFF" else "")


def _cost_lines(rep: dict) -> list:
    s, bu = rep["steps_per_case"], rep["builds_per_case"]
    L = ["", "## Cost", "",
         f"- Steps/case (cap 16): median {s['median']}, p90 {s['p90']}, max {s['max']} "
         f"(n={s['n']}).",
         f"- Fresh builds/case (bisect's own count): median {bu['median']}, p90 {bu['p90']}, "
         f"max {bu['max']}."]
    cc = rep["campaign_cost"]
    if cc:
        L.append(f"- Whole campaign, distinct fresh builds {cc['builds']}, slot-seconds "
                 f"{cc['wall_s']:.0f} (sched.case_costs over all observations).")
    for cr in rep.get("cost_rule") or []:
        L.append(f"- Cost rule (9.7) at {cr['utc']} over {cr['cases']} cases: "
                 f"{json.dumps(cr['cost'], sort_keys=True)}; stop: {bool(cr['stop'])}"
                 + (f" ({'; '.join(cr['why'] or [])})" if cr["why"] else "") + ".")
    L.append(f"- CPU time: {rep['cpu']['status']} ({rep['cpu']['why']}).")
    return L


# ------------------------------------------------------------------------------- blame

def _git(origin: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", origin, *args], capture_output=True, text=True,
                          timeout=60)


def branch_name(n: str) -> str:
    """'13' -> REL_13_STABLE; '9.6' -> REL9_6_STABLE."""
    major, _, minor = n.partition(".")
    if int(major) >= 10:
        return f"REL_{int(major)}_STABLE"
    return f"REL{int(major)}_{int(minor or 0)}_STABLE"


def backpatch_of(origin: str, tip: str):
    """The origin's backpatch facts for F: {through, branch, branch_point, why}."""
    def of(F: str) -> dict:
        out = {"through": None, "branch": None, "branch_point": None, "why": ""}
        msg = _git(origin, "log", "-1", "--format=%B", F)
        if msg.returncode != 0:
            raise Refused(f"{F[:12]}: cannot read its message from the origin")
        vals = BACKPATCH_RE.findall(msg.stdout)
        if not vals:
            out["why"] = "no Backpatch-through line"
            return out
        oldest = min(vals, key=lambda v: tuple(int(x) for x in v.split(".")))
        out["through"] = oldest
        out["branch"] = branch_name(oldest)
        for ref in (f"refs/remotes/origin/{out['branch']}", f"refs/heads/{out['branch']}"):
            if _git(origin, "rev-parse", "--verify", "-q", ref).returncode == 0:
                mb = _git(origin, "merge-base", tip, ref)
                if mb.returncode == 0 and mb.stdout.strip():
                    out["branch_point"] = mb.stdout.strip()
                    return out
        out["why"] = f"{out['branch']} not in the origin"
        return out
    return of


def ancestor_in(origin: str):
    def anc(a: str, b: str) -> bool:
        return _git(origin, "merge-base", "--is-ancestor", a, b).returncode == 0
    return anc


def collect_blame(d: str, *, blame_set: str | None = None, claims_dir: str | None = None,
                  grid=None, subject=None, origin: str | None = None, backpatch=None,
                  is_ancestor=None) -> dict:
    subject = subject or IR._default_subject
    L = IR.load_runs(d)
    camp, res = L["campaign"], L["results"]
    reg = camp.get("registered_from") or {}
    bpath = blame_set or DEFAULT_BLAME_SET
    bset = base._load(bpath)
    bsha = base._sha256_file(bpath)
    if bset.get("schema") != C.BLAME_SET_SCHEMA:
        raise Refused(f"blame set schema must be {C.BLAME_SET_SCHEMA}")
    if (reg.get("blame_set") or {}).get("sha256") != bsha:
        raise Refused(f"campaign registered from blame set "
                      f"{(reg.get('blame_set') or {}).get('sha256')}, {bpath} is {bsha}")
    if reg.get("sha256") != (bset.get("selection") or {}).get("sha256"):
        raise Refused("the campaign's selection is not the blame set's selection")
    elig = [r for r in bset.get("rows") or [] if r.get("kind") == "core"
            and r.get("status") == "eligible"]
    if [r["sha12"] for r in elig] != list(bset.get("eligible_core") or []):
        raise Refused("the blame set's eligible list does not match its rows")
    want = {r["sha"]: r for r in elig}
    jobs = camp.get("jobs") or []
    if any(j.get("type") != "bisect" or j.get("direction") != "direct" for j in jobs):
        raise Refused("campaign holds jobs that are not direct bisects")
    got = {(j.get("truth") or {}).get("F"): j for j in jobs}
    if not jobs or len(got) != len(jobs) or not set(got) <= set(want):
        raise Refused(f"campaign Fs ({len(got)}) are not eligible core rows of the blame set")
    grid = IR.campaign_grid(camp, grid)
    # an exported campaign names its claims relative to its directory (export_rewrites)
    claims_dir = claims_dir or os.path.join(d, "claims")
    claims_cache, claims = {}, {}
    for j in jobs:
        tr = j["truth"]
        row = want[tr["F"]]
        try:
            t = grid.idx(tr["F"])
            i = grid.idx(row["I"])
            lo, hi = grid.idx(j.get("lo") or ""), grid.idx(j.get("hi") or "")
        except (KeyError, ValueError) as e:
            raise Refused(f"job {j.get('id')}: not on the grid: {e}") from None
        if j.get("rank") != row.get("rank") or j.get("id") != f"blame-{row['sha12']}":
            raise Refused(f"job {j.get('id')}: rank or id is not the blame set's row")
        if (i, lo, hi) != (row["I_idx"], i - C.GOOD_BACK, t - 1) \
                or (t, tr.get("I"), tr.get("I_idx"), tr.get("lo_idx"), tr.get("hi_idx")) \
                != (tr.get("t"), row["I"], i, lo, hi):
            raise Refused(f"job {j.get('id')}: truth or window does not follow from the set")
        claim = base._claim(j, claims_dir, claims_cache)
        if {"fixed_by", "blame"} & set(claim.get("claimed") or {}):
            raise Refused(f"job {j.get('id')}: the bisected claim still names fixed_by or blame")
        claims[j["claim_sha256"]] = claim
    obs_of, fresh = IR.replay_runs(L, claims, grid)
    tip = (camp.get("grid") or {}).get("tip") or ""
    backpatch = backpatch or backpatch_of(_origin(origin), tip)
    is_ancestor = is_ancestor or ancestor_in(_origin(origin))
    results = res.get("results") or {}
    rows = []
    for j in sorted(jobs, key=lambda j: j["rank"]):
        jid = j["id"]
        r = IR.checked_result(jid, fresh[jid], results.get(jid), grid)
        row = _brow(j, j["truth"], r, subject=subject)
        bp = backpatch(row["F"])
        row["backpatch"] = dict(bp, violation=None, I_violation=None)
        if bp.get("branch_point"):
            row["backpatch"]["I_violation"] = not is_ancestor(row["I"], bp["branch_point"])
            if row["first"]:
                row["backpatch"]["violation"] = not is_ancestor(row["first"],
                                                                bp["branch_point"])
        rows.append(row)
    in_camp = {r["F"] for r in rows}
    return {"campaign": camp, "campaign_sha256": L["campaign_sha256"], "results": res,
            "journal_records": len(L["journal"]), "trusted_regress": L["trusted_regress"],
            "blame_set": bset, "blame_set_path": bpath, "blame_set_sha256": bsha,
            "rows": rows,
            "not_in_campaign": [{"rank": r.get("rank"), "case": r["sha12"]} for r in elig
                                if r["sha"] not in in_camp],
            "obs": [x["obs"] for v in obs_of.values() for x in v]}


def _brow(j: dict, tr: dict, r: dict | None, *, subject) -> dict:
    row = {"rank": j["rank"], "case": tr["F"][:12], "F": tr["F"], "id": j["id"], "t": tr["t"],
           "I": tr["I"], "I_idx": tr["I_idx"], "lo_idx": tr["lo_idx"], "hi_idx": tr["hi_idx"],
           "status": "NOT RUN", "reason": "", "outcome": "NOT RUN", "first": None,
           "distance": None, "boundary": None, "first_subject": None, "steps_used": None,
           "builds_used": None}
    if r is None:
        return row
    st = r.get("status")
    if st not in IR.KNOWN_STATUS:
        raise Refused(f"job {j['id']}: unknown bisect status {st!r}")
    row.update(status=st, reason=r.get("reason") or "", steps_used=r.get("steps_used"),
               builds_used=r.get("builds_used"), boundary=r.get("boundary"))
    if st == "PRESENT_SINCE":
        # round r30b (bisect/v2): a bound, never a culprit. True when I is X or an ancestor of
        # X (the behaviour was observed at X; it may be older than X)
        first = r.get("first") or {}
        if not first.get("sha"):
            raise Refused(f"job {j['id']}: {st} without a first commit")
        row["first"] = first["sha"]
        row["distance"] = int(first["idx"]) - int(tr["I_idx"])
        row["first_subject"] = subject(first["sha"])
        row["outcome"] = "PRESENT_SINCE"
        return row
    if st in ("FOUND", "FLIPS_AT"):
        first = r.get("first") or {}
        if not first.get("sha"):
            raise Refused(f"job {j['id']}: {st} without a first commit")
        row["first"] = first["sha"]
        row["distance"] = int(first["idx"]) - int(tr["I_idx"])
        if first["sha"] != tr["I"]:
            row["first_subject"] = subject(first["sha"])
        if st == "FLIPS_AT":
            row["outcome"] = "FLIPS_AT"
        elif first["sha"] != tr["I"]:
            row["outcome"] = "OFF"
        elif r.get("boundary") == "strict":
            row["outcome"] = "EXACT_STRICT"
        elif r.get("boundary") == "feature":
            row["outcome"] = "EXACT_AT_FEATURE_BOUNDARY"
        else:
            raise Refused(f"job {j['id']}: FOUND at I with boundary {r.get('boundary')!r}")
    else:
        row["outcome"] = st
    return row


def report_blame(data: dict, *, generated_utc: str) -> dict:
    rows, camp, bset = data["rows"], data["campaign"], data["blame_set"]
    res = data["results"] or {}
    count = {}
    for r in rows:
        count[r["outcome"]] = count.get(r["outcome"], 0) + 1
    den = [r for r in rows if r["outcome"] in BLAME_IN_DENOM]
    n = len(den)
    strict = sum(r["outcome"] == "EXACT_STRICT" for r in den)
    feature = sum(r["outcome"] == "EXACT_AT_FEATURE_BOUNDARY" for r in den)
    checked = [r for r in rows if r["backpatch"]["violation"] is not None]
    with_result = [r for r in rows if r["status"] != "NOT RUN"]
    return {
        "schema": BLAME_SCHEMA, "generated_utc": generated_utc,
        "campaign": {"name": camp.get("name"), "sha256": data["campaign_sha256"],
                     "jobs": len(rows), "grid": camp.get("grid"),
                     "rows": (camp.get("registered_from") or {}).get("rows"),
                     "journal_records": data["journal_records"],
                     "trusted_regress": data["trusted_regress"],
                     "finished": res.get("finished"), "stopped": res.get("stopped"),
                     "wall_s": res.get("wall_s"), "calls": res.get("calls")},
        "blame_set": {"path": data["blame_set_path"], "sha256": data["blame_set_sha256"],
                      "regex": bset.get("regex"), "rule": bset.get("rule"),
                      "count": bset.get("count")},
        "protocol": IR.k1_run_protocol(),
        "outcomes": dict(sorted(count.items())),
        "n": n,
        "exact_strict": {"k": strict, "rate": (strict / n) if n else None,
                         "wilson95": k1_run.wilson(strict, n)},
        "exact_at_feature_boundary": {"k": feature, "rate": (feature / n) if n else None,
                                      "wilson95": k1_run.wilson(feature, n)},
        "flips_at": sum(r["outcome"] == "FLIPS_AT" for r in rows),
        "ambiguous_non_monotone": sum(r["outcome"] == "AMBIGUOUS"
                                      and r["reason"] == "non_monotone" for r in rows),
        "off": [{"case": r["case"], "rank": r["rank"], "distance": r["distance"],
                 "first": r["first"], "boundary": r["boundary"], "subject": r["first_subject"]}
                for r in rows if r["outcome"] == "OFF"],
        "outside": [{"case": r["case"], "rank": r["rank"], "outcome": r["outcome"],
                     "reason": r["reason"]} for r in rows if r["outcome"] in IR.OUTSIDE],
        "backpatch": {"violations": sum(bool(r["backpatch"]["violation"]) for r in checked),
                      "n": len(checked),
                      "I_violations": sum(bool(r["backpatch"]["I_violation"]) for r in rows),
                      "I_n": sum(r["backpatch"]["I_violation"] is not None for r in rows),
                      "not_checked": [{"case": r["case"], "rank": r["rank"],
                                       "why": r["backpatch"]["why"] or "no first commit"}
                                      for r in rows if r["backpatch"]["violation"] is None]},
        "steps_per_case": IR._stat([r["steps_used"] for r in with_result]),
        "builds_per_case": IR._stat([r["builds_used"] for r in with_result]),
        "campaign_cost": sched.case_costs([list(data["obs"])]) if data["obs"] else None,
        "not_in_campaign": data["not_in_campaign"],
        "isolation_not_run": list(bset.get("eligible_isolation_not_run") or []),
        "rerun_same": {"status": "NOT RUN", "why": "no rerun of this campaign yet"},
        "cpu": {"status": "NOT RECORDED", "why": "the check records carry no rusage"},
        "cases": rows,
    }


def render_blame(rep: dict) -> str:
    c, b, bp = rep["campaign"], rep["blame_set"], rep["backpatch"]
    es, ef = rep["exact_strict"], rep["exact_at_feature_boundary"]
    L = ["# K1e2-blame direct-bisect report", "",
         f"Campaign `{c['name']}` (sha256 `{c['sha256']}`), {c['jobs']} jobs ({c['rows']}), from "
         f"blame set `{b['path']}` (sha256 `{b['sha256']}`).",
         f"Generated {rep['generated_utc']} by `calib/e2_report.py blame`; every bisect was "
         "replayed from the journal and matched results.json before any number was computed.",
         "",
         f"Jobs finished {c['finished']} of {c['jobs']}; stopped: {c['stopped'] or 'no'}; "
         f"journal records {c['journal_records']}; --trusted-regress "
         f"{'yes' if c['trusted_regress'] else 'no'}; wall {c['wall_s']} s.", "",
         "## Set rule (registered)", "", b["rule"] or "NOT RECORDED", "",
         f"Regex `{b['regex']}`; rows by status: "
         f"{', '.join(f'{k} {v}' for k, v in (b['count'] or {}).items())}.", "",
         "## Exactness (design-e2 7.4: separate lines, never summed)", "",
         f"- EXACT_STRICT {es['k']} of {rep['n']} = {IR._pct(es['rate'])}; Wilson95 "
         f"{base._ci(es['wilson95'])}.",
         f"- EXACT_AT_FEATURE_BOUNDARY {ef['k']} of {rep['n']} = {IR._pct(ef['rate'])}; Wilson95 "
         f"{base._ci(ef['wilson95'])}.",
         "- n: EXACT_STRICT + EXACT_AT_FEATURE_BOUNDARY + OFF + AMBIGUOUS + BUDGET + STOPPED + "
         "FLIPS_AT. BOUNDS_INVALID, ABORTED and NOT RUN are outside it.",
         f"- FLIPS_AT (counted, never exact): {rep['flips_at']}. AMBIGUOUS(non_monotone): "
         f"{rep['ambiguous_non_monotone']}.", "",
         "| outcome | cases |", "|---|---:|"]
    L += [f"| {k} | {v} |" for k, v in rep["outcomes"].items()]
    L += ["", "## OFF, case by case (distance = idx(first) - idx(I))", ""]
    if rep["off"]:
        L += ["| rank | case | distance | first | boundary | subject |",
              "|---:|---|---:|---|---|---|"]
        L += [f"| {o['rank']} | {o['case']} | {o['distance']:+d} | {o['first'][:12]} | "
              f"{o['boundary']} | {(o['subject'] or '').replace('|', '/')} |" for o in rep["off"]]
    else:
        L.append("None.")
    L += ["", "## Outside n", ""]
    L += ([f"- rank {o['rank']} {o['case']}: {o['outcome']}"
           + (f" ({o['reason']})" if o["reason"] else "") for o in rep["outside"]]
          or ["None."])
    L += ["", "## Backpatch-through (violation-only check)", "",
          f"- Violations {bp['violations']} of {bp['n']} (found first commit not an ancestor of "
          "the branch point of the oldest named branch).",
          f"- The same check on the registered I (information on the truth, not a result): "
          f"{bp['I_violations']} of {bp['I_n']}.",
          "", "| rank | case | through | branch point | first | violation | I violation |",
          "|---:|---|---|---|---|---|---|"]
    for r in rep["cases"]:
        x = r["backpatch"]
        L.append(f"| {r['rank']} | {r['case']} | {x['through'] or '-'} | "
                 f"{(x['branch_point'] or '-')[:12]} | {(r['first'] or '-')[:12]} | "
                 f"{_yn(x['violation'])} | {_yn(x['I_violation'])} |")
    if bp["not_checked"]:
        L += ["", "Not checked:", ""]
        L += [f"- rank {x['rank']} {x['case']}: {x['why']}" for x in bp["not_checked"]]
    L += _cost_lines(rep)
    L += ["", "## Not in this campaign", ""]
    L += [f"- Eligible core row not run in this campaign: rank {x['rank']} {x['case']}."
          for x in rep["not_in_campaign"]]
    L += [f"- Isolation rows (eligible, no isolation runner): NOT RUN "
          f"({', '.join(rep['isolation_not_run']) or 'none'}).",
          f"- Rerun SAME: {rep['rerun_same']['status']} ({rep['rerun_same']['why']}).", ""]
    return "\n".join(base._wrap(L)) + "\n"


def _yn(v) -> str:
    return "-" if v is None else ("YES" if v else "no")


# --------------------------------------------------------------------------------- cli

def _write(out: str, rep: dict, md: str) -> None:
    os.makedirs(out, exist_ok=True)
    for name, body in (("results.json", json.dumps(rep, indent=1, sort_keys=True) + "\n"),
                       ("results.md", md)):
        tmp = os.path.join(out, f".{name}.tmp")
        with open(tmp, "w") as f:
            f.write(body)
        os.replace(tmp, os.path.join(out, name))


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def cmd_sensitivity(a) -> int:
    try:
        data = collect_sensitivity(a.dir, a.aligned_dir, inverse_set=a.inverse_set,
                                   claims_dir=a.claims, aligned_claims=a.aligned_claims)
    except Refused as e:
        print(f"REFUSED (nothing written): {e}", file=sys.stderr)
        return 2
    rep = report_sensitivity(data, generated_utc=_now())
    _write(a.out, rep, render_sensitivity(rep))
    print(f"written {a.out}: per-case EXACT {rep['per_case']['exact']} of "
          f"{rep['per_case']['denominator']}; aligned EXACT {rep['aligned']['exact']} of "
          f"{rep['aligned']['denominator']}")
    return 0


def cmd_blame(a) -> int:
    try:
        data = collect_blame(a.dir, blame_set=a.blame_set, claims_dir=a.claims, origin=a.origin)
    except Refused as e:
        print(f"REFUSED (nothing written): {e}", file=sys.stderr)
        return 2
    rep = report_blame(data, generated_utc=_now())
    _write(a.out, rep, render_blame(rep))
    print(f"written {a.out}: EXACT_STRICT {rep['exact_strict']['k']} of {rep['n']}; "
          f"EXACT_AT_FEATURE_BOUNDARY {rep['exact_at_feature_boundary']['k']} of {rep['n']}")
    return 0
