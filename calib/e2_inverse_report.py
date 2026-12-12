# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""E2 calibration report, K1e2 inverse bisect (design-e2 7.3), from one campaign.

  e2_report.py inverse --dir <campaign dir> --out <dir> [--inverse-set FILE] [--claims DIR]

Reads <dir>/campaign.json, <dir>/runs/journal.jsonl, <dir>/runs/results.json, every check
file the journal names and the registered inverse set (calib/k1e2/inverse-set.json); writes
<out>/results.json and <out>/results.md. Written and frozen before any result of the campaign
was read; it chooses no metric, threshold or subset beyond design-e2 7.3 and the registered
k1_build.BISECT_PROTOCOL text, and the few presentation choices it does make are fixed here:

- Outcome of a case, from its bisect result and the truth F the campaign recorded for the
  report only (the bisect never saw it): FOUND with first == F is EXACT; FOUND with
  first != F is OFF(signed distance idx(first) - idx(F), subject of first); AMBIGUOUS, BUDGET
  and STOPPED are themselves; BOUNDS_INVALID and ABORTED are outside the denominator.
  FLIPS_AT (a FOUND the steering policy caps, P6) is not named by 7.3: it is counted in the
  denominator and never as EXACT (fail closed), and is printed on its own line with how many
  of them flip at F. AMBIGUOUS(non_monotone) is printed on its own line (e2-nights 4). A job
  with no finished result is NOT RUN and outside the denominator.
- Exactness = EXACT / (EXACT + OFF + AMBIGUOUS + BUDGET + STOPPED + FLIPS_AT), with the E1
  Wilson95 (k1_run.wilson) over cases.
- Block = the job's window (lo_idx, hi_idx). Block bootstrap95: the denominator's blocks are
  resampled with replacement as many times as there are blocks, random.Random(0), 10000
  draws, statistic sum(EXACT) / sum(cases) of the draw; the interval is the nearest-rank
  2.5% and 97.5% quantiles (k1_run._q) of the 10000 values.
- Per block: cases, EXACT, OFF, other. In every block with an OFF, each case is listed with
  its shared probes (grid indices it observed that another case of the block also observed).
- Offset histogram: offset = idx(F) - lo_idx, bins of 128 ([0,128), [128,256), ...), all
  bisected cases, with EXACT per bin.
- Steps/case and builds/case: median, nearest-rank p90 and max over cases with a result.
- D1: when fewer than 100 cases are in the denominator the report says so.

Before anything is written, every input is checked; any mismatch refuses (exit 2, nothing
written): the campaign's sha256 against the journal's start records and results.json; the
inverse set's and the selection's sha256 against campaign.registered_from; the campaign's jobs
against the inverse set's bisect rows (same Fs, same ranks, nothing else); each job's truth
recomputed from the grid (t = idx(F), the 7.3 window from grid.block_window, offset); each
claim file against its claim_sha256, and each claim carries no claimed.fixed_by; each check
file against the journal's verdict_sha256 and verdict; every bisect replayed from the journal
alone (the scheduler's replay rules) and its result compared with results.json, cost fields
aside (sched.strip_cost); and bisect.replay_consistent on each result.

What this campaign does not hold is printed as NOT RUN or NOT RECORDED, never estimated: the
7.3 sensitivity subset (per-case windows), the rerun, and CPU time.
"""
from __future__ import annotations

import json
import os
import random
import statistics

import e2_report as base
import export_rewrites
import k1_run
from pg_claim_gate import bisect, sched

SCHEMA = "pg_claim_gate/e2-report-inverse/v1"
DEFAULT_INVERSE_SET = os.path.join(base.ROOT, "calib", "k1e2", "inverse-set.json")
IN_DENOM = ("EXACT", "OFF", "AMBIGUOUS", "BUDGET", "STOPPED", "FLIPS_AT")
OUTSIDE = ("BOUNDS_INVALID", "ABORTED", "NOT RUN")
KNOWN_STATUS = ("FOUND", "FLIPS_AT", "PRESENT_SINCE", "AMBIGUOUS", "BUDGET", "STOPPED", "BOUNDS_INVALID",
                "ABORTED")
BOOT_DRAWS = 10000
BOOT_SEED = 0
OFFSET_BIN = 128
D1_MIN = 100
Refused = base.Refused


def _journal(path: str) -> list:
    try:
        with open(path, "rb") as f:
            return [json.loads(ln) for ln in f.read().splitlines() if ln.strip()]
    except (OSError, ValueError) as e:
        raise Refused(f"journal: {type(e).__name__}: {e}") from None


def _default_subject(sha: str) -> str:
    from pg_claim_gate import grid as gridmod
    try:
        return gridmod.subject(sha)
    except Exception:  # noqa: BLE001 - a missing subject is printed, never guessed
        return "NOT RECORDED"


def load_runs(d: str) -> dict:
    """campaign.json, runs/results.json and runs/journal.jsonl of the campaign in d, checked
    against each other (campaign sha256, one --trusted-regress). Raises Refused."""
    camp_path = os.path.join(d, "campaign.json")
    runs = os.path.join(d, "runs")
    camp = base._load(camp_path)
    camp_sha = export_rewrites.campaign_sha256(camp_path)   # sealed sha256 of an export copy
    res = base._load(os.path.join(runs, "results.json"))
    journal = _journal(os.path.join(runs, "journal.jsonl"))
    starts = [x for x in journal if x.get("type") == "start"]
    if not starts:
        raise Refused("journal has no start record")
    for s in starts:
        if s.get("campaign_sha256") != camp_sha:
            raise Refused(f"journal start names campaign {s.get('campaign_sha256')}, the file "
                          f"is {camp_sha}")
    if res.get("campaign_sha256") != camp_sha:
        raise Refused(f"results.json names campaign {res.get('campaign_sha256')}, the file is "
                      f"{camp_sha}")
    trusted = {bool(s.get("trusted_regress")) for s in starts}
    if len(trusted) != 1:
        raise Refused("journal start records disagree on --trusted-regress")
    return {"campaign": camp, "campaign_sha256": camp_sha, "results": res, "journal": journal,
            "runs": runs, "trusted_regress": trusted.pop()}


def campaign_grid(camp: dict, grid=None):
    """The given grid (tests), else the campaign's registered grid, its sha256 checked."""
    if grid is not None:
        return grid
    from pg_claim_gate import grid as gridmod
    g = camp.get("grid") or {}
    grid = gridmod.load_grid(g.get("root") or "", g.get("tip") or "")
    if grid.sha256 != g.get("sha256"):
        raise Refused(f"grid sha256 {grid.sha256} != campaign {g.get('sha256')}")
    return grid


def replay_runs(L: dict, claims: dict, grid) -> tuple:
    """Every check file against the journal's verdict_sha256 and verdict, then every job rebuilt
    from the campaign and fed the journal alone (the scheduler's replay rules). Returns (obs_of,
    fresh): the journal's obs records per job id and the replayed jobs. Raises Refused."""
    from e2_run import build_jobs
    runs, journal = L["runs"], L["journal"]
    obs_of = {}
    for x in journal:
        if x.get("type") != "obs":
            continue
        o, need = x.get("obs") or {}, x.get("need") or {}
        vp = os.path.join(runs, o.get("verdict_path") or "")
        if not o.get("verdict_path") or not os.path.isfile(vp):
            raise Refused(f"journal seq {x.get('seq')}: check file {vp} missing")
        if base._sha256_file(vp) != o.get("verdict_sha256"):
            raise Refused(f"journal seq {x.get('seq')}: {vp} does not match its sha256")
        doc = base._load(vp)
        if doc.get("verdict") != o.get("verdict") or doc.get("sha") != need.get("sha"):
            raise Refused(f"journal seq {x.get('seq')}: {vp} says {doc.get('verdict')} at "
                          f"{doc.get('sha')}, the journal {o.get('verdict')} at {need.get('sha')}")
        obs_of.setdefault(x.get("job"), []).append(x)

    fresh = {jb.id: jb for jb in build_jobs(L["campaign"], claims,
                                            trusted_regress=L["trusted_regress"], grid=grid)}
    for jid, recs in obs_of.items():
        job = fresh.get(jid)
        if job is None:
            raise Refused(f"journal names unknown job {str(jid)[:60]!r}")
        for k, rec in enumerate(recs):
            n = job.need()
            if rec.get("seq") != k or n is None or sched.need_dict(n) != rec.get("need") \
                    or (rec.get("obs") or {}).get("check") != sched.check_key(n):
                raise Refused(f"job {jid} seq {rec.get('seq')}: the journal does not follow "
                              f"from the job")
            try:
                job.feed(n, rec["obs"]["obs"], sched.ref_of(rec["obs"]))
            except (KeyError, ValueError) as e:
                raise Refused(f"job {jid} seq {rec.get('seq')}: {e}") from None
    return obs_of, fresh


def checked_result(jid: str, job, r: dict | None, grid) -> dict | None:
    """The job's result when the replay finished it: results.json must equal the replay, cost
    fields aside (sched.strip_cost), and its steps must follow from the bisect rules. None when
    the replay did not finish it (NOT RUN). Raises Refused."""
    if job.need() is None:
        if r is None or sched.strip_cost(job.result()) != sched.strip_cost(r):
            raise Refused(f"job {jid}: results.json differs from the journal's replay")
        if not bisect.replay_consistent(r, grid):
            raise Refused(f"job {jid}: its steps do not follow from the bisect rules")
        return r
    if r is not None and r.get("status") in KNOWN_STATUS:
        raise Refused(f"job {jid}: results.json has a final status the journal does not")
    return None


def collect(d: str, *, inverse_set: str | None = None, claims_dir: str | None = None,
            grid=None, subject=None) -> dict:
    """Read and check every input of the inverse campaign in d. Raises Refused."""
    subject = subject or _default_subject
    L = load_runs(d)
    camp, res = L["campaign"], L["results"]

    reg = camp.get("registered_from") or {}
    iset_path = inverse_set or DEFAULT_INVERSE_SET
    iset = base._load(iset_path)
    iset_sha = base._sha256_file(iset_path)
    if (reg.get("inverse_set") or {}).get("sha256") != iset_sha:
        raise Refused(f"campaign registered from inverse set "
                      f"{(reg.get('inverse_set') or {}).get('sha256')}, {iset_path} is {iset_sha}")
    if reg.get("sha256") != (iset.get("selection") or {}).get("sha256"):
        raise Refused("the campaign's selection is not the inverse set's selection")
    want = {r["sha"]: r for r in iset.get("bisect") or []}

    jobs = camp.get("jobs") or []
    if any(j.get("type") != "bisect" or j.get("direction") != "inverse" for j in jobs):
        raise Refused("campaign holds jobs that are not inverse bisects")
    got = {(j.get("truth") or {}).get("F"): j for j in jobs}
    if len(got) != len(jobs) or set(got) != set(want):
        raise Refused(f"campaign Fs ({len(got)}) are not the inverse set's bisect rows "
                      f"({len(want)})")

    grid = campaign_grid(camp, grid)
    W = int((camp.get("grid") or {}).get("W") or 0)
    min_last = int((camp.get("grid") or {}).get("min_last") or 0)

    claims_cache, claims = {}, {}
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
        if (t, lo, hi) != (tr.get("t"), tr.get("lo_idx"), tr.get("hi_idx")) \
                or grid.block_window(t, W, min_last) != (lo, hi) \
                or tr.get("offset") != t - lo:
            raise Refused(f"job {j.get('id')}: truth or window does not follow from the grid")
        claim = base._claim(j, claims_dir, claims_cache)
        if "fixed_by" in (claim.get("claimed") or {}):
            raise Refused(f"job {j.get('id')}: the bisected claim still names fixed_by")
        claims[j["claim_sha256"]] = claim

    obs_of, fresh = replay_runs(L, claims, grid)
    results = res.get("results") or {}
    rows = []
    for j in sorted(jobs, key=lambda j: j["rank"]):
        jid, tr = j["id"], j["truth"]
        r = checked_result(jid, fresh[jid], results.get(jid), grid)
        rows.append(_row(j, tr, r, recs=obs_of.get(jid) or [], grid=grid, subject=subject))
    costs = [x for x in L["journal"] if x.get("type") == "cost"]
    return {"campaign": camp, "campaign_sha256": L["campaign_sha256"], "inverse_set": iset,
            "inverse_set_path": iset_path, "inverse_set_sha256": iset_sha, "results": res,
            "journal_records": len(L["journal"]), "trusted_regress": L["trusted_regress"],
            "rows": rows, "cost_records": costs, "obs": [x["obs"] for v in obs_of.values()
                                                       for x in v]}


def _row(j: dict, tr: dict, r: dict | None, *, recs: list, grid, subject) -> dict:
    row = {"rank": j["rank"], "case": tr["F"][:12], "F": tr["F"], "id": j["id"],
           "t": tr["t"], "lo_idx": tr["lo_idx"], "hi_idx": tr["hi_idx"],
           "offset": tr["offset"], "status": "NOT RUN", "reason": "", "outcome": "NOT RUN",
           "first": None, "distance": None, "first_subject": None, "steps_used": None,
           "builds_used": None, "probes": sorted({(x.get("need") or {}).get("sha") and
                                                  grid.idx(x["need"]["sha"]) for x in recs}
                                                 - {None})}
    if r is None:
        return row
    st = r.get("status")
    if st not in KNOWN_STATUS:
        raise Refused(f"job {j['id']}: unknown bisect status {st!r}")
    first = r.get("first") or None
    row.update(status=st, reason=r.get("reason") or "", steps_used=r.get("steps_used"),
               builds_used=r.get("builds_used"),
               steering_risk=bool(r.get("steering_risk")))
    if st in ("FOUND", "FLIPS_AT"):
        if not first or not first.get("sha"):
            raise Refused(f"job {j['id']}: {st} without a first commit")
        row["first"] = first["sha"]
        row["distance"] = int(first["idx"]) - int(tr["t"])
        if first["sha"] != tr["F"]:
            row["first_subject"] = subject(first["sha"])
        if st == "FOUND":
            row["outcome"] = "EXACT" if first["sha"] == tr["F"] else "OFF"
        else:
            row["outcome"] = "FLIPS_AT"
    else:
        row["outcome"] = st
    return row


def _stat(xs: list) -> dict:
    xs = [x for x in xs if isinstance(x, (int, float))]
    return {"n": len(xs), "median": statistics.median(xs) if xs else None,
            "p90": k1_run._q(xs, 0.9), "max": max(xs) if xs else None}


def bootstrap(blocks: list, draws: int = BOOT_DRAWS, seed: int = BOOT_SEED) -> list:
    """blocks = [(exact, cases), ...]; nearest-rank 2.5/97.5% of sum(exact)/sum(cases) over
    draws resamples of len(blocks) blocks with replacement (random.Random(seed))."""
    blocks = [b for b in blocks if b[1] > 0]
    if not blocks:
        return [None, None]
    rng = random.Random(seed)
    m, vals = len(blocks), []
    for _ in range(draws):
        e = c = 0
        for _ in range(m):
            b = blocks[rng.randrange(m)]
            e += b[0]
            c += b[1]
        vals.append(e / c)
    return [k1_run._q(vals, 0.025), k1_run._q(vals, 0.975)]


def report(data: dict, *, generated_utc: str) -> dict:
    rows, camp = data["rows"], data["campaign"]
    reg = camp.get("registered_from") or {}
    count = {}
    for r in rows:
        count[r["outcome"]] = count.get(r["outcome"], 0) + 1
    den = [r for r in rows if r["outcome"] in IN_DENOM]
    exact = sum(r["outcome"] == "EXACT" for r in den)
    by_block = {}
    for r in rows:
        by_block.setdefault((r["lo_idx"], r["hi_idx"]), []).append(r)
    blocks = []
    for (lo, hi), rs in sorted(by_block.items()):
        d = [r for r in rs if r["outcome"] in IN_DENOM]
        b = {"lo_idx": lo, "hi_idx": hi, "cases": len(d), "all": len(rs),
             "EXACT": sum(r["outcome"] == "EXACT" for r in d),
             "OFF": sum(r["outcome"] == "OFF" for r in d)}
        b["other"] = b["cases"] - b["EXACT"] - b["OFF"]
        b["outside"] = b["all"] - b["cases"]
        if b["OFF"]:
            seen = {}
            for r in rs:
                for p in r["probes"]:
                    seen[p] = seen.get(p, 0) + 1
            b["cases_listed"] = [{"case": r["case"], "outcome": r["outcome"],
                                  "distance": r["distance"],
                                  "shared_probes": [p for p in r["probes"] if seen[p] > 1]}
                                 for r in rs]
        blocks.append(b)
    hist = {}
    for r in rows:
        k = r["offset"] // OFFSET_BIN
        h = hist.setdefault(k, {"bin": f"[{k * OFFSET_BIN},{(k + 1) * OFFSET_BIN})",
                                "cases": 0, "EXACT": 0})
        h["cases"] += 1
        h["EXACT"] += r["outcome"] == "EXACT"
    flips = [r for r in rows if r["outcome"] == "FLIPS_AT"]
    amb_nm = [r for r in rows if r["outcome"] == "AMBIGUOUS" and r["reason"] == "non_monotone"]
    with_result = [r for r in rows if r["status"] != "NOT RUN"]
    cost = sched.case_costs([[o for o in data["obs"]]]) if data["obs"] else None
    res = data["results"] or {}
    out = {
        "schema": SCHEMA, "generated_utc": generated_utc,
        "campaign": {"name": camp.get("name"), "sha256": data["campaign_sha256"],
                     "jobs": len(rows), "grid": camp.get("grid"), "flavor": camp.get("flavor"),
                     "journal_records": data["journal_records"],
                     "trusted_regress": data["trusted_regress"],
                     "finished": res.get("finished"), "stopped": res.get("stopped"),
                     "wall_s": res.get("wall_s"), "calls": res.get("calls")},
        "inverse_set": {"path": data["inverse_set_path"], "sha256": data["inverse_set_sha256"],
                        "selection_sha256": reg.get("sha256")},
        "protocol": k1_run_protocol(),
        "outcomes": dict(sorted(count.items())),
        "denominator": len(den),
        "exact": exact,
        "exactness": (exact / len(den)) if den else None,
        "wilson95": k1_run.wilson(exact, len(den)),
        "block_bootstrap95": [None if v is None else round(v, 4) for v in
                              bootstrap([(b["EXACT"], b["cases"]) for b in blocks])],
        "bootstrap": {"draws": BOOT_DRAWS, "seed": BOOT_SEED,
                      "blocks": sum(b["cases"] > 0 for b in blocks)},
        "d1_fewer_than_100": len(den) < D1_MIN,
        "flips_at": {"n": len(flips), "at_F": sum(r["first"] == r["F"] for r in flips)},
        "ambiguous_non_monotone": len(amb_nm),
        "off": [{"case": r["case"], "rank": r["rank"], "distance": r["distance"],
                 "first": r["first"], "subject": r["first_subject"]}
                for r in rows if r["outcome"] == "OFF"],
        "outside": [{"case": r["case"], "rank": r["rank"], "outcome": r["outcome"],
                     "reason": r["reason"]} for r in rows if r["outcome"] in OUTSIDE],
        "blocks": blocks,
        "offset_histogram": [hist[k] for k in sorted(hist)],
        "steps_per_case": _stat([r["steps_used"] for r in with_result]),
        "builds_per_case": _stat([r["builds_used"] for r in with_result]),
        "cost_rule": [{k: c.get(k) for k in ("utc", "cases", "cost", "stop", "why")}
                      for c in data["cost_records"]],
        "campaign_cost": cost,
        "not_bisected": data["inverse_set"].get("not_bisected") or [],
        "sensitivity": {"status": "NOT RUN", "why": "the 16-case per-case-window subset is a "
                        "later night (e2-nights 4, night D)"},
        "rerun_same": {"status": "NOT RUN", "why": "no rerun of this campaign yet"},
        "cpu": {"status": "NOT RECORDED", "why": "the check records carry no rusage"},
        "cases": rows,
    }
    return out


def k1_run_protocol() -> str:
    try:
        import k1_build
        return k1_build.BISECT_PROTOCOL
    except Exception:  # noqa: BLE001
        return "NOT RECORDED"


def _pct(x) -> str:
    return "-" if x is None else f"{100 * x:.1f}%"


def render(rep: dict) -> str:
    c = rep["campaign"]
    L = ["# K1e2 inverse-bisect report", "",
         f"Campaign `{c['name']}` (sha256 `{c['sha256']}`), {c['jobs']} jobs, from inverse set "
         f"`{rep['inverse_set']['path']}` (sha256 `{rep['inverse_set']['sha256']}`).",
         f"Generated {rep['generated_utc']} by `calib/e2_report.py inverse` from the campaign's "
         "campaign.json, journal.jsonl, results.json and check files; every bisect was replayed "
         "from the journal and matched results.json before any number was computed.", "",
         f"Jobs finished {c['finished']} of {c['jobs']}; stopped: {c['stopped'] or 'no'}; "
         f"journal records {c['journal_records']}; --trusted-regress "
         f"{'yes' if c['trusted_regress'] else 'no'}; wall {c['wall_s']} s.", "",
         "## Protocol (registered)", "", rep["protocol"], "",
         "## Exactness", "",
         f"- EXACT {rep['exact']} of {rep['denominator']} = {_pct(rep['exactness'])}; "
         f"Wilson95 {_ci(rep['wilson95'])}; block-bootstrap95 {_ci(rep['block_bootstrap95'])} "
         f"({rep['bootstrap']['blocks']} blocks, {rep['bootstrap']['draws']} draws, seed "
         f"{rep['bootstrap']['seed']}).",
         "- Denominator: EXACT + OFF + AMBIGUOUS + BUDGET + STOPPED + FLIPS_AT. BOUNDS_INVALID, "
         "ABORTED and NOT RUN are outside it."]
    if rep["d1_fewer_than_100"]:
        L.append(f"- D1: fewer than 100 cases are bisect-decided ({rep['denominator']}); no "
                 "top-up sampling was done.")
    L += [f"- FLIPS_AT (steering cap, counted, never EXACT): {rep['flips_at']['n']}, of them at "
          f"F: {rep['flips_at']['at_F']}.",
          f"- AMBIGUOUS(non_monotone): {rep['ambiguous_non_monotone']}.", "",
          "| outcome | cases |", "|---|---:|"]
    L += [f"| {k} | {v} |" for k, v in rep["outcomes"].items()]
    L += ["", "## OFF, case by case", ""]
    if rep["off"]:
        L += ["| rank | case | distance | first | subject |", "|---:|---|---:|---|---|"]
        L += [f"| {o['rank']} | {o['case']} | {o['distance']:+d} | {o['first'][:12]} | "
              f"{(o['subject'] or '').replace('|', '/')} |" for o in rep["off"]]
    else:
        L.append("None.")
    L += ["", "## Outside the denominator", ""]
    L += ([f"- rank {o['rank']} {o['case']}: {o['outcome']}"
           + (f" ({o['reason']})" if o["reason"] else "") for o in rep["outside"]]
          or ["None."])
    L += ["", "## Per block", "",
          "| block lo..hi | cases | EXACT | OFF | other | outside |",
          "|---|---:|---:|---:|---:|---:|"]
    L += [f"| {b['lo_idx']}..{b['hi_idx']} | {b['cases']} | {b['EXACT']} | {b['OFF']} | "
          f"{b['other']} | {b['outside']} |" for b in rep["blocks"]]
    for b in rep["blocks"]:
        if b.get("cases_listed"):
            L += ["", f"Block {b['lo_idx']}..{b['hi_idx']} has an OFF; its cases and shared "
                      "probes (grid indices):", ""]
            L += [f"- {x['case']} {x['outcome']}"
                  + (f" ({x['distance']:+d})" if x["distance"] is not None else "")
                  + f": {', '.join(map(str, x['shared_probes'])) or 'none'}"
                  for x in b["cases_listed"]]
    L += ["", "## Offset of F in its block", "", "| offset | cases | EXACT |", "|---|---:|---:|"]
    L += [f"| {h['bin']} | {h['cases']} | {h['EXACT']} |" for h in rep["offset_histogram"]]
    s, bu = rep["steps_per_case"], rep["builds_per_case"]
    L += ["", "## Cost", "",
          f"- Steps/case (cap 16): median {s['median']}, p90 {s['p90']}, max {s['max']} "
          f"(n={s['n']}).",
          f"- Fresh builds/case (bisect's own count): median {bu['median']}, p90 {bu['p90']}, "
          f"max {bu['max']}."]
    cc = rep["campaign_cost"]
    if cc:
        L.append(f"- Whole campaign, distinct fresh builds {cc['builds']}, slot-seconds "
                 f"{cc['wall_s']:.0f} (sched.case_costs over all observations).")
    for cr in rep["cost_rule"]:
        L.append(f"- Cost rule (9.7) at {cr['utc']} over {cr['cases']} cases: "
                 f"{json.dumps(cr['cost'], sort_keys=True)}; stop: {bool(cr['stop'])}"
                 + (f" ({'; '.join(cr['why'] or [])})" if cr["why"] else "") + ".")
    if not rep["cost_rule"]:
        L.append("- Cost rule (9.7): no cost record in the journal.")
    L += [f"- CPU time: {rep['cpu']['status']} ({rep['cpu']['why']}).", "",
          "## Not bisected (two-point status)", ""]
    L += [f"- rank {n.get('rank')} {n.get('sha12')}: {n.get('twopoint')} "
          f"(F^ {n.get('F^')}, F {n.get('F')})" for n in rep["not_bisected"]] or ["None."]
    L += ["", "## Not in this campaign", "",
          f"- Sensitivity, per-case windows: {rep['sensitivity']['status']} "
          f"({rep['sensitivity']['why']}).",
          f"- Rerun SAME: {rep['rerun_same']['status']} ({rep['rerun_same']['why']}).", ""]
    return "\n".join(base._wrap(L)) + "\n"


def _ci(w) -> str:
    return base._ci(w)


def cmd_inverse(a) -> int:
    import sys
    import time
    try:
        data = collect(a.dir, inverse_set=a.inverse_set, claims_dir=a.claims)
    except Refused as e:
        print(f"REFUSED (nothing written): {e}", file=sys.stderr)
        return 2
    rep = report(data, generated_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    os.makedirs(a.out, exist_ok=True)
    for name, body in (("results.json", json.dumps(rep, indent=1, sort_keys=True) + "\n"),
                       ("results.md", render(rep))):
        tmp = os.path.join(a.out, f".{name}.tmp")
        with open(tmp, "w") as f:
            f.write(body)
        os.replace(tmp, os.path.join(a.out, name))
    print(f"written {a.out}: EXACT {rep['exact']} of {rep['denominator']}; "
          f"outcomes {json.dumps(rep['outcomes'], sort_keys=True)}")
    return 0
