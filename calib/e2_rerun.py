#!/usr/bin/env python3
# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo <manuelreyesbravo@gmail.com>
"""Round r29b: the bisect rerun of design-e2 8.4 for a finished bisect campaign.

final-pair: one two-point job per FOUND bisect at its final pair (X^, X): bug_at/clean_at are
  (X^, X) for an inverse bisect and (X, X^) for a direct one, the claim and reps of the
  original job. SAME when both points observe what the bisect's own steps observed there.
research: the 16 jobs of the registered sensitivity rule (sha256 of F ascending, design-e2 7.3,
  calib/e2_campaign_c.sens_key), copied as they are into a new campaign and bisected again.
  SAME when the new result has the same status and the same first commit. The subset is
  registered by this rule after the first results were read; the report prints that label.

Writers read only campaign.json and runs/results.json of the original; they never look at an
outcome to choose a job (final-pair takes every FOUND; research takes the rule's 16 among
every job). Reports print k/n, every DIFFERENT case and every NOT RUN.

  e2_rerun.py final-pair --dir CAMP --out OUT [--name N]
  e2_rerun.py research   --dir CAMP --out OUT [--name N] [--n 16]
  e2_rerun.py report     --orig CAMP --rerun OUT --out REPORT_DIR
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import e2_campaign as EC  # noqa: E402
import export_rewrites  # noqa: E402
from e2_campaign_c import sens_key  # noqa: E402

REPORT_SCHEMA = "pg_claim_gate/e2-report-rerun/v1"
RESEARCH_N = 16


def _load(path: str) -> dict:
    with open(path) as f:
        return json.load(f)


def _orig(camp_dir: str) -> tuple:
    camp = _load(os.path.join(camp_dir, "campaign.json"))
    csha = export_rewrites.campaign_sha256(os.path.join(camp_dir, "campaign.json"))
    res = _load(os.path.join(camp_dir, "runs", "results.json")).get("results") or {}
    return camp, csha, res


def _copy_claim(job: dict, out: str, camp_dir: str = "") -> tuple:
    """(new path, bytes) of the job's claim copied into OUT/claims; its sha256 is checked. A
    relative claim path (an exported campaign) is read from the campaign's directory."""
    with open(os.path.join(camp_dir, job["claim"]), "rb") as f:
        raw = f.read()
    if hashlib.sha256(raw).hexdigest() != job["claim_sha256"]:
        raise ValueError(f"{job['id']}: claim file differs from the campaign's sha256")
    return os.path.join(os.path.abspath(out), "claims", os.path.basename(job["claim"])), raw


def final_pair_jobs(camp: dict, res: dict, out: str, camp_dir: str = "") -> tuple:
    """(jobs, files, skipped): pure apart from reading claim files."""
    jobs, files, skipped = [], {}, []
    for job in camp["jobs"]:
        r = res.get(job["id"])
        if not r or r.get("status") not in ("FOUND", "PRESENT_SINCE"):
            continue                 # r30b: a PRESENT_SINCE bound is re-measured like a FOUND
        x = (r.get("first") or {}).get("idx")
        at = {s["idx"]: s for s in r.get("steps") or [] if s.get("obs") in ("R", "NR", "FA")}
        if x is None or x not in at or (x - 1) not in at:
            skipped.append({"id": job["id"], "why": "the final pair is not both observed"})
            continue
        path, raw = _copy_claim(job, out, camp_dir)
        files[path] = raw
        hat, top = at[x - 1]["sha"], at[x]["sha"]
        inverse = job.get("direction", "inverse") == "inverse"
        jobs.append({"id": "fp-" + job["id"], "type": "twopoint", "rank": job.get("rank"),
                     "claim": path, "claim_sha256": job["claim_sha256"],
                     "reps": job.get("reps", 3),
                     "bug_at": hat if inverse else top, "clean_at": top if inverse else hat,
                     "truth": {"of": job["id"], "direction": job.get("direction", "inverse"),
                               "x_idx": x, "obs": {hat: at[x - 1]["obs"],
                                                   top: at[x]["obs"]}}})
    return jobs, files, skipped


def research_jobs(camp: dict, out: str, n: int = RESEARCH_N, camp_dir: str = "") -> tuple:
    """The rule's n jobs (sha256 of truth F ascending), copied with new ids."""
    cand = [j for j in camp["jobs"] if (j.get("truth") or {}).get("F")]
    pick = sorted(cand, key=lambda j: sens_key(j["truth"]["F"]))[:n]
    jobs, files = [], {}
    for job in pick:
        path, raw = _copy_claim(job, out, camp_dir)
        files[path] = raw
        nj = dict(job, id="rs-" + job["id"], claim=path)
        nj["truth"] = dict(job["truth"], of=job["id"])
        jobs.append(nj)
    return jobs, files


def _sha_file(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def write(kind: str, camp_dir: str, out: str, name: str, n: int = RESEARCH_N, *,
          expect_campaign: str = "", expect_results: str = "") -> int:
    if os.path.exists(os.path.join(out, "campaign.json")):
        print(f"refused: {out}/campaign.json exists", file=sys.stderr)
        return 2
    for what, path, want in (("campaign.json", os.path.join(camp_dir, "campaign.json"),
                              expect_campaign),
                             ("results.json", os.path.join(camp_dir, "runs", "results.json"),
                              expect_results)):
        if want and _sha_file(path) != want:
            print(f"refused: {path} is not the frozen {what} ({want[:12]})", file=sys.stderr)
            return 2
    camp, csha, res = _orig(camp_dir)
    if kind == "final-pair":
        jobs, files, skipped = final_pair_jobs(camp, res, out, camp_dir)
        rule = ("every FOUND or PRESENT_SINCE job of the original: one two-point job at its "
                "final pair "
                "(X^, X); none chosen by its outcome")
    else:
        jobs, files = research_jobs(camp, out, n, camp_dir)
        skipped = []
        rule = (f"the {n} jobs with the smallest sha256 of truth F (design-e2 7.3 "
                "sensitivity rule), registered after the first results were read")
    new = {"schema": EC.CAMPAIGN_SCHEMA, "name": name, "flavor": camp.get("flavor", "cassert"),
           "registered_from": {"rerun_of": camp.get("name"), "campaign_sha256": csha,
                               "kind": kind, "rule": rule, "count": len(jobs),
                               "skipped": skipped},
           "grid": camp.get("grid"), "jobs": jobs}
    if "bisect_schema" in camp:      # r30b: a rerun keeps the rule its original ran under
        new["bisect_schema"] = camp["bisect_schema"]
    # e2_run refuses an inverse-bisect campaign without the registered cost_model (design
    # 9.7); the rerun carries the original's registered one unchanged (night I, r29b: the 16
    # research jobs were refused because it was left out). Never a new or edited model.
    if camp.get("cost_model") is not None:
        new["cost_model"] = camp["cost_model"]
    return EC._write_campaign(out, new, files, f"{kind} jobs")


def _wilson_upper_lower(k: int, n: int) -> list:
    import math
    if not n:
        return [None, None]
    z = 1.959964
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def report(orig_dir: str, rerun_dir: str) -> dict:
    camp, csha, ores = _orig(orig_dir)
    rcamp, rsha, rres = _orig(rerun_dir)
    kind = (rcamp.get("registered_from") or {}).get("kind")
    if (rcamp.get("registered_from") or {}).get("campaign_sha256") != csha:
        raise ValueError("the rerun campaign is not of this original (campaign sha256)")
    rows, same, diff, notrun = [], 0, [], []
    for job in rcamp["jobs"]:
        r = rres.get(job["id"])
        of = job["truth"]["of"]
        if kind == "final-pair":
            want = job["truth"]["obs"]
            pts = {p["sha"]: p for p in (r or {}).get("points") or []}
            if not r or not r.get("done") or set(pts) != set(want):
                notrun.append(of)
                rows.append({"of": of, "verdict": "NOT RUN"})
                continue
            got = {s: pts[s].get("obs") for s in want}
            ok = got == want
            rows.append({"of": of, "verdict": "SAME" if ok else "DIFFERENT",
                         "bisect_obs": want, "rerun_obs": got})
        else:
            o = ores.get(of) or {}
            if not r or r.get("status") in (None, ""):
                notrun.append(of)
                rows.append({"of": of, "verdict": "NOT RUN"})
                continue
            a = (o.get("status"), (o.get("first") or {}).get("sha"))
            b = (r.get("status"), (r.get("first") or {}).get("sha"))
            ok = a == b
            rows.append({"of": of, "verdict": "SAME" if ok else "DIFFERENT",
                         "original": {"status": a[0], "first": a[1]},
                         "rerun": {"status": b[0], "first": b[1]}})
        if ok:
            same += 1
        else:
            diff.append(of)
    n = len(rcamp["jobs"])
    return {"schema": REPORT_SCHEMA, "kind": kind,
            "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "original": {"name": camp.get("name"), "campaign_sha256": csha},
            "rerun": {"name": rcamp.get("name"), "campaign_sha256": rsha,
                      "rule": (rcamp.get("registered_from") or {}).get("rule"),
                      "skipped": (rcamp.get("registered_from") or {}).get("skipped")},
            "n": n, "same": same, "different": diff, "not_run": notrun,
            "same_wilson95": _wilson_upper_lower(same, n), "rows": rows}


def render(rep: dict) -> str:
    label = {"final-pair": "final-pair SAME", "research": "full re-search SAME"}[rep["kind"]]
    L = [f"# Bisect rerun ({rep['kind']}) of campaign `{rep['original']['name']}`", "",
         f"Rule: {rep['rerun']['rule']}.", f"Generated {rep['generated_utc']} by "
         "`calib/e2_rerun.py report`.", "",
         f"- {label} {rep['same']} of {rep['n']}; Wilson95 {rep['same_wilson95']}.",
         f"- DIFFERENT: {', '.join(rep['different']) or 'none'}.",
         f"- NOT RUN: {', '.join(rep['not_run']) or 'none'}.",
         f"- Skipped when written: {len(rep['rerun']['skipped'] or [])}."]
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for k in ("final-pair", "research"):
        p = sub.add_parser(k)
        p.add_argument("--dir", required=True)
        p.add_argument("--out", required=True)
        p.add_argument("--name", default=None)
        if k == "research":
            p.add_argument("--n", type=int, default=RESEARCH_N)
        p.add_argument("--expect-campaign-sha256", default="")
        p.add_argument("--expect-results-sha256", default="")
    r = sub.add_parser("report")
    r.add_argument("--orig", required=True)
    r.add_argument("--rerun", required=True)
    r.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    if a.cmd in ("final-pair", "research"):
        name = a.name or f"{a.cmd}-of-{os.path.basename(os.path.normpath(a.dir))}"
        return write(a.cmd, a.dir, a.out, name, getattr(a, "n", RESEARCH_N),
                     expect_campaign=a.expect_campaign_sha256,
                     expect_results=a.expect_results_sha256)
    if os.path.exists(a.out):
        print(f"refused: {a.out} exists (a report is never overwritten)", file=sys.stderr)
        return 2
    rep = report(a.orig, a.rerun)
    os.makedirs(a.out)
    with open(os.path.join(a.out, "results.json"), "w") as f:
        json.dump(rep, f, indent=1, sort_keys=True)
        f.write("\n")
    with open(os.path.join(a.out, "results.md"), "w") as f:
        f.write(render(rep))
    print(f"written {a.out}: {rep['kind']} SAME {rep['same']} of {rep['n']}, DIFFERENT "
          f"{len(rep['different'])}, NOT RUN {len(rep['not_run'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
