#!/usr/bin/env python3
# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""E2 calibration report, K1e2 two-point (design-e2 8.2), from one finished campaign.

  e2_report.py twopoint --dir <campaign dir> --out <dir> [--selection FILE] [--claims DIR]
  e2_report.py inverse  --dir <campaign dir> --out <dir> [--inverse-set FILE] [--claims DIR]
                        (K1e2 inverse bisect, design-e2 7.3: see calib/e2_inverse_report.py)
  e2_report.py sensitivity --dir <dir> --aligned-dir <dir> --out <dir> [...]
  e2_report.py blame       --dir <dir> --out <dir> [...]
                        (night C, design-e2 7.3 sensitivity and 7.4 K1e2-blame: see
                        calib/e2_campaign_c_report.py)
  e2_report.py k3          --out <dir> [--bisect-dir <dir>] [--steering-dir <dir>] [...]
                        (K3e2 K3-bisect, design-e2 8.5, round r24: calib/e2_k3_report.py)

Reads <dir>/campaign.json, <dir>/runs/journal.jsonl, <dir>/runs/results.json and every check
file the journal names; writes <out>/results.json and <out>/results.md. Every number is
recomputed from those files with the E1 definitions (calib/k1_run.py: rates, wilson, _q,
NOT_EXPRESSIBLE, PRECISION_SCOPE) and the contract's fixed_by rule (verify._commit_check with
the P6 steering scan and its --trusted-regress exemption, verify.steering_exempt): this script
chooses no metric, no threshold and no subset. Truth per case is the E1 one: the bug is
present at F^ (the job's bug_at, the fix's first parent) and absent at F (clean_at, the fix).

Before anything is written, every input is checked: the campaign's sha256 against the journal's
start record and results.json; the selection's sha256 against campaign.registered_from; each
job's F against the selection row of its rank; each claim file against the job's claim_sha256;
each check file against the journal's verdict_sha256 and verdict; results.json against the
journal's last observation of each (job, sha). Any mismatch refuses (exit 2, nothing written).
--claims DIR is where a claim is looked up by its sha256 when the job's path is not readable
(a copied campaign); the sha256 decides, never the name.

What this campaign does not hold is printed as NOT RUN or NOT RECORDED, never estimated: the
other slices of 8.2 ((a'), (b), (d)), rerun SAME (night A runs no rerun), and CPU time (the
check records carry no rusage).

Exit codes: 0 written, 2 refused input.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import statistics
import sys
import textwrap
import time
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for _p in (ROOT, HERE):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import k1_run  # noqa: E402  (the E1 definitions, reused as they are)
import export_rewrites  # noqa: E402
from pg_claim_gate import verify  # noqa: E402

SCHEMA = "pg_claim_gate/e2-report-twopoint/v1"
SLICES = {
    "a'": "E1-56 v1 claims under F1 (= R1, design-e2 8.1)",
    "b": "E1-56 (ranks 0-55)",
    "c": "[56:128], the PRIMARY holdout (the harness was tuned on the 56)",
    "d": "isolation 17",
}
# design-e2 8.2 slices by selection rank (core_contrib): (b) the E1-56, (c) the holdout
SLICE_RANKS = {"b": (0, 56), "c": (56, 128)}


# round r29g: the 8.2 slices are ranks of K1e2, whose first 56 rows are the E1 sample (its
# selection's parent carries "prefix": 56). Another selection (K1e2 set B: parent K1e2, no
# prefix) has no slice; its ranks 0-55 are not the E1-56, so none is printed.
NO_SLICES_NOTE = ("None: the design-e2 8.2 slices are ranks of K1e2 (its first 56 rows are the "
                  "E1 sample); this selection's parent carries no E1 prefix, so every number "
                  "below is over the whole campaign.")


def slices_apply(selection: dict) -> bool:
    """True only for a selection whose first rows are the E1 sample (K1e2)."""
    return (selection.get("parent") or {}).get("prefix") == SLICE_RANKS["b"][1]


def _slices_of(rows_text: str) -> list:
    """The 8.2 slices a campaign's registered rows cover whole ("core_contrib[a:b]")."""
    import re
    m = re.fullmatch(r"core_contrib\[(\d+):(\d+)\]", rows_text or "")
    if not m:
        return []
    lo, hi = int(m.group(1)), int(m.group(2))
    return [k for k, (a, b) in SLICE_RANKS.items() if lo <= a and b <= hi]
DEFAULT_SELECTION = os.path.join(ROOT, "calib", "k1e2", "selection.json")


class Refused(Exception):
    """An input failed an integrity check: nothing is written."""


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _load(path: str):
    try:
        with open(path, "rb") as f:
            return json.loads(f.read())
    except (OSError, ValueError) as e:
        raise Refused(f"{path}: {type(e).__name__}: {e}") from None


def _claim(job: dict, claims_dir: str | None, cache: dict) -> dict:
    want = job.get("claim_sha256") or ""
    if want in cache:
        return cache[want]
    paths = [job.get("claim") or ""]
    if claims_dir:
        paths += sorted(os.path.join(claims_dir, n) for n in os.listdir(claims_dir)
                        if n.endswith(".json"))
    for p in paths:
        if p and os.path.isfile(p) and _sha256_file(p) == want:
            cache[want] = _load(p)
            return cache[want]
    raise Refused(f"job {job.get('id')}: no claim file with sha256 {want}")


def collect(d: str, *, selection: str | None = None, claims_dir: str | None = None) -> dict:
    """Read and check every input of the campaign in d; return the rows and the raw stats.
    Raises Refused on any integrity failure."""
    camp_path = os.path.join(d, "campaign.json")
    runs = os.path.join(d, "runs")
    camp = _load(camp_path)
    camp_sha = export_rewrites.campaign_sha256(camp_path)   # sealed sha256 of an export copy
    res = _load(os.path.join(runs, "results.json"))
    try:
        with open(os.path.join(runs, "journal.jsonl"), "rb") as f:
            journal = [json.loads(ln) for ln in f.read().splitlines() if ln.strip()]
    except (OSError, ValueError) as e:
        raise Refused(f"journal: {type(e).__name__}: {e}") from None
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

    reg = camp.get("registered_from") or {}
    sel_path = selection or DEFAULT_SELECTION
    sel = _load(sel_path)
    sel_sha = _sha256_file(sel_path)
    if reg.get("sha256") != sel_sha:
        raise Refused(f"campaign registered from selection {reg.get('sha256')}, {sel_path} is "
                      f"{sel_sha}")
    by_rank = {r["rank"]: r for r in sel.get("core_contrib") or []}

    jobs = [j for j in camp.get("jobs") or [] if j.get("type") == "twopoint"]
    if len(jobs) != len(camp.get("jobs") or []):
        raise Refused("campaign holds jobs that are not twopoint")
    last = {}
    checks = []
    for x in journal:
        if x.get("type") != "obs":
            continue
        o, need = x.get("obs") or {}, x.get("need") or {}
        vp = os.path.join(runs, o.get("verdict_path") or "")
        if not o.get("verdict_path") or not os.path.isfile(vp):
            raise Refused(f"journal seq {x.get('seq')}: check file {vp} missing")
        if _sha256_file(vp) != o.get("verdict_sha256"):
            raise Refused(f"journal seq {x.get('seq')}: {vp} does not match its sha256")
        doc = _load(vp)
        if doc.get("verdict") != o.get("verdict") or doc.get("sha") != need.get("sha"):
            raise Refused(f"journal seq {x.get('seq')}: {vp} says {doc.get('verdict')} at "
                          f"{doc.get('sha')}, the journal {o.get('verdict')} at {need.get('sha')}")
        last[(x.get("job"), need.get("sha"))] = (o, doc)
        checks.append((o, doc))

    claims, rows = {}, []
    for j in jobs:
        rank = j.get("rank")
        row_sel = by_rank.get(rank)
        if row_sel is None or row_sel.get("sha") != j.get("clean_at"):
            raise Refused(f"job {j.get('id')}: F {j.get('clean_at')} is not selection rank {rank}")
        claim = _claim(j, claims_dir, claims)
        if (claim.get("claimed") or {}).get("fixed_by") != j.get("clean_at"):
            raise Refused(f"job {j.get('id')}: the claim's fixed_by is not the job's F")
        pts = {p.get("label"): p for p in ((res.get("results") or {}).get(j["id"]) or {})
               .get("points") or []}
        notes = claim.get("notes")
        try:
            layout = (json.loads(notes) if isinstance(notes, str) else notes or {}).get(
                "claim_layout") or "v1"
        except ValueError:
            layout = "?"
        row = {"rank": rank, "case": j["clean_at"][:12], "F": "NOT RUN", "F^": "NOT RUN",
               "claim_layout": layout,
               "stratum": row_sel.get("stratum"), "subject": row_sel.get("subject"),
               "id": j["id"]}
        trusted_runs = []
        for lab, key, sha in (("bug_at", "F^", j.get("bug_at")),
                              ("clean_at", "F", j.get("clean_at"))):
            p = pts.get(lab)
            seen = last.get((j["id"], sha))
            if p is None and seen is None:
                continue
            if p is None or seen is None or p.get("sha") != sha \
                    or p.get("verdict") != seen[0].get("verdict"):
                raise Refused(f"job {j['id']} {lab}: results.json and the journal disagree")
            row[key] = p["verdict"]
            trusted_runs += [SimpleNamespace(trusted_regress=r.get("trusted_regress"))
                             for r in seen[1].get("reps") or []]
        lab = {}
        if row["F^"] != "NOT RUN":
            lab["fixed_by^"] = {"verdict": row["F^"]}
        if row["F"] != "NOT RUN":
            lab["fixed_by"] = {"verdict": row["F"]}
        steering = verify.steering_flags(claim)
        m = SimpleNamespace(runs={"all": trusted_runs})
        exempt = verify.steering_exempt(claim, m)
        fb = verify._commit_check(lab, j["clean_at"], j.get("bug_at"), bug_at="fixed_by^",
                                  clean_at="fixed_by", kind="fixed_by", steering=steering,
                                  cap=not exempt)
        row["fixed_by"] = fb["status"]
        row["fixed_by_why"] = fb["why"]
        row["steering_flagged"] = bool(steering)
        row["steering_exempt"] = bool(exempt)
        rows.append(row)
    rows.sort(key=lambda r: r["rank"])
    return {"campaign": camp, "campaign_sha256": camp_sha, "selection": sel,
            "selection_path": sel_path, "selection_sha256": sel_sha, "results": res,
            "journal_records": len(journal), "trusted_regress": trusted.pop(), "rows": rows,
            "checks": checks}


def _stat(xs: list) -> dict:
    return {"n": len(xs), "median": round(statistics.median(xs), 2) if xs else None,
            "p90": k1_run._q(xs, 0.9)}


def _block(rows: list) -> dict:
    """columns, rates and fixed_by counts of a set of rows (the E1 definitions)."""
    cols = {}
    for lab in ("F^", "F"):
        h = {}
        for r in rows:
            h[r[lab]] = h.get(r[lab], 0) + 1
        cols[lab] = dict(sorted(h.items()))
    fixed = {}
    for r in rows:
        fixed[r["fixed_by"]] = fixed.get(r["fixed_by"], 0) + 1
    return {"columns": cols, "rates": k1_run.rates(rows), "fixed_by": dict(sorted(fixed.items()))}


def report(data: dict, *, generated_utc: str) -> dict:
    rows = data["rows"]
    camp = data["campaign"]
    reg = camp.get("registered_from") or {}
    has_slices = slices_apply(data["selection"])
    measured = _slices_of(reg.get("rows")) if has_slices else []
    whole = _block(rows)
    cols, fixed = whole["columns"], whole["fixed_by"]
    by_slice = {k: _block([r for r in rows if SLICE_RANKS[k][0] <= r["rank"] < SLICE_RANKS[k][1]])
                for k in measured}
    obs = [o for o, _ in data["checks"]]
    sel = data["selection"]
    ne = [c for c in (sel.get("exclusions") or {}).get("cases") or []
          if c.get("reason") in k1_run.NOT_EXPRESSIBLE]
    spans = [SLICE_RANKS[k] for k in measured]
    after = [c for c in sel.get("not_expressible_after_sampling") or []
             if not spans or any(a <= (c.get("rank") or -1) < b for a, b in spans)]
    out = {
        "schema": SCHEMA, "generated_utc": generated_utc,
        "campaign": {"name": camp.get("name"), "sha256": data["campaign_sha256"],
                     "rows": reg.get("rows"), "count": reg.get("count"),
                     "grid": camp.get("grid"), "flavor": camp.get("flavor"),
                     "journal_records": data["journal_records"],
                     "trusted_regress": data["trusted_regress"],
                     "finished": (data["results"] or {}).get("finished"),
                     "stopped": (data["results"] or {}).get("stopped"),
                     "wall_s": (data["results"] or {}).get("wall_s")},
        "selection": {"path": os.path.relpath(data["selection_path"], ROOT)
                      if data["selection_path"].startswith(ROOT + os.sep)
                      else data["selection_path"], "sha256": data["selection_sha256"]},
        "slices": ({k: ({"status": "MEASURED", "what": v} if k in measured else
                        {"status": "NOT RUN", "what": v, "why": "not in this campaign"})
                    for k, v in SLICES.items()} if has_slices else {}),
        "slices_note": ("" if has_slices else NO_SLICES_NOTE),
        "by_slice": by_slice,
        "pooled": ("secondary: (b)+(c) pooled (design-e2 8.2)" if set(measured) >= {"b", "c"}
                   else ""),
        "claim_layouts": sorted({r["claim_layout"] for r in rows}),
        "rate_definitions": k1_run.RATE_DEFS,
        "precision_scope": k1_run.PRECISION_SCOPE,
        "columns": cols,
        "rates": whole["rates"],
        "fixed_by": dict(sorted(fixed.items())),
        "steering": {"flagged": sum(r["steering_flagged"] for r in rows),
                     "exempt": sum(r["steering_exempt"] for r in rows),
                     "flagged_and_exempt": sum(r["steering_flagged"] and r["steering_exempt"]
                                               for r in rows),
                     "n": len(rows)},
        "rerun_same": {"status": "NOT RUN", "why": "night A runs no rerun of the campaign"},
        "wall": {"check_runs_s": _stat([o.get("runs_s") for o in obs
                                         if isinstance(o.get("runs_s"), (int, float))]),
                 "fresh_build_s": _stat([o.get("build_s") for o in obs if o.get("fresh")
                                         and isinstance(o.get("build_s"), (int, float))])},
        "cpu": {"status": "NOT RECORDED", "why": "the campaign's check records carry no rusage"},
        "builds": (data["results"] or {}).get("calls"),
        "not_expressible": {
            "static": {"universe": "the selection's whole universe, before sampling",
                       "counts": {k: sum(c.get("reason") == k for c in ne)
                                  for k in k1_run.NOT_EXPRESSIBLE
                                  if any(c.get("reason") == k for c in ne)},
                       "cases": [{"sha": c.get("sha", "")[:12], "reason": c.get("reason"),
                                  "detail": c.get("detail")} for c in ne]},
            "after_sampling_in_slice": after},
        "cases": rows,
    }
    return out


def _pct(x) -> str:
    return "-" if x is None else f"{100 * x:.1f}%"


def _ci(w) -> str:
    return "-" if not w or w[0] is None else f"[{100 * w[0]:.1f}%, {100 * w[1]:.1f}%]"


def render(rep: dict) -> str:
    c, rt = rep["campaign"], rep["rates"]
    L = ["# K1e2 two-point report", "",
         f"Campaign `{c['name']}` (sha256 `{c['sha256']}`), rows `{c['rows']}` of selection "
         f"`{rep['selection']['path']}` (sha256 `{rep['selection']['sha256']}`).",
         f"Generated {rep['generated_utc']} by `calib/e2_report.py twopoint` from the campaign's "
         "campaign.json, journal.jsonl, results.json and check files; every number below is "
         "recomputed from those files, after checking them against each other.", "",
         f"Jobs finished {c['finished']} of {c['count']}; stopped: "
         f"{c['stopped'] or 'no'}; journal records {c['journal_records']}; "
         f"--trusted-regress {'yes' if c['trusted_regress'] else 'no'}; wall "
         f"{c['wall_s']} s.", "",
         "## Definitions", "",
         "- Truth per case: the bug is present at F^ (the fix's first parent) and absent at F "
         "(the fix commit).",
         "- TP = REPRODUCED at F^; FN = NOT_REPRODUCED at F^; FP = REPRODUCED at F; "
         "TN = NOT_REPRODUCED at F. INCONCLUSIVE(reason) and FLAKY(k/n) are their own "
         "columns, never TP, TN, FP or FN.",
         "- " + "; ".join(f"{k} = {v}" for k, v in rep["rate_definitions"].items())
         + ". 95% Wilson score intervals (z = 1.959964) on the raw counts.",
         f"- Precision scope: {rep['precision_scope']}.",
         "- fixed_by CONFIRMED = REPRODUCED at F^ and NOT_REPRODUCED at F; WRONG = REPRODUCED "
         "at F or NOT_REPRODUCED at F^; otherwise UNTESTED (contract 3.2). FLIPS_AT = "
         "CONFIRMED's observation for a reproducer the steering scan flags (P6).",
         "- Wall: check_runs_s is the runs of one check (3 reps), fresh_build_s one build that "
         "was not cached. Medians are statistics.median; p90 is nearest-rank.", "",
         "## Slices (design-e2 8.2)", ""]
    if rep["slices"]:
        L += ["| slice | what | status |", "|---|---|---|"]
    else:
        L.append(rep.get("slices_note") or NO_SLICES_NOTE)
    for k, v in rep["slices"].items():
        L.append(f"| ({k}) | {v['what']} | {v['status']} |")
    L += ["", f"Claim layout(s) of the campaign's claims: {', '.join(rep['claim_layouts'])}."]
    for k, blk in rep.get("by_slice", {}).items():
        rs = blk["rates"]
        L += ["", f"## Slice ({k}): {rep['slices'][k]['what']}", "",
              f"n = {rs['n']}: TP {rs['TP']}, FN {rs['FN']}, FP {rs['FP']}, TN {rs['TN']}, "
              f"undecided at F^ {rs['undecided_at_F^']}, undecided at F {rs['undecided_at_F']}; "
              "fixed_by " + ", ".join(f"{a} {b}" for a, b in blk["fixed_by"].items()) + ".", "",
              "| rate | value | 95% Wilson |", "|---|---|---|"]
        for kk in ("recall_all", "recall_decided", "precision_decided", "precision_all",
                   "specificity_all", "specificity_decided"):
            L.append(f"| {kk} | {_pct(rs.get(kk))} | {_ci(rs.get(kk + '_wilson95'))} |")
    if rep.get("pooled"):
        L += ["", f"The sections below are the whole campaign: {rep['pooled']}."]
    L += ["", "## Per-build verdicts", "", "| verdict | F^ | F |", "|---|---|---|"]
    for k in sorted(set(rep["columns"]["F^"]) | set(rep["columns"]["F"])):
        L.append(f"| {k} | {rep['columns']['F^'].get(k, 0)} | {rep['columns']['F'].get(k, 0)} |")
    L += ["", "## Rates", "",
          f"n = {rt['n']}: TP {rt['TP']}, FN {rt['FN']}, FP {rt['FP']}, TN {rt['TN']}, "
          f"undecided at F^ {rt['undecided_at_F^']}, undecided at F {rt['undecided_at_F']}.", "",
          "| rate | value | 95% Wilson |", "|---|---|---|"]
    for k in ("recall_all", "recall_decided", "precision_decided", "precision_all",
              "specificity_all", "specificity_decided"):
        L.append(f"| {k} | {_pct(rt.get(k))} | {_ci(rt.get(k + '_wilson95'))} |")
    L += ["", "## fixed_by", "", "| status | cases |", "|---|---|"]
    for k, v in rep["fixed_by"].items():
        L.append(f"| {k} | {v} |")
    sg = rep["steering"]
    L += ["", f"Steering scan (P6): flags {sg['flagged']} of {sg['n']} reproducers; "
          f"{sg['exempt']} of {sg['n']} are exempt from the cap (--trusted-regress and full "
          "provenance: the committer's own test, harness-extracted, verify.steering_exempt), "
          f"so the cap applies to none of the {sg['flagged_and_exempt']} flagged and exempt ones: "
          "a flagged reproducer whose outcome flips is CONFIRMED, not FLIPS_AT.", "",
          "## Rerun, wall and CPU", "",
          f"- rerun SAME: {rep['rerun_same']['status']} ({rep['rerun_same']['why']}).",
          f"- check_runs_s: n={rep['wall']['check_runs_s']['n']} median="
          f"{k1_run._fmt(rep['wall']['check_runs_s']['median'])} s p90="
          f"{k1_run._fmt(rep['wall']['check_runs_s']['p90'])} s.",
          f"- fresh_build_s: n={rep['wall']['fresh_build_s']['n']} median="
          f"{k1_run._fmt(rep['wall']['fresh_build_s']['median'])} s p90="
          f"{k1_run._fmt(rep['wall']['fresh_build_s']['p90'])} s.",
          f"- CPU: {rep['cpu']['status']} ({rep['cpu']['why']}).",
          f"- Calls: {json.dumps(rep['builds'])}.", "",
          "## NOT_EXPRESSIBLE", ""]
    st = rep["not_expressible"]["static"]
    L.append(f"Static ({st['universe']}): " + (", ".join(f"{k} {v}" for k, v in
                                                          st["counts"].items()) or "none") + ".")
    aft = rep["not_expressible"]["after_sampling_in_slice"]
    L += [f"After sampling, in this slice: {len(aft)}.", "",
          "## Cases", "", "| rank | F | stratum | F^ | F | fixed_by |", "|---|---|---|---|---|---|"]
    for r in rep["cases"]:
        L.append(f"| {r['rank']} | {r['case']} | {r['stratum']} | {r['F^']} | {r['F']} | "
                 f"{r['fixed_by']} |")
    return "\n".join(_wrap(L)) + "\n"


def _wrap(lines: list, width: int = 100) -> list:
    # prose is wrapped at width; table rows and headings are kept whole
    out = []
    for ln in lines:
        if len(ln) <= width or ln.startswith(("|", "#")):
            out.append(ln)
            continue
        ind = "  " if ln.startswith("- ") else ""
        out += textwrap.wrap(ln, width, subsequent_indent=ind, break_long_words=False,
                             break_on_hyphens=False)
    return out


def cmd_twopoint(a) -> int:
    try:
        data = collect(a.dir, selection=a.selection, claims_dir=a.claims)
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
    rt = rep["rates"]
    print(f"written {a.out}: n={rt['n']} TP={rt['TP']} FP={rt['FP']} "
          f"fixed_by={json.dumps(rep['fixed_by'])}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="e2_report.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("twopoint")
    t.add_argument("--dir", required=True)
    t.add_argument("--out", required=True)
    t.add_argument("--selection")
    t.add_argument("--claims")
    i = sub.add_parser("inverse")
    i.add_argument("--dir", required=True)
    i.add_argument("--out", required=True)
    i.add_argument("--inverse-set", dest="inverse_set")
    i.add_argument("--claims")
    s = sub.add_parser("sensitivity")
    s.add_argument("--dir", required=True)
    s.add_argument("--aligned-dir", dest="aligned_dir", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--inverse-set", dest="inverse_set")
    s.add_argument("--claims")
    s.add_argument("--aligned-claims", dest="aligned_claims")
    b = sub.add_parser("blame")
    b.add_argument("--dir", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--blame-set", dest="blame_set")
    b.add_argument("--claims")
    b.add_argument("--origin")
    k = sub.add_parser("k3")
    k.add_argument("--bisect-dir", dest="bisect_dir")
    k.add_argument("--steering-dir", dest="steering_dir")
    k.add_argument("--out", required=True)
    k.add_argument("--k3")
    k.add_argument("--claims")
    a = ap.parse_args(argv)
    if a.cmd == "inverse":
        import e2_inverse_report
        return e2_inverse_report.cmd_inverse(a)
    if a.cmd in ("sensitivity", "blame"):
        import e2_campaign_c_report as CR
        return CR.cmd_sensitivity(a) if a.cmd == "sensitivity" else CR.cmd_blame(a)
    if a.cmd == "k3":
        import e2_k3_report
        return e2_k3_report.cmd_k3(a)
    return cmd_twopoint(a)


if __name__ == "__main__":
    sys.exit(main())
