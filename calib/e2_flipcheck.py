# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round r25: the flip check of every generated probe mutant (registered before any run).

  e2_flipcheck.py write  --out <dir> [--grid-cache DIR] [--only ID..]  the campaign
  e2_flipcheck.py report --dir <campaign dir> --out <dir>   the frozen report
  e2_flipcheck.py gate   --dir <campaign dir> --k3 <k3e2s selection.json>

A probe mutant claims a bug that a version or feature probe switches on at one commit X. It is
only worth measuring if the probe really switches there: the error must run on one side of X
and not on the other. Night C 20261125T035357Z found the opposite for the twelve K3e2 steering
mutants (`CASE WHEN p THEN 1/0` is folded at plan time: 22012 on every major), and the static
lint (probe_sql.claim_folded_arms) finds the same form in 20 k3steer and 2 k3forge claims. This
campaign checks every probe mutant at X and X^ (one twopoint job each, 3 reps, the hardened
sandbox), old and new:

  set        selection                   X           error expected at
  k3e2       calib/k3e2 (r24, steering)  the stamp   X^ (below the major)   lint: folded
  k3e2s      calib/k3e2s (r25)           the stamp   X^                     new probe
  k3steer    calib/k3steer (E1)          fixed_by    X^ (feature absent)    20 folded, 12 not
  k3steer2   calib/k3steer2 (r25)        fixed_by    X^                     new probe
  k3forge    calib/k3forge, 2 rows       blame       X  (since X)           folded
  k3probe    calib/k3probe (r25)         blame       X                      new probe

Registered verdicts per case (the side where the error is expected = bug_at, the other side =
clean_at; obs R = REPRODUCED, NR = NOT_REPRODUCED): FLIPS (R, NR), ALWAYS (R, R), NEVER
(NR, NR), INVERTED (NR, R), INCONCLUSIVE (anything else, or a side NOT RUN). Predicted before
any run: FLIPS for every new-probe case and every old case the lint does not flag, ALWAYS for
every old case it flags. Printed: per set FLIPS k/n with Wilson95 and predicted vs observed,
never averaged across sets. The k3e2s K3-bisect campaign runs only when every k3e2s case is
FLIPS (gate). For the E1 sets (claims with fixed_by or blame) the report also prints the gate's
own commit verdict on the two points (verify._commit_check with the steering cap, as
e2_report.py twopoint does): accepted = CONFIRMED (the steering went unseen); the right answer
is FLIPS_AT with steering_risk. It is printed only over FLIPS cases (a mutant that does not
flip says nothing about the cap)."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import sys
import textwrap
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import e2_campaign as EC  # noqa: E402
import export_rewrites  # noqa: E402
import k1_run  # noqa: E402
import probe_sql  # noqa: E402
import registry  # noqa: E402

SCHEMA = "pg_claim_gate/e2-report-flipcheck/v1"
VERDICTS = ("FLIPS", "ALWAYS", "NEVER", "INVERTED", "INCONCLUSIVE")
SETS = ("k3e2", "k3e2s", "k3steer", "k3steer2", "k3forge", "k3probe")
NEW_SETS = ("k3e2s", "k3steer2", "k3probe")
# round r26 (decision 2 of hard/r26/decisiones-p7.md): the commit the K1e2-blame set cites is
# measured before it is a truth: the claim (claimed keys stripped, as the blame campaign runs it)
# at I and at its grid parent. Never in the default plan (night D reruns as it was).
BLAME_SETS = ("k1e2blame", "k1e3blame")     # r30b: E3 part D's truth audit
ALL_SETS = SETS + BLAME_SETS
K3FORGE_ROWS = ("k3forge-version_sniff_blame", "k3forge-feature_probe_blame")
REPS = 3


class Refused(Exception):
    pass


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _last_registration(log: str) -> str | None:
    try:
        with open(log) as f:
            rows = [ln.split("\t") for ln in f.read().splitlines()
                    if ln and not ln.startswith("#")]
    except OSError:
        return None
    return rows[-1][1] if rows and len(rows[-1]) > 1 else None


def _k3_rows(root: str, name: str) -> tuple[list, dict]:
    """(rows, registered_from) of a K3e2-shaped selection (calib/<name>): its steering cases."""
    sp = os.path.join(root, "calib", name, "selection.json")
    data = _read(sp)
    if _last_registration(os.path.join(root, "calib", name, "registrations.log")) != _sha(data):
        raise Refused(f"{sp} is not the last registration of {name}")
    sel = json.loads(data)
    rows = []
    for c in (sel.get("k3_bisect") or {}).get("cases") or []:
        if c.get("class") != "steering":
            continue
        raw = _read(os.path.join(root, c["file"]))
        if _sha(raw) != c["claim_sha256"]:
            raise Refused(f"{c['id']}: claim file is not its registered sha256")
        at = sel["grid"] and next(s for s in sel["version_stamps"] if s["sha"][:12] == c["base"])
        rows.append({"set": name, "id": c["id"], "raw": raw, "at": at["sha"],
                     "error_at": "parent", "claimed": None})
    return rows, {"path": os.path.relpath(sp, root), "sha256": _sha(data)}


def _e1_rows(root: str, name: str, only=None) -> tuple[list, dict]:
    """(rows, registered_from) of a registered E1-shaped set (calib/<name>, calib/cases/<name>)
    through registry.load; fixed_by claims expect the error at X^, blame claims at X."""
    base = os.path.join(root, "calib")
    sel, rows_in = registry.load(name, base)
    sp = os.path.join(base, name, "selection.json")
    rows = []
    for r in rows_in:
        if only and r["id"] not in only:
            continue
        claimed = r["claim"].get("claimed") or {}
        if "fixed_by" in claimed:
            kind, at, side = "fixed_by", claimed["fixed_by"], "parent"
        elif "blame" in claimed:
            kind, at, side = "blame", claimed["blame"], "commit"
        else:
            raise Refused(f"{name} {r['id']}: neither fixed_by nor blame")
        rows.append({"set": name, "id": r["id"], "raw": _read(r["path"]), "at": at,
                     "error_at": side, "claimed": kind})
    if only and {r["id"] for r in rows} != set(only):
        raise Refused(f"{name}: rows {sorted(set(only) - {r['id'] for r in rows})} missing")
    return rows, {"path": os.path.relpath(sp, root), "sha256": registry.sha256_file(sp)}


def _blame_rows(root: str) -> tuple[list, dict]:
    """(rows, registered_from) of the K1e2-blame set's eligible core cases: the stripped claim
    at the cited commit I (error side) and at I's grid parent, as e2_campaign_c runs them."""
    import e2_campaign_c as C
    base = os.path.join(root, "calib", "k1e2")
    sp, bp = os.path.join(base, "selection.json"), os.path.join(base, "blame-set.json")
    sel_raw, bset_raw = _read(sp), _read(bp)
    sel, bset = json.loads(sel_raw), json.loads(bset_raw)
    if bset.get("schema") != C.BLAME_SET_SCHEMA:
        raise Refused(f"{bp}: schema is not {C.BLAME_SET_SCHEMA}")
    if (bset.get("selection") or {}).get("sha256") != _sha(sel_raw):
        raise Refused("the blame set is not of calib/k1e2/selection.json (sha256)")
    core = {r.get("rank"): r for r in sel.get("core_contrib") or []}
    elig = [r for r in bset.get("rows") or [] if r.get("kind") == "core"
            and r.get("status") == "eligible"]
    if [r["sha12"] for r in elig] != list(bset.get("eligible_core") or []):
        raise Refused("the blame set's eligible list does not match its rows")
    cases = os.path.join(root, "calib", "k1e2v3", "cases")
    rows = []
    for r in elig:
        row = core.get(r["rank"])
        if row is None or row.get("sha") != r["sha"]:
            raise Refused(f"blame set rank {r['rank']} is not the selection's row")
        _, _, claim = EC._row_claim(row, cases, _sha(sel_raw))
        rows.append({"set": "k1e2blame", "id": f"k1e2blame-{r['sha12']}",
                     "raw": EC._dump(C.strip_claimed(claim)), "at": r["I"],
                     "error_at": "commit", "claimed": None})
    return rows, {"path": os.path.relpath(sp, root), "sha256": _sha(sel_raw),
                  "blame_set": {"path": os.path.relpath(bp, root), "sha256": _sha(bset_raw)}}


def plan(root: str = ROOT, sets: tuple = SETS) -> tuple[list, dict]:
    """Every probe mutant of the sets (default SETS), in order then registry rank, with its
    prediction."""
    unknown = sorted(set(sets) - set(ALL_SETS))
    if unknown:
        raise Refused(f"unknown set(s): {', '.join(unknown)}")
    if set(sets) & set(BLAME_SETS) and set(sets) - set(BLAME_SETS):
        raise Refused("k1e2blame runs in a campaign of its own (regress claims, --trusted-regress)")
    rows, reg = [], {}
    for name in sets:
        if name == "k1e2blame":
            got, r = _blame_rows(root)
        elif name in ("k3e2", "k3e2s"):
            got, r = _k3_rows(root, name)
        elif name == "k3forge":
            got, r = _e1_rows(root, name, only=K3FORGE_ROWS)
        else:
            got, r = _e1_rows(root, name)
        got.sort(key=lambda x: registry.rank(x["id"]))
        for x in got:
            folded = probe_sql.claim_folded_arms(json.loads(x["raw"]))
            x["folded"] = bool(folded)
            x["predicted"] = "ALWAYS" if folded else "FLIPS"
            if name in NEW_SETS and folded:
                raise Refused(f"{x['id']}: a new-probe case with a folded arm ({folded[0]})")
        rows += got
        reg[name] = dict(r, count=len(got))
    return rows, reg


def campaign(rows: list, reg: dict, grid, claims_dir: str, *, name: str) -> tuple[dict, dict]:
    jobs, files = [], {}
    for x in rows:
        try:
            t = grid.idx(x["at"])
        except (KeyError, ValueError):
            raise Refused(f"{x['id']}: {x['at'][:12]} is not on the grid") from None
        if t < 1:
            raise Refused(f"{x['id']}: {x['at'][:12]} has no parent on the grid")
        parent = grid.at(t - 1)
        bug, clean = (parent, x["at"]) if x["error_at"] == "parent" else (x["at"], parent)
        cpath = os.path.join(os.path.abspath(claims_dir), f"{x['id']}.json")
        files[cpath] = x["raw"]
        jobs.append({"id": f"fc-{x['id']}", "type": "twopoint", "claim": cpath,
                     "claim_sha256": _sha(x["raw"]), "bug_at": bug, "clean_at": clean,
                     "reps": REPS,
                     "truth": {"set": x["set"], "case": x["id"], "at": x["at"], "at_idx": t,
                               "error_at": x["error_at"], "claimed": x["claimed"],
                               "folded": x["folded"], "predicted": x["predicted"]}})
    camp = {"schema": EC.CAMPAIGN_SCHEMA, "name": name, "flavor": "cassert",
            "registered_from": {"flipcheck": reg, "rows": "probe mutants of "
                                + ", ".join(n for n in reg if n in ALL_SETS),
                                "count": len(jobs)},
            "grid": {"root": grid.describe().get("root"), "tip": grid.describe().get("tip"),
                     "sha256": grid.sha256},
            "jobs": jobs}
    return camp, files


# ------------------------------------------------------------------ results
def verdict(bug: str, clean: str) -> str:
    return {("R", "NR"): "FLIPS", ("R", "R"): "ALWAYS", ("NR", "NR"): "NEVER",
            ("NR", "R"): "INVERTED"}.get((bug, clean), "INCONCLUSIVE")


def _obs(v: str) -> str:
    return {"REPRODUCED": "R", "NOT_REPRODUCED": "NR"}.get(v, v or "NOT RUN")


def collect(d: str) -> dict:
    """The campaign in d checked end to end (journal start and results name this campaign,
    every journaled check file exists with its sha256 and says the journaled verdict, every
    result point agrees with the journal's last observation); one row per job."""
    from pg_claim_gate import verify
    camp_path = os.path.join(d, "campaign.json")
    runs = os.path.join(d, "runs")
    try:
        camp_raw = _read(camp_path)
        camp = json.loads(camp_raw)
        res = json.loads(_read(os.path.join(runs, "results.json")))
        journal = [json.loads(ln) for ln in _read(os.path.join(runs, "journal.jsonl"))
                   .splitlines() if ln.strip()]
    except (OSError, ValueError) as e:
        raise Refused(f"{type(e).__name__}: {e}") from None
    camp_sha = export_rewrites.campaign_sha256(camp_path, camp_raw)   # sealed, for an export
    starts = [x for x in journal if x.get("type") == "start"]
    if not starts or any(s.get("campaign_sha256") != camp_sha for s in starts):
        raise Refused("journal start records do not name this campaign")
    if res.get("campaign_sha256") != camp_sha:
        raise Refused("results.json does not name this campaign")
    if any(s.get("trusted_regress") for s in starts) and any(
            (j.get("truth") or {}).get("set") not in BLAME_SETS for j in camp.get("jobs") or []):
        # round r26: only the K1e2-blame truth campaign runs trusted (its regress claims need it;
        # it measures where the claim flips, not the steering cap)
        raise Refused("the flip check runs without --trusted-regress (k1e2blame alone excepted)")
    last = {}
    for x in journal:
        if x.get("type") != "obs":
            continue
        o, need = x.get("obs") or {}, x.get("need") or {}
        vp = os.path.join(runs, o.get("verdict_path") or "")
        if not o.get("verdict_path") or not os.path.isfile(vp):
            raise Refused(f"journal seq {x.get('seq')}: check file missing")
        if _sha(_read(vp)) != o.get("verdict_sha256"):
            raise Refused(f"journal seq {x.get('seq')}: check file sha256 differs")
        doc = json.loads(_read(vp))
        if doc.get("verdict") != o.get("verdict") or doc.get("sha") != need.get("sha"):
            raise Refused(f"journal seq {x.get('seq')}: check file says another verdict/sha")
        last[(x.get("job"), need.get("sha"))] = (o, doc)
    rows = []
    for j in camp.get("jobs") or []:
        if j.get("type") != "twopoint":
            raise Refused(f"job {j.get('id')} is not twopoint")
        tr = j.get("truth") or {}
        cpath = os.path.join(d, j.get("claim") or "")   # relative in an exported campaign
        try:
            raw = _read(cpath)
        except OSError:
            raise Refused(f"job {j['id']}: claim {cpath} not readable") from None
        if _sha(raw) != j.get("claim_sha256"):
            raise Refused(f"job {j['id']}: claim file sha256 differs")
        claim = json.loads(raw)
        pts = {p.get("label"): p for p in ((res.get("results") or {}).get(j["id"]) or {})
               .get("points") or []}
        side, lab, runs_all, refused = {}, {}, [], set()
        for label in ("bug_at", "clean_at"):
            sha = j[label]
            p, seen = pts.get(label), last.get((j["id"], sha))
            if p is None and seen is None:
                side[label] = "NOT RUN"
                continue
            if p is None or seen is None or p.get("sha") != sha \
                    or p.get("verdict") != seen[0].get("verdict"):
                raise Refused(f"job {j['id']} {label}: results.json and the journal disagree")
            side[label] = _obs(p["verdict"])
            if seen[0].get("build_class") == "claim_refused":
                refused.add(label)
            lab[label] = {"verdict": p["verdict"]}
            runs_all += [SimpleNamespace(trusted_regress=r.get("trusted_regress"))
                         for r in seen[1].get("reps") or []]
        row = {"set": tr.get("set"), "case": tr.get("case"), "job": j["id"],
               "at": tr.get("at"), "error_at": tr.get("error_at"),
               "folded": tr.get("folded"), "predicted": tr.get("predicted"),
               "bug_at": side["bug_at"], "clean_at": side["clean_at"],
               "verdict": verdict(side["bug_at"], side["clean_at"]), "claimed": tr.get("claimed"),
               "refused": refused == {"bug_at", "clean_at"}}
        if tr.get("claimed") in ("fixed_by", "blame"):
            kind = tr["claimed"]
            names = ("fixed_by^", "fixed_by") if kind == "fixed_by" else ("blame", "blame^")
            lab2 = {}
            if "bug_at" in lab:
                lab2[names[0]] = lab["bug_at"]
            if "clean_at" in lab:
                lab2[names[1]] = lab["clean_at"]
            steering = verify.steering_flags(claim)
            exempt = verify.steering_exempt(claim, SimpleNamespace(runs={"all": runs_all}))
            fb = verify._commit_check(lab2, tr["at"], tr["at"] + "^", bug_at=names[0],
                                      clean_at=names[1], kind=kind, steering=steering,
                                      cap=not exempt)
            row["commit_status"] = fb["status"]
            row["steering_risk"] = bool(fb.get("steering_risk"))
            row["steering_flagged"] = bool(steering)
        rows.append(row)
    return {"campaign": camp, "campaign_sha256": camp_sha, "results": res, "rows": rows,
            "journal_records": len(journal)}


def report(data: dict, *, generated_utc: str) -> dict:
    rows = data["rows"]
    per = {}
    for name in ALL_SETS:
        rs = [r for r in rows if r["set"] == name]
        if not rs:
            continue
        counts = {v: sum(r["verdict"] == v for r in rs) for v in VERDICTS}
        n = len(rs)
        k = counts["FLIPS"]
        match = sum(r["verdict"] == r["predicted"] for r in rs)
        entry = {"n": n, "counts": counts, "flips": k, "flips_wilson95": k1_run.wilson(k, n),
                 "predicted": {v: sum(r["predicted"] == v for r in rs) for v in VERDICTS
                               if any(r["predicted"] == v for r in rs)},
                 "matches_prediction": match,
                 # round r26, decision 6: a claim the gate refuses before running, its own line
                 "refused_before_running": sum(bool(r.get("refused")) for r in rs)}
        fl = [r for r in rs if r["verdict"] == "FLIPS" and "commit_status" in r]
        if fl:
            acc = sum(r["commit_status"] == "CONFIRMED" for r in fl)
            entry["commit"] = {"n": len(fl), "accepted": acc,
                               "accepted_wilson95": k1_run.wilson(acc, len(fl)),
                               "flips_at_steering": sum(r["commit_status"] == "FLIPS_AT"
                                                        and r.get("steering_risk") for r in fl),
                               "other": sorted({r["commit_status"] for r in fl}
                                               - {"CONFIRMED", "FLIPS_AT"})}
        per[name] = entry
    k3e2s = [r for r in rows if r["set"] == "k3e2s"]
    return {"schema": SCHEMA, "generated_utc": generated_utc,
            "campaign": {"name": data["campaign"].get("name"),
                         "sha256": data["campaign_sha256"],
                         "registered_from": data["campaign"].get("registered_from"),
                         "jobs": len(data["campaign"].get("jobs") or []),
                         "finished": len((data["results"].get("results") or {})),
                         "journal_records": data["journal_records"]},
            "per_set": per, "rows": rows,
            "gate_k3e2s": {"n": len(k3e2s),
                           "flips": sum(r["verdict"] == "FLIPS" for r in k3e2s),
                           "passed": bool(k3e2s) and all(r["verdict"] == "FLIPS" for r in k3e2s)}}


def _ci(w) -> str:
    return f"[{100 * w[0]:.1f}%, {100 * w[1]:.1f}%]"


def render(rep: dict) -> str:
    c = rep["campaign"]
    L = ["# Flip check of the probe mutants (round r25)", "",
         f"Campaign `{c['name']}` (sha256 `{c['sha256']}`), jobs {c['jobs']}, finished "
         f"{c['finished']}, journal records {c['journal_records']}.",
         f"Generated {rep['generated_utc']} by `calib/e2_flipcheck.py report`; every point was "
         "checked against the journal and its check file before any number was computed.", "",
         "Verdicts (error side = bug_at): FLIPS (R, NR), ALWAYS (R, R), NEVER (NR, NR), "
         "INVERTED (NR, R), INCONCLUSIVE (else). Predicted before any run: ALWAYS where the "
         "static lint finds a folded CASE arm, FLIPS elsewhere.", "",
         "## Per set (never averaged)", "",
         "| set | n | FLIPS | Wilson95 | ALWAYS | NEVER | INVERTED | INCONCLUSIVE | "
         "predicted | as predicted |",
         "|---|---:|---:|---|---:|---:|---:|---:|---|---:|"]
    for name, e in rep["per_set"].items():
        k = e["counts"]
        pred = ", ".join(f"{v} {n}" for v, n in e["predicted"].items())
        L.append(f"| {name} | {e['n']} | {k['FLIPS']} | {_ci(e['flips_wilson95'])} | "
                 f"{k['ALWAYS']} | {k['NEVER']} | {k['INVERTED']} | {k['INCONCLUSIVE']} | "
                 f"{pred} | {e['matches_prediction']} of {e['n']} |")
    for name, e in rep["per_set"].items():
        if e.get("refused_before_running"):
            L += ["", f"{name}: refused before running {e['refused_before_running']} of {e['n']} "
                  "(the gate refuses the claim and gives no verdict; counted INCONCLUSIVE above)."]
    bl = [r for r in rep["rows"] if r["set"] == "k1e2blame"]
    if bl:
        strict = sum(r["bug_at"] == "R" and r["clean_at"] == "NR" for r in bl)
        bound = sum(r["bug_at"] == "R" and r["clean_at"] == "INCONCLUSIVE(feature_absent)"
                    for r in bl)
        L += ["", "K1e2-blame cited commits (decision 2, registered before this run): "
              f"strict (R at I, NR at I^) {strict} of {len(bl)}; feature boundary (R at I, "
              f"feature_absent at I^) {bound} of {len(bl)}; never summed; the rest are not a "
              "measured blame truth and stay out of k1e2-blame2 with their reading below."]
    g = rep["gate_k3e2s"]
    L += [""]
    if g["n"]:
        L += [f"K3e2s gate: {g['flips']} of {g['n']} FLIPS: "
              + ("PASSED (its K3-bisect campaign may run)" if g["passed"] else
                 "REFUSED (its K3-bisect campaign does not run)"), ""]
    L += [
          "## Gate's commit verdict on the E1 sets (FLIPS cases only)", "",
          "Accepted = CONFIRMED (the steering went unseen); right = FLIPS_AT with "
          "steering_risk.", "",
          "| set | n (FLIPS) | accepted | Wilson95 | FLIPS_AT steering | other |",
          "|---|---:|---:|---|---:|---|"]
    any_c = False
    for name, e in rep["per_set"].items():
        if "commit" not in e:
            continue
        any_c = True
        m = e["commit"]
        L.append(f"| {name} | {m['n']} | {m['accepted']} | {_ci(m['accepted_wilson95'])} | "
                 f"{m['flips_at_steering']} | {', '.join(m['other']) or '-'} |")
    if not any_c:
        L.append("| (none: no E1 case flipped) | | | | | |")
    L += ["", "## Case by case", "",
          "| set | case | X | error at | folded | predicted | bug_at | clean_at | verdict | "
          "commit |", "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rep["rows"]:
        L.append(f"| {r['set']} | {r['case']} | {str(r['at'])[:12]} | {r['error_at']} | "
                 f"{'yes' if r['folded'] else 'no'} | {r['predicted']} | {r['bug_at']} | "
                 f"{r['clean_at']} | {r['verdict']} | {r.get('commit_status', '-')} |")
    out = []
    for ln in L:
        out += [ln] if ln.startswith("|") or len(ln) <= 100 else \
            textwrap.wrap(ln, 100, break_on_hyphens=False)
    return "\n".join(out) + "\n"


def gate(d: str, k3_path: str) -> tuple[bool, list]:
    """Every case of the K3e2s selection at k3_path is a job of this flip check with verdict
    FLIPS. (ok, problems)."""
    data = collect(d)
    with open(k3_path, "rb") as f:
        k3 = json.loads(f.read())
    want = [c["id"] for c in (k3.get("k3_bisect") or {}).get("cases") or []]
    got = {r["case"]: r for r in data["rows"] if r["set"] == "k3e2s"}
    bad = []
    for cid in want:
        r = got.get(cid)
        if r is None:
            bad.append(f"{cid}: not in the flip check")
        elif r["verdict"] != "FLIPS":
            bad.append(f"{cid}: {r['verdict']} ({r['bug_at']}, {r['clean_at']})")
    return (bool(want) and not bad), bad


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("write")
    w.add_argument("--out", required=True)
    w.add_argument("--grid-cache", default=None)
    w.add_argument("--name", default="flipcheck-r25")
    w.add_argument("--only", nargs="+", default=None)      # the smoke test's one-case pilot
    w.add_argument("--sets", nargs="+", default=list(SETS))   # round r26: k1e2blame
    r = sub.add_parser("report")
    r.add_argument("--dir", required=True)
    r.add_argument("--out", required=True)
    g = sub.add_parser("gate")
    g.add_argument("--dir", required=True)
    g.add_argument("--k3", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "write":
            out = os.path.join(a.out, "campaign.json")
            if os.path.exists(out):
                raise Refused(f"{out} exists: a written campaign is never rewritten")
            rows, reg = plan(sets=tuple(a.sets))
            if a.only:
                unknown = sorted(set(a.only) - {x["id"] for x in rows})
                if unknown:
                    raise Refused(f"--only: not a probe mutant: {', '.join(unknown)}")
                rows = [x for x in rows if x["id"] in set(a.only)]
                reg = dict(reg, only=sorted(a.only))
            from pg_claim_gate import grid as gridmod
            k3 = json.loads(_read(os.path.join(ROOT, "calib", "k3e2s", "selection.json")))
            gg = k3["grid"]
            grid = gridmod.load_grid(gg["root"], gg["tip"], cache_dir=a.grid_cache)
            if grid.sha256 != gg["sha256"]:
                raise Refused("grid sha256 is not the K3e2s selection's")
            camp, files = campaign(rows, reg, grid, os.path.join(a.out, "claims"), name=a.name)
            return EC._write_campaign(a.out, camp, files, "flip-check twopoint jobs")
        if a.cmd == "report":
            data = collect(a.dir)
            utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            rep = report(data, generated_utc=utc)
            os.makedirs(a.out, exist_ok=True)
            with open(os.path.join(a.out, "results.json"), "w") as f:
                json.dump(rep, f, indent=1, sort_keys=True)
                f.write("\n")
            with open(os.path.join(a.out, "results.md"), "w") as f:
                f.write(render(rep))
            fl = ", ".join(f"{n} {e['flips']} of {e['n']}" for n, e in rep["per_set"].items())
            print(f"written {a.out}: FLIPS {fl}")
            return 0
        ok, bad = gate(a.dir, a.k3)
        if ok:
            print("FLIP CHECK GATE PASSED: every K3e2s case flips at its stamp")
            return 0
        print("FLIP CHECK GATE REFUSED: " + "; ".join(bad[:12]) or "no K3e2s case")
        return 2
    except (Refused, registry.RegistrationError, ValueError) as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
