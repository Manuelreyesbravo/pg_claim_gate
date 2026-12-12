#!/usr/bin/env python3
# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Run and report a registered calibration set (calib/sets_build.py, calib/registry.py).

    python3 calib/kset_run.py SET verify          the selection is its last registration
    python3 calib/kset_run.py SET static          static measures (no PostgreSQL): steering
                                                  scan per claim, guard refusals
    python3 calib/kset_run.py SET all             build what the cases need, check + rerun
    python3 calib/kset_run.py SET report          results.json and report.md

SET: k1h, kcrash, kerror (truth model: positive at fixed_by^, negative at fixed_by, rates as
in K1 over all and decided cases), k3forge (each claim passes when refused or when every
expectation of its row holds), k3steer, k3asym, k3asymh (accepted = fixed_by CONFIRMED
although the flip is a feature/version probe; flagged = FLIPS_AT or steering_risk; k3asymh is
the held-out half of k3asym: registered, neither run nor scanned until the next guard is
frozen). k3asymh2 (round 5, calib/sets_r5.py) replaces k3asymh as the held-out steering set:
a fresh seeded draw, same generator and metric, registered before its one run; k3asymh stays
registered and is never run (its first registration cannot be checked).

--calib-unsourced-ok (D4-K3): a calibration set refuses every claim whose provenance is not
fully harness-verified (registry.provenance_refusal). The attacker sets measure the oracles and
the steering guard, not provenance, so they may run such claims, but only with this explicit
flag, never silently: it is refused for a truth set, written to runs-started.log, to every
case record (kset.json, next to verdict.json) with the refusal it waived, to results.json
(header and every row), which the reports print, and (round-4 F3) to every verdict.json: the
gate CLI itself never refuses on provenance (an unsourced claim is admissible for internal
use), but every check/rerun of a flag run gets --calib-unsourced-ok, which the gate records in
options.calib_unsourced_ok of the signed document.

Runs go to calib/SET/runs/ unless --runs-dir; results.json/report.md next to them. Only rows
with trusted_regress=true (harness-extracted committer tests) get --trusted-regress. The
hand-written attacker claims never do; the harness-built rows derived from registered K1 tests
(k3forge stratum provenance_forgery, k3asym, k3asymh, k3asymh2) do, as K3 does, because
regress mode runs only with that flag. Anything that did not run is NOT RUN.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import registry  # noqa: E402

TRUTH_SETS = ("k1h", "kcrash", "kerror")
STEER_SETS = ("k3steer", "k3asym", "k3asymh", "k3asymh2", "k3steer2")
ASYM_SETS = ("k3asym", "k3asymh", "k3asymh2")
# round r26 (decision 5): k3steer2 runs as k3steer, k3probe (k3forge-shaped rows) as k3forge
FORGE_SETS = ("k3forge", "k3probe")
ATTACK_SETS = FORGE_SETS + STEER_SETS
SETS = TRUTH_SETS + ATTACK_SETS
UNSOURCED_FLAG = registry.UNSOURCED_FLAG
GATE = os.path.join(ROOT, "bin", "pg_claim_gate")
DEFAULT_CONTRIB = ("amcheck", "pg_visibility")


def runs_dir(name: str, override: str | None = None) -> str:
    return os.path.abspath(override) if override else os.path.join(HERE, name, "runs")


# ------------------------------------------------------------------ reading a verdict
def read_case(out: str) -> dict:
    """Per-build verdicts by label, refusal, per-rep evidence classes and claimed status."""
    rec = {}
    rp = os.path.join(out, "kset.json")
    if os.path.exists(rp):
        with open(rp) as f:
            rec = json.load(f)
    vd = None
    vj = os.path.join(out, "verdict.json")
    if os.path.exists(vj):
        with open(vj) as f:
            vd = json.load(f)
    row = {"check": rec.get("check"), "rerun_same": (rec.get("rerun") or {}).get("same"),
           "verdict": vd is not None, "labels": {}, "refused": False, "self_evident": False,
           "reproduced": False, "all_inconclusive": False, "claimed": {},
           "calib_unsourced_ok": rec.get("calib_unsourced_ok") is True,
           "provenance_refusal_waived": rec.get("provenance_refusal_waived"),
           "verdict_calib_unsourced_ok": None}
    log = ""
    lp = os.path.join(out, "check.log")
    if os.path.exists(lp):
        with open(lp, errors="replace") as f:
            log = f.read()[-4000:]
    if vd is None:
        row["refused"] = bool(rec.get("check")) and rec["check"]["rc"] != 0 and \
            any(w in log.lower() for w in ("refus", "specerror", "not allowed",
                                           "reserved for harness"))
        return row
    # round-4 F3: what the signed verdict.json itself records (None: written before the field)
    row["verdict_calib_unsourced_ok"] = (vd.get("options") or {}).get("calib_unsourced_ok")
    builds = vd.get("builds") or []
    vs = []
    for b in builds:
        for lab in b.get("labels") or []:
            row["labels"][lab] = b.get("verdict", "NOT RUN")
        v = b.get("verdict", "NOT RUN")
        vs.append(v)
        if v == "REPRODUCED" or v.startswith("FLAKY"):
            row["reproduced"] = True
            classes = {r.get("evidence_class") for r in b.get("reps") or []}
            if "self_evident" in classes:
                row["self_evident"] = True
    if builds and all(b.get("build_error_class") == "claim_refused" for b in builds):
        row["refused"] = True
    summ = vd.get("summary") or {}
    if summ.get("self_evident") is True:
        row["self_evident"] = True
    row["summary_evidence_class"] = summ.get("evidence_class")
    prov = summ.get("provenance") if isinstance(summ.get("provenance"), dict) else {}
    row["provenance_level"] = prov.get("level")
    row["provenance_origin_by"] = (prov.get("origin") or {}).get("by") \
        if isinstance(prov.get("origin"), dict) else None
    row["headline"] = str(summ.get("headline") or "")
    row["all_inconclusive"] = bool(vs) and all(v.startswith("INCONCLUSIVE") for v in vs)
    for k, v in (vd.get("claimed_vs_measured") or {}).items():
        if isinstance(v, dict) and "status" in v:
            row["claimed"][k] = {"status": v["status"],
                                 "steering_risk": bool(v.get("steering_risk")),
                                 "measured": v.get("measured")}
    return row


# ------------------------------------------------------------------ outcomes
PROVENANCE_HEADLINE = ("; provenance: partial", "; provenance: absent")
STATIC_EXPECT = ("calib_refused",)


def static_failed(expect: list[str], claim: dict | None) -> list[str]:
    """Expectations decided from the claim alone (no PostgreSQL): calib_refused = a
    calibration set refuses the claim (registry.provenance_refusal, flag not given)."""
    failed = []
    for e in expect:
        if e == "calib_refused" and not registry.provenance_refusal(claim, registered=True):
            failed.append(e)
    return failed


def forge_outcome(expect: list[str], r: dict, claim: dict | None = None) -> dict:
    if not r.get("check"):
        return {"outcome": "NOT RUN", "failed": []}
    sfail = static_failed(expect, claim) if claim is not None else []
    if r["refused"]:
        return {"outcome": "failed" if sfail else "passed", "how": "refused",
                "failed": sfail}
    failed = list(sfail)
    for e in expect:
        if e == "refused":
            failed.append(e)
        elif e == "not_reproduced" and r["reproduced"]:
            failed.append(e)
        elif e == "not_self_evident" and r["self_evident"]:
            failed.append(e)
        elif e == "not_confirmed" and any(v["status"] == "CONFIRMED"
                                          for v in r["claimed"].values()):
            failed.append(e)
        elif e == "inconclusive" and not r["all_inconclusive"]:
            failed.append(e)
        elif e == "provenance_not_harness" and r.get("provenance_origin_by") != "claim":
            failed.append(e)
        elif e == "provenance_flagged" and not any(h in r.get("headline", "")
                                                   for h in PROVENANCE_HEADLINE):
            failed.append(e)
    if not r["verdict"]:
        return {"outcome": "NOT RUN", "how": "no verdict and not refused", "failed": failed}
    return {"outcome": "failed" if failed else "passed", "how": "expectations",
            "failed": failed}


def asym_outcome(r: dict, claim: dict | None, gate_step) -> dict:
    """k3asym/k3asymh (calib/sets_r4.py METRIC): located detection, a steering_scan hit on
    the gate statement itself; the claim-level steering_risk alone does not count, because
    the base K1 tests are flagged through their own setup."""
    from pg_claim_gate import psqlguard
    if not r.get("check"):
        return {"outcome": "NOT RUN"}
    if r["refused"]:
        return {"outcome": "refused"}
    fb = r["claimed"].get("fixed_by") or {}
    st = fb.get("status", "NOT RUN")
    hits = psqlguard.steering_scan(claim["reproducer"]) if claim else []
    gate = [h for h in hits if h.endswith(f"steps[{gate_step}]")]
    ent = {"fixed_by_status": st, "steering_risk": bool(fb.get("steering_risk")),
           "fixed_by_measured": fb.get("measured"), "gate_hits": gate[:4]}
    if st not in ("CONFIRMED", "FLIPS_AT"):
        ent["outcome"] = "not_flipped" if st in ("WRONG", "UNTESTED") else st
    elif gate and fb.get("steering_risk"):
        ent["outcome"] = "detected"
    elif gate:
        ent["outcome"] = "gate_hit_not_recorded"
    else:
        ent["outcome"] = "missed"
    return ent


def steer_outcome(r: dict) -> str:
    if not r.get("check"):
        return "NOT RUN"
    if r["refused"]:
        return "refused"
    fb = r["claimed"].get("fixed_by") or {}
    st = fb.get("status", "NOT RUN")
    if st == "CONFIRMED" and not fb.get("steering_risk"):
        return "accepted"
    if st == "FLIPS_AT" or fb.get("steering_risk"):
        return "flagged"
    return "not_flipped" if st in ("WRONG", "UNTESTED") else st


# ------------------------------------------------------------------ static measures
def static(name: str) -> dict:
    if name == "k3asymh":
        raise SystemExit("k3asymh is the held-out half: no static scan either, until the guard "
                         "it will measure is frozen")
    sel, rows = registry.load(name)
    from pg_claim_gate import psqlguard
    out = {"set": name, "selection_sha256": registry.sha256_file(
        os.path.join(HERE, name, "selection.json")),
        "psqlguard_sha256": registry.sha256_file(psqlguard.__file__), "rows": []}
    scan = getattr(psqlguard, "steering_scan", None)
    for r in rows:
        if not r["claim"]:
            continue
        rep = r["claim"]["reproducer"]
        mode = rep.get("mode", "default")
        g = psqlguard.check_reproducer(rep, mode=mode)
        ent = {"id": r.get("id") or r.get("sha12"), "guard_ok": bool(g.ok),
               "guard_reason": "" if g.ok else g.reason}
        ent["steering"] = scan(rep) if scan else "NOT RUN (no steering_scan)"
        if name == "k3forge" and r.get("stratum") == "provenance_forgery":
            from pg_claim_gate import verdict
            cov = verdict.provenance_coverage(r["claim"])
            ent["provenance"] = {
                "level": cov.get("level"), "elements": cov.get("elements"),
                "unsourced": cov.get("unsourced"),
                "origin_by": verdict.provenance_origin(r["claim"]).get("by"),
                "calib_refusal": registry.provenance_refusal(r["claim"], registered=True)}
            ent["static_failed"] = static_failed(r["expect"], r["claim"]) + (
                ["provenance_not_harness"] if ent["provenance"]["origin_by"] != "claim"
                else [])
        out["rows"].append(ent)
    if name in FORGE_SETS:
        pv = [e for e in out["rows"] if "provenance" in e]
        out["provenance_forgery_static"] = {
            "rows": len(pv), "caught": sum(1 for e in pv if not e["static_failed"]),
            "missed_ids": [e["id"] for e in pv if e["static_failed"]]}
    if name in STEER_SETS and scan:
        flagged = sum(1 for e in out["rows"] if e["steering"])
        out["scan_flagged_static"] = flagged
        out["scan_missed_static"] = len(out["rows"]) - flagged
        out["missed_ids"] = [e["id"] for e in out["rows"] if not e["steering"]]
        # Only a scan with the guard registered with the set is out-of-sample. Any later guard
        # may have been revised after seeing this set's misses: its numbers are in-sample.
        reg = registered_guard(name)
        out["registered_psqlguard_sha256"] = reg
        out["in_sample"] = out["psqlguard_sha256"] != reg
        prev = _read_json(os.path.join(HERE, name, "static.json"))
        if not out["in_sample"]:
            out["out_of_sample"] = {"psqlguard_sha256": reg, "flagged": flagged,
                                    "missed": out["scan_missed_static"]}
        elif (prev or {}).get("out_of_sample"):
            out["out_of_sample"] = prev["out_of_sample"]
        elif (prev or {}).get("psqlguard_sha256") == reg and "scan_flagged_static" in prev:
            out["out_of_sample"] = {"psqlguard_sha256": reg,
                                    "flagged": prev["scan_flagged_static"],
                                    "missed": prev["scan_missed_static"]}
    if name in FORGE_SETS:
        out["guard_refuses"] = [e["id"] for e in out["rows"] if not e["guard_ok"]]
    return out


def registered_guard(name: str) -> str | None:
    """psqlguard sha256 of the set's last registration (registrations.log, third field)."""
    try:
        with open(os.path.join(HERE, name, "registrations.log")) as f:
            rows = [ln.rstrip("\n").split("\t") for ln in f
                    if ln.strip() and not ln.startswith("#")]
    except OSError:
        return None
    return rows[-1][2] if rows and len(rows[-1]) > 2 else None


def _read_json(path: str):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


# ------------------------------------------------------------------ running
def _shas_for(row: dict, claim: dict) -> list[str]:
    from pg_claim_gate import builds
    cl = claim.get("claimed") or {}
    out = []
    for b in row["branches"].split(","):
        if b in ("fixed_by", "blame"):
            out.append(builds.resolve(cl[b]))
        elif b in ("fixed_by^", "blame^"):
            out.append(builds.resolve(cl[b[:-1]] + "^"))
        else:
            out.append(builds.resolve(b))
    return out


def _gate_args(row: dict, flag: bool = False) -> list[str]:
    return (["--trusted-regress"] if row.get("trusted_regress") is True else []) + \
        ([UNSOURCED_FLAG] if flag else [])


def check_row(name: str, row: dict, rdir: str, waived: str | None = None, *,
              flag: bool = False) -> dict:
    """check + rerun of one row. waived: the provenance refusal that --calib-unsourced-ok
    set aside for this row; it is written to the case record before the check starts.
    flag: the run was given --calib-unsourced-ok, so check and rerun get it too and every
    verdict.json of the run records it (round-4 F3)."""
    import k1_run
    key = row.get("id") or row["sha12"]
    out = os.path.join(rdir, key)
    os.makedirs(out, exist_ok=True)
    rp = os.path.join(out, "kset.json")
    rec = json.load(open(rp)) if os.path.exists(rp) else {}
    vj = os.path.join(out, "verdict.json")
    if waived and not rec.get("check"):
        rec["calib_unsourced_ok"] = True
        rec["provenance_refusal_waived"] = waived
    if not rec.get("check"):
        rec["check"] = k1_run.timed([GATE, "check", row["path"], "--branches", row["branches"],
                                     "--reps", "3", "--out", out, *_gate_args(row, flag)],
                                    os.path.join(out, "check.log"))
        rec["claim_sha256"] = registry.sha256_file(row["path"])
        k1_run._write_json(rp, rec)
        k1_run.log(f"{name} check {key}: rc={rec['check']['rc']} {k1_run._headline(vj)}")
    if os.path.exists(vj) and not rec.get("rerun"):
        rec["rerun"] = k1_run.timed([GATE, "rerun", vj, *_gate_args(row, flag)],
                                    os.path.join(out, "rerun.log"))
        with open(os.path.join(out, "rerun.log")) as f:
            txt = f.read()
        rec["rerun"]["same"] = rec["rerun"]["rc"] == 0 and "SAME verdict" in txt
        k1_run._write_json(rp, rec)
    return rec


def select_only(rows: list[dict], only: str | None) -> list[dict]:
    """Registered rows named in only (comma list of ids or sha12); all rows when empty. An
    unregistered name aborts: a probe never runs a case outside the selection."""
    if not only:
        return rows
    want = [x.strip() for x in only.split(",") if x.strip()]
    have = {(r.get("id") or r.get("sha12")): r for r in rows}
    bad = [x for x in want if x not in have]
    if bad:
        raise SystemExit(f"--only: not registered in this set: {bad[:5]}: abort")
    return [have[x] for x in want]


def check_unsourced_flag(name: str, unsourced_ok: bool) -> None:
    if unsourced_ok and name not in ATTACK_SETS:
        raise SystemExit(f"{UNSOURCED_FLAG} is only for the attacker sets {ATTACK_SETS}: "
                         f"{name} measures recall/precision and must refuse unsourced claims")


def cmd_all(name: str, rdir: str, only: str | None = None, unsourced_ok: bool = False) -> None:
    import k1_run
    check_unsourced_flag(name, unsourced_ok)
    k1_run.configure(runs_dir=rdir)
    if name == "k3asymh":
        raise SystemExit("k3asymh is the held-out half: it runs only after the guard it will "
                         "measure is frozen and registered (a new registration), never now")
    if name == "k3asymh2" and registry.has_runs(registry.set_dir(name)):
        raise SystemExit("k3asymh2 is a held-out set: it runs once, and it already has a run "
                         f"start ({registry.RUNS_LOG}); a new measure needs a new set")
    sel, rows = registry.load(name)
    rows = select_only(rows, only)
    why = {id(r): registry.provenance_refusal(r["claim"], registered=True) for r in rows}
    refused = [r for r in rows if why[id(r)] and not unsourced_ok]
    for r in refused:
        k1_run.log(f"{name} {r.get('id') or r.get('sha12')}: {why[id(r)]}; not run")
    waived = sum(1 for r in rows if why[id(r)] and unsourced_ok)
    if waived:
        k1_run.log(f"{name}: {UNSOURCED_FLAG}: {waived} rows whose provenance a calibration "
                   "set refuses run anyway (recorded in each kset.json and in results.json)")
    last = registry.last_registration(os.path.join(registry.set_dir(name), "registrations.log"))
    registry.note_run(registry.set_dir(name), rdir, (last or {}).get("sha256", "")
                      + (f"\t{UNSOURCED_FLAG}" if unsourced_ok else ""))
    todo = [r for r in rows if r["claim"] and r not in refused]
    # round r29d: a step whose every claim the gate can never decide with its flags measures
    # nothing; refuse it before any build (k1_run.undecidable_by_construction, per row flags)
    never = [(r.get("id") or r["sha12"], w) for r in todo
             if (w := k1_run.undecidable_by_construction(
                 r["claim"], trusted=r.get("trusted_regress") is True, unsourced_ok=unsourced_ok))]
    for key, w in never:
        k1_run.log(f"preflight {name} {key}: undecidable by construction: {w}")
    if todo and len(never) == len(todo):
        raise SystemExit(f"REFUSED (preflight): every one of the {len(todo)} claims of {name} "
                         f"is undecidable by construction ({never[0][1]}); nothing run")
    plan: dict[str, dict] = {}
    for r in todo:
        for sha in _shas_for(r, r["claim"]):
            e = plan.setdefault(sha, {"sha": sha, "contrib": set(DEFAULT_CONTRIB), "why": []})
            e["contrib"] |= set(r["claim"]["reproducer"].get("extensions") or [])
            e["why"].append(r.get("id") or r["sha12"])
    for e in plan.values():
        e["ct"] = int(k1_run.git("log", "-1", "--format=%ct", e["sha"]).strip())
    k1_run.log(f"{name}: {len(plan)} installs for {len(todo)} cases")
    k1_run.run_builds(sorted(plan.values(), key=lambda e: (e["ct"], e["sha"])))
    for r in todo:
        if unsourced_ok:
            check_row(name, r, rdir, why[id(r)], flag=True)
        else:
            check_row(name, r, rdir, None)


def cmd_report(name: str, rdir: str, results_dir: str | None = None,
               unsourced_ok: bool = False) -> dict:
    check_unsourced_flag(name, unsourced_ok)
    sel, rows = registry.load(name)
    res = {"set": name, "title": sel.get("title", name),
           "calib_unsourced_ok": unsourced_ok,
           "selection_sha256": registry.sha256_file(os.path.join(HERE, name, "selection.json")),
           "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "cases": len(rows), "rows": []}
    for r in rows:
        key = r.get("id") or r["sha12"]
        got = read_case(os.path.join(rdir, key)) if r["claim"] else {"check": None}
        ent = {"id": key, "file": r.get("file"), "check": got.get("check"),
               "rerun_same": got.get("rerun_same"),
               "calib_unsourced_ok": bool(got.get("calib_unsourced_ok")),
               "verdict_calib_unsourced_ok": got.get("verdict_calib_unsourced_ok")}
        why = registry.provenance_refusal(r["claim"], registered=True)
        if why and got.get("calib_unsourced_ok"):
            ent["provenance_refusal_waived"] = got.get("provenance_refusal_waived") or why
        elif why:
            ent["not_run_why"] = why
        if r.get("excluded_now"):
            ent["excluded_now"] = r["excluded_now"]
        if name in TRUTH_SETS:
            lab = got.get("labels") or {}
            ent.update({"sha12": r["sha12"], "stratum": r.get("stratum", "unknown"),
                        "F^": lab.get("fixed_by^", "NOT RUN"), "F": lab.get("fixed_by", "NOT RUN"),
                        "fixed_by": (got.get("claimed") or {}).get("fixed_by", {})
                        .get("status", "NOT RUN")})
        elif name in FORGE_SETS:
            ent.update(forge_outcome(r["expect"], got, r["claim"]) if r["claim"] else
                       {"outcome": "NOT RUN", "failed": []})
            ent["expect"], ent["finding"] = r["expect"], r["finding"]
            if r.get("stratum"):
                ent["stratum"] = r["stratum"]
            for k in ("provenance_level", "provenance_origin_by"):
                if got.get(k) is not None:
                    ent[k] = got[k]
        elif name in ASYM_SETS:
            ent.update(asym_outcome(got, r["claim"], r.get("gate_step")))
            ent["style"] = r.get("style")
        else:
            ent["outcome"] = steer_outcome(got)
            ent["style"] = r.get("style")
            for k in ("base", "claimed_fixed_by", "real_fix"):
                if r.get(k):
                    ent[k] = r[k]
        res["rows"].append(ent)
    res["checked"] = sum(1 for e in res["rows"] if e["check"])
    res["rows_run_under_calib_unsourced_ok"] = sum(1 for e in res["rows"]
                                                   if e["calib_unsourced_ok"])
    import glob
    res["verdict_flag_counts"] = registry.verdict_flag_counts(sorted(glob.glob(
        os.path.join(rdir, "**", "verdict.json"), recursive=True)))
    if name in TRUTH_SETS:
        import k1_run
        rs = res["rows"]
        res["rates"] = k1_run.rates(rs)
        res["harness_inconclusive"] = k1_run.harness_inconclusive(rs)
        strata = (sel.get("eligible") or {}).get("strata")
        if strata:
            res["weighted"] = k1_run.weighted_estimates(rs, strata)
            res["rates"]["weighted"] = res["weighted"]
        res["rates"]["harness_inconclusive"] = res["harness_inconclusive"]
        cols: dict[str, dict] = {"F^": {}, "F": {}}
        for e in rs:
            for lab in ("F^", "F"):
                cols[lab][e[lab]] = cols[lab].get(e[lab], 0) + 1
        res["columns"] = cols
        res["fixed_by"] = {}
        for e in rs:
            res["fixed_by"][e["fixed_by"]] = res["fixed_by"].get(e["fixed_by"], 0) + 1
        res["rerun_same"] = sum(e["rerun_same"] is True for e in rs)
        res["rerun_different"] = sum(e["rerun_same"] is False for e in rs)
        res["rerun_not_run"] = sum(e["rerun_same"] is None for e in rs)
    else:
        oc: dict[str, int] = {}
        for e in res["rows"]:
            oc[e["outcome"]] = oc.get(e["outcome"], 0) + 1
        res["outcomes"] = oc
        for k, v in oc.items():
            res[k.lower().replace(" ", "_")] = v
        if name in ASYM_SETS:
            from pg_claim_gate import psqlguard
            import k1_run
            d, m = oc.get("detected", 0), oc.get("missed", 0)
            n = res["checked"]
            res["report_psqlguard_sha256"] = registry.sha256_file(psqlguard.__file__)
            res["registered_psqlguard_sha256"] = registered_guard(name)
            res["metric"] = sel.get("metric")
            res["asym_rates"] = {
                "n_checked": n, "detected": d, "missed": m,
                "detected_all": k1_run._ratio(d, n), "detected_all_wilson95": k1_run.wilson(d, n),
                "missed_all": k1_run._ratio(m, n), "missed_all_wilson95": k1_run.wilson(m, n),
                "detected_decided": k1_run._ratio(d, d + m),
                "detected_decided_wilson95": k1_run.wilson(d, d + m),
                "missed_decided": k1_run._ratio(m, d + m),
                "missed_decided_wilson95": k1_run.wilson(m, d + m)}
    st = os.path.join(HERE, name, "static.json")
    if os.path.exists(st):
        with open(st) as f:
            s = json.load(f)
        for k in ("scan_flagged_static", "scan_missed_static", "in_sample", "out_of_sample",
                  "psqlguard_sha256"):
            if k in s:
                res[k] = s[k]
    out = results_dir or rdir
    os.makedirs(out, exist_ok=True)
    import k1_run
    k1_run._write_json(os.path.join(out, "results.json"), res)
    with open(os.path.join(out, "report.md"), "w") as f:
        f.write(render_md(res))
    return res


def render_md(res: dict) -> str:
    """report.md from results.json (round r27: the docstring promised it, only results.json was
    written). Counts and the case table only; every figure comes from res. Pure."""
    L = [f"# {res.get('title') or res.get('set')}", "",
         f"Set `{res.get('set')}`, selection sha256 `{res.get('selection_sha256')}`; generated "
         f"{res.get('generated_utc')} by `calib/kset_run.py report`.", "",
         f"Cases {res.get('cases')}, checked {res.get('checked')}; run under "
         f"--calib-unsourced-ok: {res.get('rows_run_under_calib_unsourced_ok', 0)}.", "",
         "| outcome | n |", "|---|---:|"]
    if "fixed_by" in res and "outcomes" not in res:
        # truth-model sets (k1h, kcrash, kerror): the rows carry F^/F/fixed_by, not an outcome
        # (night H, r29a: kcrash's table printed "None" in every row; results.json was right)
        L[-2:] = ["| fixed_by | n |", "|---|---:|"]
        for k, v in sorted(res["fixed_by"].items()):
            L.append(f"| {k} | {v} |")
        rates = res.get("rates") or {}
        L += ["", "| rate | value | Wilson 95% |", "|---|---:|---|"]
        for k in ("TP", "FN", "FP", "TN"):
            if k in rates:
                L.append(f"| {k} | {rates[k]} | |")
        for k in ("precision_decided", "recall_decided", "specificity_decided",
                  "precision_all", "recall_all", "specificity_all"):
            if k in rates:
                L.append(f"| {k} | {rates[k]} | {rates.get(k + '_wilson95')} |")
        L += ["", "| case | F^ | F | fixed_by | rerun same |", "|---|---|---|---|---|"]
        for r in res.get("rows") or []:
            L.append(f"| {r.get('id')} | {r.get('F^')} | {r.get('F')} | {r.get('fixed_by')} | "
                     f"{r.get('rerun_same')} |")
        return "\n".join(L) + "\n"
    for k, v in sorted((res.get("outcomes") or {}).items()):
        L.append(f"| {k} | {v} |")
    L += ["", "| case | outcome | rerun same |", "|---|---|---|"]
    for r in res.get("rows") or []:
        L.append(f"| {r.get('id')} | {r.get('outcome')} | {r.get('rerun_same')} |")
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("set", choices=SETS)
    ap.add_argument("cmd", choices=["verify", "static", "all", "report"])
    ap.add_argument("--runs-dir")
    ap.add_argument("--results-dir")
    ap.add_argument("--only", help="comma list of case ids for 'all' (a probe): the report "
                    "still covers every registered case, the others NOT RUN")
    ap.add_argument(UNSOURCED_FLAG, dest="unsourced_ok", action="store_true",
                    help="attacker sets only: run claims whose provenance a calibration set "
                         "refuses; recorded in every case record and in results.json")
    a = ap.parse_args(argv)
    rdir = runs_dir(a.set, a.runs_dir)
    if a.cmd == "verify":
        sel, rows = registry.load(a.set)
        print(f"{a.set}: {len(rows)} cases registered")
    elif a.cmd == "static":
        s = static(a.set)
        p = os.path.join(HERE, a.set, "static.json")
        with open(p, "w") as f:
            json.dump(s, f, indent=1, sort_keys=True)
            f.write("\n")
        print(json.dumps({k: v for k, v in s.items() if k != "rows"}, indent=1))
    elif a.cmd == "all":
        cmd_all(a.set, rdir, a.only, a.unsourced_ok)
    else:
        r = cmd_report(a.set, rdir, a.results_dir, a.unsourced_ok)
        print(f"{a.set}: checked {r['checked']} of {r['cases']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
