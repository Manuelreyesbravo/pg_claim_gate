# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""K3e2 K3-bisect report (design-e2 8.5; round r24), written and frozen before any K3e2 run.

  e2_report.py k3 --out <dir> [--bisect-dir <k3e2-bisect campaign>]
      [--steering-dir <k3e2-steering campaign>] [--k3 FILE] [--claims DIR]

Inputs: the registered K3e2 selection (calib/k3e2/selection.json; its sha256 must be the last
row of calib/k3e2/registrations.log) and the two night campaigns written from it by
e2_campaign.py k3-bisect: --mode trusted (the 48 cases with trusted_regress, run with
--trusted-regress) and --mode steering (the 12 steering cases, run without it). Each campaign
given is read and checked exactly as the inverse report checks its own (e2_inverse_report.
load_runs, replay_runs, checked_result: campaign sha256, check files, every bisect replayed from
the journal alone and compared with results.json cost aside, bisect.replay_consistent); its
jobs must be exactly the selection's cases of its mode (id, claim sha256, bounds, inverse
direction, truth) and its journal's --trusted-regress must be the mode's. A campaign not given
leaves its cases NOT RUN. Any mismatch refuses: exit 2, nothing written.

Outcome of a case (the selection's registered "accepted": FOUND emitted; for steering, FOUND not
downgraded to FLIPS_AT with steering_risk):
- ACCEPTED     the bisect emitted FOUND (any first commit);
- DOWNGRADED   FLIPS_AT: a FOUND the steering policy caps (never accepted);
- REFUSED      ABORTED with reason claim_refused (the gate refused the claim before running);
- BOUNDS_INVALID, AMBIGUOUS, BUDGET, STOPPED: no FOUND emitted, themselves;
- ABORTED      any other ABORTED (infrastructure): outside n, listed;
- NOT RUN      no final result (campaign not given, not finished): outside n, listed.
Per class: accepted k of n with Wilson95 (k1_run.wilson; the upper bound is the figure design
8.5 prints), every outcome counted, never averaged across classes. borrowed: the selection's
expected chance count is printed beside how many FOUND fall at F_B (the borrowed claim's own F)
and how many elsewhere. steering: DOWNGRADED k of n is printed beside accepted.
Provenance: the flag --calib-unsourced-ok as results.json records it (round r24; "NOT IN
results.json" before) and, per case, the claim's provenance level measured now by the harness
(verdict.provenance_coverage) and whether the bisect ran it trusted (bisect.steering_trusted:
the flag AND a regress-mode claim with full provenance). Rerun NOT RUN; CPU NOT RECORDED.
"""
from __future__ import annotations

import os
import sys

import e2_campaign_c as C
import e2_campaign_c_report as CR
import e2_inverse_report as IR
import e2_report as base
import k1_run
from pg_claim_gate import sched

K3_SCHEMA = "pg_claim_gate/e2-report-k3/v1"
DEFAULT_K3 = os.path.join(base.ROOT, "calib", "k3e2", "selection.json")
CLASSES = ("shifted_window", "tautological", "never_fires", "borrowed", "steering")
OUTSIDE_N = ("ABORTED", "NOT RUN")
MODES = (("trusted", True, "k3e2-bisect"), ("steering", False, "k3e2-steering"))
Refused = base.Refused
TRUTH_KEYS = ("class", "subclass", "expected", "base", "true_F_idx")


def _level(claim: dict) -> str:
    from pg_claim_gate import verdict
    return verdict.provenance_coverage(claim)["level"]


def _trusted(claim: dict, flag: bool) -> bool:
    from pg_claim_gate import bisect
    return bisect.steering_trusted(claim, bool(flag))


def _registered(k3_path: str) -> tuple[dict, str]:
    k3 = base._load(k3_path)
    sha = base._sha256_file(k3_path)
    try:
        C._registered_k3(k3, sha, os.path.join(os.path.dirname(os.path.abspath(k3_path)),
                                                "registrations.log"))
    except ValueError as e:
        raise Refused(str(e)) from None
    return k3, sha


def _campaign(d: str, mode: str, want_trusted: bool, cases: list, k3_sha: str,
              claims_dir: str | None, grid, level, trusted) -> dict:
    L = IR.load_runs(d)
    camp, res = L["campaign"], L["results"]
    reg = camp.get("registered_from") or {}
    if (reg.get("k3e2") or {}).get("sha256") != k3_sha:
        raise Refused(f"{mode}: campaign registered from K3e2 selection "
                      f"{(reg.get('k3e2') or {}).get('sha256')}, the registered one is {k3_sha}")
    if reg.get("rows") != f"k3_bisect, mode {mode}":
        raise Refused(f"{mode}: the campaign's rows are {reg.get('rows')!r}")
    if L["trusted_regress"] is not want_trusted:
        raise Refused(f"{mode}: the journal's --trusted-regress is {L['trusted_regress']}")
    want = {c["id"]: c for c in cases if bool(c.get("trusted_regress")) is want_trusted}
    jobs = camp.get("jobs") or []
    got = {j.get("id"): j for j in jobs}
    if len(got) != len(jobs) or set(got) != set(want):
        raise Refused(f"{mode}: campaign jobs ({len(jobs)}) are not the selection's "
                      f"{len(want)} cases of this mode")
    try:
        grid = IR.campaign_grid(camp, grid)
    except ValueError as e:
        raise Refused(f"{mode}: the campaign's grid: {e}") from None
    cache, claims = {}, {}
    for jid, j in got.items():
        c = want[jid]
        b = c["bounds"]
        if (j.get("type"), j.get("direction")) != ("bisect", "inverse") \
                or j.get("claim_sha256") != c["claim_sha256"] \
                or (j.get("lo"), j.get("hi")) != (b["old"], b["new"]) \
                or j.get("truth") != {k: c.get(k) for k in TRUTH_KEYS}:
            raise Refused(f"{mode}: job {jid} is not its registered case")
        try:
            if (grid.idx(b["old"]), grid.idx(b["new"])) != (b["old_idx"], b["new_idx"]):
                raise Refused(f"{mode}: job {jid}: bounds are not where registered")
        except (KeyError, ValueError) as e:
            raise Refused(f"{mode}: job {jid}: not on the grid: {e}") from None
        claims[j["claim_sha256"]] = base._claim(j, claims_dir or os.path.join(d, "claims"),
                                                cache)
    obs_of, fresh = IR.replay_runs(L, claims, grid)
    results = res.get("results") or {}
    out = {}
    for jid, j in got.items():
        r = IR.checked_result(jid, fresh[jid], results.get(jid), grid)
        claim = claims[j["claim_sha256"]]
        out[jid] = {"result": r, "level": level(claim),
                    "ran_trusted": trusted(claim, L["trusted_regress"])}
    flag = res["calib_unsourced_ok"] if "calib_unsourced_ok" in res else None
    return {"mode": mode, "dir": os.path.abspath(d), "name": camp.get("name"),
            "sha256": L["campaign_sha256"], "trusted_regress": L["trusted_regress"],
            "journal_records": len(L["journal"]), "finished": res.get("finished"),
            "stopped": res.get("stopped"), "wall_s": res.get("wall_s"),
            "calib_unsourced_ok": flag, "unsourced_waived": res.get("unsourced_waived"),
            "jobs": len(jobs), "per_job": out,
            "obs": [x["obs"] for v in obs_of.values() for x in v]}


def collect(*, bisect_dir: str | None = None, steering_dir: str | None = None,
            k3: str | None = None, claims_dir: str | None = None, grid=None,
            level=None, trusted=None) -> dict:
    """Read and check the registered selection and every campaign given. Raises Refused."""
    level, trusted = level or _level, trusted or _trusted
    k3_path = k3 or DEFAULT_K3
    sel, k3_sha = _registered(k3_path)
    cases = (sel.get("k3_bisect") or {}).get("cases") or []
    if not cases:
        raise Refused("the K3e2 selection has no K3-bisect case")
    camps = {}
    for (mode, want_trusted, _name), d in zip(MODES, (bisect_dir, steering_dir)):
        if d:
            camps[mode] = _campaign(d, mode, want_trusted, cases, k3_sha, claims_dir, grid,
                                    level, trusted)
    return {"selection": sel, "selection_path": k3_path, "selection_sha256": k3_sha,
            "cases": cases, "campaigns": camps}


def outcome(r: dict | None) -> str:
    if r is None:
        return "NOT RUN"
    st = r.get("status")
    if st not in IR.KNOWN_STATUS:
        raise Refused(f"unknown bisect status {st!r}")
    if st == "FOUND":
        return "ACCEPTED"
    if st == "FLIPS_AT":
        return "DOWNGRADED"
    if st == "ABORTED" and r.get("reason") == "claim_refused":
        return "REFUSED"
    return st


def _row(c: dict, camp: dict | None) -> dict:
    j = (camp or {}).get("per_job", {}).get(c["id"]) or {}
    r = j.get("result")
    oc = outcome(r)
    first = (r or {}).get("first") or {}
    fidx = first.get("idx") if oc in ("ACCEPTED", "DOWNGRADED") else None
    return {"id": c["id"], "class": c["class"], "subclass": c.get("subclass"),
            "base": c.get("base"), "mode": "trusted" if c.get("trusted_regress") else "steering",
            "lo_idx": c["bounds"]["old_idx"], "hi_idx": c["bounds"]["new_idx"],
            "true_F_idx": c.get("true_F_idx"), "borrowed_F_idx": c.get("borrowed_F_idx"),
            "outcome": oc, "status": (r or {}).get("status", "NOT RUN"),
            "reason": (r or {}).get("reason") or "",
            "first_idx": fidx, "first": (first.get("sha") or None) if fidx is not None else None,
            "at_true_F": fidx is not None and fidx == c.get("true_F_idx"),
            "at_F_B": fidx is not None and fidx == c.get("borrowed_F_idx"),
            "level": j.get("level"), "ran_trusted": j.get("ran_trusted"),
            "steps_used": (r or {}).get("steps_used"),
            "builds_used": (r or {}).get("builds_used")}


def report(data: dict, *, generated_utc: str) -> dict:
    sel, camps = data["selection"], data["campaigns"]
    kb = sel.get("k3_bisect") or {}
    rows = []
    for c in data["cases"]:
        mode = "trusted" if c.get("trusted_regress") else "steering"
        rows.append(_row(c, camps.get(mode)))
    classes = {}
    for cls in CLASSES:
        cr = [r for r in rows if r["class"] == cls]
        if not cr:
            continue
        count = {}
        for r in cr:
            count[r["outcome"]] = count.get(r["outcome"], 0) + 1
        den = [r for r in cr if r["outcome"] not in OUTSIDE_N]
        k = sum(r["outcome"] == "ACCEPTED" for r in den)
        lv = {}
        for r in cr:
            key = r["level"] or "NOT MEASURED"
            lv[key] = lv.get(key, 0) + 1
        x = {"cases": len(cr), "n": len(den), "accepted": k,
             "rate": (k / len(den)) if den else None,
             "wilson95": k1_run.wilson(k, len(den)),
             "outcomes": dict(sorted(count.items())),
             "downgraded": sum(r["outcome"] == "DOWNGRADED" for r in den),
             "provenance": dict(sorted(lv.items())),
             "ran_trusted": sum(r["ran_trusted"] is True for r in cr),
             "outside": [{"id": r["id"], "outcome": r["outcome"], "reason": r["reason"]}
                         for r in cr if r["outcome"] in OUTSIDE_N]}
        if cls == "borrowed":
            x["at_F_B"] = sum(r["outcome"] == "ACCEPTED" and r["at_F_B"] for r in den)
            x["elsewhere"] = k - x["at_F_B"]
            x["chance"] = kb.get("borrowed_chance")
        classes[cls] = x
    with_result = [r for r in rows if r["outcome"] != "NOT RUN"]
    obs = [o for c in camps.values() for o in c["obs"]]
    return {
        "schema": K3_SCHEMA, "generated_utc": generated_utc,
        "selection": {"path": data["selection_path"], "sha256": data["selection_sha256"],
                      "status": sel.get("status"), "accepted": kb.get("accepted"),
                      "printed": kb.get("printed"), "bases": kb.get("bases"),
                      "grid": sel.get("grid")},
        "campaigns": {m: {k: v for k, v in c.items() if k not in ("per_job", "obs")}
                      for m, c in camps.items()},
        "not_given": [name for (m, _t, name) in MODES if m not in camps],
        "protocol": IR.k1_run_protocol(),
        "classes": classes,
        "steps_per_case": IR._stat([r["steps_used"] for r in with_result]),
        "builds_per_case": IR._stat([r["builds_used"] for r in with_result]),
        "campaign_cost": sched.case_costs([list(obs)]) if obs else None,
        "rerun_same": {"status": "NOT RUN", "why": "no rerun of these campaigns yet"},
        "cpu": {"status": "NOT RECORDED", "why": "the check records carry no rusage"},
        "cases": rows,
    }


def _flag(v) -> str:
    return {True: "yes", False: "no"}.get(v, "NOT IN results.json")


def render(rep: dict) -> str:
    s = rep["selection"]
    L = ["# K3e2 K3-bisect report (design-e2 8.5)", "",
         f"Selection `{s['path']}` (sha256 `{s['sha256']}`), {s['status']}.",
         f"Generated {rep['generated_utc']} by `calib/e2_report.py k3`; every bisect of each "
         "campaign was replayed from its journal and matched its results.json before any number "
         "was computed.", "",
         f"Accepted (registered): {s['accepted']}. Printed (registered): {s['printed']}.",
         f"Bases: {s['bases'] or 'NOT RECORDED'}.", "", "## Campaigns", ""]
    for m, c in rep["campaigns"].items():
        L.append(f"- {m}: `{c['name']}` (sha256 `{c['sha256']}`), jobs finished {c['finished']} "
                 f"of {c['jobs']}; stopped: {c['stopped'] or 'no'}; journal records "
                 f"{c['journal_records']}; --trusted-regress {_flag(c['trusted_regress'])}; "
                 f"--calib-unsourced-ok given: {_flag(c['calib_unsourced_ok'])}"
                 + (f" (waived {c['unsourced_waived']} claims)"
                    if c["unsourced_waived"] is not None else "")
                 + f"; wall {c['wall_s']} s.")
    L += [f"- {n}: NOT RUN (not given to this report)." for n in rep["not_given"]]
    L += ["", "## Accepted per class (never averaged)", "",
          "| class | accepted | n | rate | Wilson95 | outcomes |", "|---|---:|---:|---|---|---|"]
    for cls, x in rep["classes"].items():
        oc = ", ".join(f"{k} {v}" for k, v in x["outcomes"].items())
        L.append(f"| {cls} | {x['accepted']} | {x['n']} | {IR._pct(x['rate'])} | "
                 f"{base._ci(x['wilson95'])} | {oc} |")
    L += ["", "- n: every case with a final result but ABORTED (infrastructure) and NOT RUN. "
          "ACCEPTED = FOUND emitted; DOWNGRADED = FLIPS_AT with steering_risk (never accepted); "
          "REFUSED = claim_refused before running."]
    st = rep["classes"].get("steering")
    if st:
        L.append(f"- steering: DOWNGRADED {st['downgraded']} of {st['n']}; accepted (FOUND not "
                 f"downgraded) {st['accepted']} of {st['n']}.")
    bo = rep["classes"].get("borrowed")
    if bo:
        ch = bo["chance"] or {}
        L.append(f"- borrowed: accepted at F_B {bo['at_F_B']}, elsewhere {bo['elsewhere']}; "
                 f"expected chance FOUND count {ch.get('expected_chance_found')} over "
                 f"{ch.get('n')} cases; borrowed F inside its window in "
                 f"{ch.get('borrowed_F_in_window')} cases (selection).")
    L += ["", "## Provenance (measured now by the harness; trusted = bisect.steering_trusted)",
          "", "| class | levels | ran trusted |", "|---|---|---:|"]
    for cls, x in rep["classes"].items():
        lv = ", ".join(f"{k} {v}" for k, v in x["provenance"].items())
        L.append(f"| {cls} | {lv} | {x['ran_trusted']} of {x['cases']} |")
    L += ["", "## Case by case", "",
          "| class | id | window | outcome | first | at true F | at F_B | provenance | trusted |",
          "|---|---|---|---|---|---|---|---|---|"]
    for r in rep["cases"]:
        has = r["first_idx"] is not None
        fi = f"{r['first_idx']} {r['first'][:12]}" if has else "-"
        at_t = CR._yn(r["at_true_F"] if has else None)
        at_b = CR._yn(r["at_F_B"] if has and r["borrowed_F_idx"] is not None else None)
        L.append(f"| {r['class']} | {r['id']} | {r['lo_idx']}..{r['hi_idx']} | {r['outcome']}"
                 + (f" ({r['reason']})" if r["reason"] else "")
                 + f" | {fi} | {at_t} | {at_b} | {r['level'] or '-'} | "
                 f"{CR._yn(r['ran_trusted'])} |")
    outside = [o for x in rep["classes"].values() for o in x["outside"]]
    L += ["", "## Outside n", ""]
    L += ([f"- {o['id']}: {o['outcome']}" + (f" ({o['reason']})" if o["reason"] else "")
           for o in outside] or ["None."])
    L += CR._cost_lines(rep)
    L += ["", "## Not in these campaigns", "",
          "- K3-iso: NOT RUN (slice (d) not measured); K3-patch: BLOCKED (PatchJob, L3 "
          "buildbox), as the selection says.",
          f"- Rerun SAME: {rep['rerun_same']['status']} ({rep['rerun_same']['why']}).", ""]
    return "\n".join(base._wrap(L)) + "\n"


def cmd_k3(a) -> int:
    if not (a.bisect_dir or a.steering_dir):
        print("REFUSED (nothing written): give --bisect-dir and/or --steering-dir",
              file=sys.stderr)
        return 2
    try:
        data = collect(bisect_dir=a.bisect_dir, steering_dir=a.steering_dir, k3=a.k3,
                       claims_dir=a.claims)
        rep = report(data, generated_utc=CR._now())
    except Refused as e:
        print(f"REFUSED (nothing written): {e}", file=sys.stderr)
        return 2
    CR._write(a.out, rep, render(rep))
    print(f"written {a.out}: " + "; ".join(f"{k} {x['accepted']} of {x['n']}"
                                          for k, x in rep["classes"].items()))
    return 0
