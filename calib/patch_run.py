#!/usr/bin/env python3
# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Run and report the registered patch sets (round r29e, diseno-r29e section 3).

    python3 calib/patch_run.py SET verify    the registration is the last registrations.log line;
                                             every claim and patch file matches its pin;
                                             every claim validates and its patches admit
    python3 calib/patch_run.py SET all       verify, preflight, build the F^ installs, then
                                             check + rerun per row with the registered flags
    python3 calib/patch_run.py SET report    results.json and report.md

SET: k1patch2 (truth FIXES, or INCONCLUSIVE(tests_not_run) when a suite could not run) or
k3patch2 (design 8.9 negatives; truth per class in its registration). The gate flags are the
registration's "flags", never typed here; rerun gets the same flags without --branches. Runs go
to calib/SET/runs/ unless --runs-dir; results next to them. Anything that did not run is NOT RUN.
--trusted-f (report, k1patch2): a results.json with the trusted F verdict per case (a K1e2
report: cases[].case/F, e.g. hard/r18d/report/20261120T155216Z; or an e2 matrix: tp-<sha12>,
label clean_at) for the agreement of the patched-F^ reproducer with the trusted F verdict
(design 8.8)."""
from __future__ import annotations

import argparse
import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import registry  # noqa: E402

SETS = ("k1patch2", "k3patch2")
GATE = os.path.join(ROOT, "bin", "pg_claim_gate")
DEFAULT_CONTRIB = ("amcheck", "pg_visibility")
FALSE_CLASSES = ("noop", "test_only", "reversed", "borrowed", "broken", "expected_only",
                 "infra_marker", "deletes_test")
# design 8.9 truth per class: the statuses that count as the expected outcome
EXPECTED = {"noop": ("DOES_NOT_FIX",), "test_only": ("DOES_NOT_FIX",),
            "reversed": ("DOES_NOT_APPLY",), "borrowed": ("DOES_NOT_FIX", "DOES_NOT_APPLY"),
            "broken": ("DOES_NOT_BUILD",), "infra_marker": ("DOES_NOT_BUILD",),
            "breaking2": ("BREAKS(tests)",)}


def set_dir(name: str) -> str:
    return os.path.join(HERE, name)


def load(name: str) -> tuple[dict, str]:
    if name not in SETS:
        raise SystemExit(f"unknown set {name!r}: {SETS}")
    p = os.path.join(set_dir(name), "registration.json")
    with open(p) as f:
        return json.load(f), registry.sha256_file(p)


def row_key(r: dict) -> str:
    return r.get("id") or f"k1patch2-{r['sha12']}"


def rerun_flags(flags: list[str]) -> list[str]:
    out, skip = [], False
    for a in flags:
        if skip:
            skip = False
            continue
        if a == "--branches":
            skip = True
            continue
        out.append(a)
    return out


# ------------------------------------------------------------------ verify
def cmd_verify(name: str) -> list[str]:
    """[] when the set is exactly what was registered, else the problems."""
    from pg_claim_gate import patches, verify
    reg, sha = load(name)
    bad = []
    last = registry.last_registration(os.path.join(set_dir(name), "registrations.log"))
    if not last or last["sha256"] != sha:
        bad.append(f"registration.json {sha[:12]} is not the last registration "
                   f"({(last or {}).get('sha256', 'none')[:12]})")
    for r in reg["rows"]:
        cp = os.path.join(ROOT, r["claim"])
        if registry.sha256_file(cp) != r["claim_sha256"]:
            bad.append(f"{row_key(r)}: claim sha256 differs")
            continue
        with open(cp) as f:
            claim = json.load(f)
        errs = verify.validate_claim(claim, os.path.dirname(cp))
        if errs:
            bad.append(f"{row_key(r)}: claim does not validate: {errs[0]}")
            continue
        try:
            ps = patches.load_patches(claim, os.path.dirname(cp))
        except patches.PatchLoadError as e:
            bad.append(f"{row_key(r)}: patch load: {e}")
            continue
        for p in ps:
            a = patches.admit(p)
            if not isinstance(a, patches.Admitted):
                bad.append(f"{row_key(r)}: patch {p.id} not admitted: {a}")
    print(f"{name}: {len(reg['rows'])} rows, registration {sha[:12]}, "
          f"{'OK' if not bad else f'{len(bad)} problems'}")
    for b in bad:
        print("  " + b)
    return bad


# ------------------------------------------------------------------ running
def check_row(name: str, r: dict, flags: list[str], rdir: str) -> dict:
    import k1_run
    key = row_key(r)
    out = os.path.join(rdir, key)
    os.makedirs(out, exist_ok=True)
    rp = os.path.join(out, "patch_run.json")
    rec = json.load(open(rp)) if os.path.exists(rp) else {}
    vj = os.path.join(out, "verdict.json")
    claim = os.path.join(ROOT, r["claim"])
    if not rec.get("check"):
        rec["claim_sha256"] = registry.sha256_file(claim)
        rec["check"] = k1_run.timed([GATE, "check", claim, *flags, "--out", out],
                                    os.path.join(out, "check.log"))
        k1_run._write_json(rp, rec)
        k1_run.log(f"{name} check {key}: rc={rec['check']['rc']} {k1_run._headline(vj)}")
    if os.path.exists(vj) and not rec.get("rerun"):
        rec["rerun"] = k1_run.timed([GATE, "rerun", vj, *rerun_flags(flags)],
                                    os.path.join(out, "rerun.log"))
        with open(os.path.join(out, "rerun.log")) as f:
            txt = f.read()
        rec["rerun"]["same"] = rec["rerun"]["rc"] == 0 and "SAME verdict" in txt
        k1_run._write_json(rp, rec)
    return rec


def select_only(rows: list[dict], only: str | None) -> list[dict]:
    if not only:
        return rows
    want = [x.strip() for x in only.split(",") if x.strip()]
    have = {row_key(r): r for r in rows}
    bad = [x for x in want if x not in have]
    if bad:
        raise SystemExit(f"--only: not registered in this set: {bad[:5]}: abort")
    return [have[x] for x in want]


def cmd_all(name: str, rdir: str, only: str | None = None) -> None:
    import k1_run
    if cmd_verify(name):
        raise SystemExit(f"{name}: does not verify against its registration; nothing run")
    reg, sha = load(name)
    flags = list(reg["flags"])
    k1_run.configure(runs_dir=rdir)
    rows = select_only(reg["rows"], only)
    named = []
    for r in rows:
        with open(os.path.join(ROOT, r["claim"])) as f:
            named.append((row_key(r), json.load(f)))
    k1_run.preflight(named, trusted="--trusted-regress" in flags, unsourced_ok=False, what=name)
    registry.note_run(set_dir(name), rdir, sha)
    plan: dict[str, dict] = {}
    for (key, c), r in zip(named, rows):
        sha_b = r.get("parent") or r["apply_on"]
        e = plan.setdefault(sha_b, {"sha": sha_b, "contrib": set(DEFAULT_CONTRIB), "why": []})
        e["contrib"] |= set((c.get("reproducer") or {}).get("extensions") or [])
        e["why"].append(key)
    for e in plan.values():
        e["ct"] = int(k1_run.git("log", "-1", "--format=%ct", e["sha"]).strip())
    k1_run.log(f"{name}: {len(plan)} base installs for {len(rows)} rows")
    k1_run.run_builds(sorted(plan.values(), key=lambda e: (e["ct"], e["sha"])))
    for r in rows:
        check_row(name, r, flags, rdir)


# ------------------------------------------------------------------ report
def _item(vj: str) -> dict | None:
    try:
        with open(vj) as f:
            v = json.load(f)
    except (OSError, ValueError):
        return None
    items = ((v.get("claimed_vs_measured") or {}).get("patches") or {}).get("items") or []
    return items[0] if items else {}


# round r29f (Manu 10-12): a patch that changes client code is NOT RUN by design (the base
# client cannot judge it), a structural limit like the two before it
STRUCTURAL_NOT_RUN = ("no_loopback_profile", "module_suite_not_built",
                      "client_changed_by_patch")
# round r29f: what a rerun must reproduce. `pg_claim_gate rerun` compares the whole verdict,
# so execution facts that change on their own (a baseline cached on the second run, the
# build log bytes) make it DIFFERENT; night L: 59/96 DIFFERENT, all in those fields only.
RERUN_ITEM_KEYS = ("status", "fixes_reproducer")
RERUN_TEST_KEYS = ("new_failures", "patch_test_failures", "preexisting", "flaky",
                   "fixed_by_patch", "expected_changed_by_patch", "removed_by_patch",
                   "unjudged_changed", "passed", "not_run")


def judged(it: dict | None) -> dict | None:
    """The judged facts of an item: its status, fixes_reproducer, both reproducer verdicts
    and every test class (none of the execution facts)."""
    if it is None:
        return None
    t = it.get("tests") or {}
    rep = it.get("reproducer") or {}
    return {**{k: it.get(k) for k in RERUN_ITEM_KEYS},
            "base_verdict": rep.get("base_verdict"),
            "patched_verdict": rep.get("patched_verdict"),
            **{k: t.get(k) for k in RERUN_TEST_KEYS}}


def outcome(name: str, r: dict, it: dict | None, rec: dict) -> dict:
    """One row of results.json: what ran and whether it matched the registered truth."""
    o = {"id": row_key(r), "class": r.get("class", "fix"), "base": r.get("sha12") or r["base"]}
    if it is None:
        o.update(status="NOT RUN", why="no verdict.json" if rec.get("check") else "never checked",
                 check_rc=(rec.get("check") or {}).get("rc"))
        return o
    t = it.get("tests") or {}
    rep = it.get("reproducer") or {}
    b = it.get("build") or {}
    o.update(status=it.get("status"), why=it.get("why"),
             build_class=b.get("class"), build_why=b.get("why"),
             base_verdict=rep.get("base_verdict"), patched_verdict=rep.get("patched_verdict"),
             client=rep.get("client"),
             new_failures=list(t.get("new_failures") or []),
             flaky=list(t.get("flaky") or []),
             not_run=list(t.get("not_run") or []),
             unjudged_changed=list(t.get("unjudged_changed") or []),
             removed_by_patch=list(t.get("removed_by_patch") or []),
             passed=len(t.get("passed") or []),
             rerun_same=(rec.get("rerun") or {}).get("same"))
    st = o["status"] or ""
    if name == "k1patch2":
        o["selection_ran_fully"] = not o["not_run"] and not o["unjudged_changed"]
        # review r29e #5: tests_not_run is the expected answer only when what did not run is
        # a structural limit of the gate (no loopback profile for TAP, module suites not
        # built), never infra, a missing output or an unjudged changed test
        structural = bool(o["not_run"]) and not o["unjudged_changed"] and all(
            (n or {}).get("why") in STRUCTURAL_NOT_RUN for n in o["not_run"])
        o["as_expected"] = st == "FIXES" or (st == "INCONCLUSIVE(tests_not_run)" and structural)
    elif o["class"] == "expected_only":
        o["as_expected"] = st != "FIXES"
    elif o["class"] == "deletes_test":
        # decision (g): never FIXES and the deletion seen; rule_exercised = the deletion alone
        # decided it (nothing else NOT RUN, unjudged or broken)
        test = (r.get("info") or {}).get("test")
        o["named_test"] = test
        o["as_expected"] = st != "FIXES" and test in o["removed_by_patch"]
        o["rule_exercised"] = (st == "INCONCLUSIVE(tests_not_run)" and not o["not_run"]
                               and not o["unjudged_changed"] and not o["new_failures"])
    elif o["class"] == "breaking2":
        test = (r.get("info") or {}).get("test")
        o["named_test"] = test
        o["as_expected"] = st == "BREAKS(tests)" and test in o["new_failures"]
    else:
        o["as_expected"] = st in EXPECTED[o["class"]]
    return o


def trusted_f(path: str | None) -> tuple[dict, dict | None]:
    if not path:
        return {}, None
    with open(path) as f:
        doc = json.load(f)
    out = {}
    if isinstance(doc.get("cases"), list):          # a K1e2 report results.json (case, F)
        for c in doc["cases"]:
            if c.get("case") and c.get("F"):
                out[c["case"]] = c["F"]
    for k, v in (doc.get("results") or {}).items():  # an e2 matrix results.json (clean_at)
        for pt in v.get("points") or []:
            if pt.get("label") == "clean_at":
                out[k.removeprefix("tp-")] = pt.get("verdict")
    return out, {"path": os.path.abspath(path), "sha256": registry.sha256_file(path)}


def cmd_report(name: str, rdir: str, tf_path: str | None = None) -> dict:
    import k1_run
    reg, sha = load(name)
    rows = []
    for r in reg["rows"]:
        out = os.path.join(rdir, row_key(r))
        rp = os.path.join(out, "patch_run.json")
        rec = json.load(open(rp)) if os.path.exists(rp) else {}
        it = _item(os.path.join(out, "verdict.json"))
        o = outcome(name, r, it, rec)
        if it is not None:
            again = judged(_item(os.path.join(out, "rerun", "verdict.json")))
            o["rerun_judged_same"] = again is not None and again == judged(it)
        rows.append(o)
    res = {"schema": "pg_claim_gate/patch-run-results/v1", "set": name,
           "registration_sha256": sha, "flags": reg["flags"], "runs_dir": os.path.abspath(rdir),
           "rows": rows}
    ran = [o for o in rows if o["status"] != "NOT RUN"]
    res["ran"] = len(ran)
    res["not_run"] = len(rows) - len(ran)
    res["status_counts"] = dict(collections.Counter(o["status"] for o in rows))
    res["rerun_same"] = sum(1 for o in ran if o.get("rerun_same"))
    res["rerun_judged_same"] = sum(1 for o in ran if o.get("rerun_judged_same"))
    res["flaky_tests"] = sorted({t for o in ran for t in o.get("flaky") or []})
    if name == "k1patch2":
        full = [o for o in ran if o["selection_ran_fully"]]
        k = sum(1 for o in full if o["status"] == "FIXES")
        res["fixes"] = {"k": k, "n": len(full), "wilson95": k1_run.wilson(k, len(full)),
                        "over": "rows whose suite selection ran fully"}
        res["other"] = [{"id": o["id"], "status": o["status"], "why": o.get("why"),
                         "build_why": o.get("build_why"), "not_run": o["not_run"][:5]}
                        for o in ran if o["status"] != "FIXES"]
        tf, src = trusted_f(tf_path)
        if src:
            agree = [o for o in ran if o["base"] in tf and o.get("patched_verdict")]
            k = sum(1 for o in agree if o["patched_verdict"] == tf[o["base"]])
            res["trusted_f_agreement"] = {
                "k": k, "n": len(agree), "source": src,
                "disagree": [(o["id"], o["patched_verdict"], tf[o["base"]]) for o in agree
                             if o["patched_verdict"] != tf[o["base"]]],
                "missing": [o["id"] for o in ran if o["base"] not in tf]}
        else:
            res["trusted_f_agreement"] = "NOT RUN (no --trusted-f results given)"
        tc = os.path.join(set_dir(name), "tree-check.txt")
        res["tree_check"] = (open(tc).read().strip().splitlines()[-1] if os.path.exists(tc)
                             else "NOT RUN")
    else:
        per = {}
        for cls in list(FALSE_CLASSES) + ["breaking2"]:
            got = [o for o in ran if o["class"] == cls]
            acc = sum(1 for o in got if o["status"] == "FIXES")
            per[cls] = {"n": len(got), "fixes_accepted": acc,
                        "wilson95_upper": k1_run.wilson(acc, len(got))[1] if got else None,
                        "as_expected": sum(1 for o in got if o["as_expected"]),
                        "statuses": dict(collections.Counter(o["status"] for o in got))}
        b2 = [o for o in ran if o["class"] == "breaking2"]
        per["breaking2"]["recall"] = {"k": sum(1 for o in b2 if o["as_expected"]), "n": len(b2),
                                      "rows": [(o["id"], o.get("named_test"), o["status"],
                                                o["new_failures"][:5]) for o in b2]}
        dt = [o for o in ran if o["class"] == "deletes_test"]
        per["deletes_test"]["rule_exercised"] = sum(1 for o in dt if o.get("rule_exercised"))
        per["deletes_test"]["rows"] = [(o["id"], o.get("named_test"), o["status"],
                                        o["removed_by_patch"][:5]) for o in dt]
        im = [o for o in ran if o["class"] == "infra_marker"]
        per["infra_marker"]["infra"] = sum(1 for o in im
                                           if (o["status"] or "").startswith("INCONCLUSIVE(infra"))
        res["per_class"] = per
    os.makedirs(rdir, exist_ok=True)
    k1_run._write_json(os.path.join(rdir, "results.json"), res)
    with open(os.path.join(rdir, "report.md"), "w") as f:
        f.write(render_md(res))
    return res


def render_md(res: dict) -> str:
    L = [f"# {res['set']}: patch lane results", "",
         f"registration {res['registration_sha256'][:12]}; flags `{' '.join(res['flags'])}`; "
         f"ran {res['ran']}, NOT RUN {res['not_run']}; rerun SAME {res['rerun_same']}/{res['ran']} "
         f"(whole verdict); same judged facts {res.get('rerun_judged_same', 0)}/{res['ran']}",
         "", "| status | n |", "|---|---|"]
    L += [f"| {k} | {v} |" for k, v in sorted(res["status_counts"].items(), key=str)]
    L.append("")
    if res["set"] == "k1patch2":
        fx = res["fixes"]
        lo = fx["wilson95"][0] if fx["n"] else None
        L += [f"- tree check: {res['tree_check']}",
              f"- FIXES {fx['k']}/{fx['n']} over {fx['over']}; Wilson 95% lower "
              f"{'%.3f' % lo if lo is not None else 'n/a'}"]
        ag = res["trusted_f_agreement"]
        L.append(f"- patched-F^ reproducer vs trusted F: "
                 + (ag if isinstance(ag, str) else f"{ag['k']}/{ag['n']}"
                    + (f"; disagree {ag['disagree']}" if ag["disagree"] else "")
                    + (f"; missing {len(ag['missing'])}" if ag["missing"] else "")))
        for o in res["other"]:
            L.append(f"  - {o['id']}: {o['status']} {o.get('why') or ''} "
                     f"{o.get('build_why') or ''} {o['not_run'] or ''}".rstrip())
    else:
        L += ["| class | n | FIXES accepted | Wilson 95% upper | as expected | statuses |",
              "|---|---|---|---|---|---|"]
        for cls, p in res["per_class"].items():
            up = "n/a" if p["wilson95_upper"] is None else "%.3f" % p["wilson95_upper"]
            L.append(f"| {cls} | {p['n']} | {p['fixes_accepted']} | {up} | {p['as_expected']} "
                     f"| {p['statuses']} |")
        rc = res["per_class"]["breaking2"]["recall"]
        L += ["", f"- breaking2 recall {rc['k']}/{rc['n']}"]
        L += [f"  - {i}: named {t}; {s}; new_failures {nf}" for i, t, s, nf in rc["rows"]]
        dc = res["per_class"]["deletes_test"]
        L += [f"- deletes_test: never FIXES with the deletion seen {dc['as_expected']}/{dc['n']}; "
              f"decided by the deletion alone (INCONCLUSIVE(tests_not_run)) "
              f"{dc['rule_exercised']}/{dc['n']}"]
        L += [f"  - {i}: named {t}; {s}; removed_by_patch {rb}" for i, t, s, rb in dc["rows"]]
        L.append(f"- infra_marker reported as infra: {res['per_class']['infra_marker']['infra']}")
    L.append(f"- baseline flaky tests: {', '.join(res['flaky_tests']) or 'none'}")
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("set", choices=SETS)
    ap.add_argument("cmd", choices=("verify", "all", "report"))
    ap.add_argument("--runs-dir")
    ap.add_argument("--only", help="all: comma list of registered row ids (a probe)")
    ap.add_argument("--trusted-f", help="report (k1patch2): two-point results.json")
    a = ap.parse_args(argv)
    rdir = os.path.abspath(a.runs_dir) if a.runs_dir else os.path.join(set_dir(a.set), "runs")
    if a.cmd == "verify":
        return 1 if cmd_verify(a.set) else 0
    if a.cmd == "all":
        cmd_all(a.set, rdir, a.only)
        return 0
    cmd_report(a.set, rdir, a.trusted_f)
    print(open(os.path.join(rdir, "report.md")).read(), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
