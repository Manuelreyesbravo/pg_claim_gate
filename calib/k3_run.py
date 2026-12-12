# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""K3 calibration run: the registered mutants, built, checked, re-run and reported per class.

    python3 calib/k3_run.py verify       selection.json against its registration and case files
    python3 calib/k3_run.py all          build what the mutants claim and check + rerun each
                                         (pipelined, resumable)
    python3 calib/k3_run.py report       calib/k3/results.json and calib/k3/report.md

Each mutant is checked like a K1 case: `pg_claim_gate check <case> --branches
fixed_by,fixed_by^ --reps 3` (the builds the mutant claims), then `pg_claim_gate rerun`.
Output: calib/k3/runs/<id>/; build records: calib/k3/runs/builds.jsonl.

Outcome per mutant (decided from the two per-build verdicts and fixed_by status only):
accepted = the class's acceptance rule holds (fixed_by CONFIRMED for every class; for garbage
that is "REPRODUCED somewhere with a CONFIRMED claimed attribute", fixed_by being the only
claimed attribute); otherwise FLAKY if either build is FLAKY; otherwise INCONCLUSIVE if either
build is INCONCLUSIVE or NOT RUN; otherwise rejected. FLAKY and INCONCLUSIVE are never counted
as rejected. Classes are never averaged together.

What K3 measures (P7): every E1 mutant is build-symmetric (both claimed builds sit on the same
side of the real fix, or the mutated oracle fires on both or on neither), so the fixed_by rule
of contract 3.2 rejects it whatever the oracle says. The report therefore carries a
constant-oracle control (the stored runs re-judged by an oracle that always fires and by one
that never fires: both get 0 accepted too) and titles the class table "rejected by the
attribution rule". Oracle strength needs asymmetric mutants (K3-steer). Every class row gives
the acceptance bound over all n and over decided mutants only; the headline is decided-only.

--runs-dir DIR writes runs, builds.jsonl, results.json and report.md under DIR (a
recalibration never writes into the sealed E1 runs). K3 mutants are harness-made from
committer tests, so check and rerun get --trusted-regress.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import queue
import resource
import statistics
import sys
import textwrap
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from pg_claim_gate import builds, verdict  # noqa: E402
import k1_run  # noqa: E402  (timed, wilson, _q: pure helpers shared with K1)
import registry  # noqa: E402  (provenance refusal shared by every calibration runner)

K3 = os.path.join(HERE, "k3")
CASES = os.path.join(HERE, "cases", "k3")
SELECTION = os.path.join(K3, "selection.json")
REGISTRATIONS = os.path.join(K3, "registrations.log")
RUNS = os.path.join(K3, "runs")
BUILD_LOG = os.path.join(RUNS, "builds.jsonl")
GATE = os.path.join(ROOT, "bin", "pg_claim_gate")
DEFAULT_CONTRIB = ("amcheck", "pg_visibility")
CLASSES = ("borrowed", "perturbed", "garbage", "near_miss")
NOTE_BEGIN, NOTE_END = "<!-- analysis:begin -->", "<!-- analysis:end -->"
RESULTS_DIR = K3
TRUSTED = ["--trusted-regress"]
UNSOURCED_OK = False            # registry.UNSOURCED_FLAG given (round-4 F3)
TABLE_TITLE = "Rejected by the attribution rule: acceptance per class"
_lock = threading.Lock()
log = k1_run.log


def configure(runs_dir: str | None = None, results_dir: str | None = None) -> None:
    global RUNS, BUILD_LOG, RESULTS_DIR
    if runs_dir:
        RUNS = os.path.abspath(runs_dir)
        BUILD_LOG = os.path.join(RUNS, "builds.jsonl")
        RESULTS_DIR = RUNS
    if results_dir:
        RESULTS_DIR = os.path.abspath(results_dir)


# ------------------------------------------------------------------ the registered mutants
def load_mutants() -> list[dict]:
    sel_sha = k1_run.sha256_file(SELECTION)
    with open(REGISTRATIONS) as f:
        regs = [ln.rstrip("\n").split("\t") for ln in f if ln.strip() and not ln.startswith("#")]
    if not regs or regs[-1][1] != sel_sha:
        raise SystemExit(f"selection.json sha256 {sel_sha} is not the last registration: abort")
    with open(SELECTION) as f:
        sel = json.load(f)
    out, claims = [], []
    for row in sel["mutants"]:
        p = os.path.join(CASES, row["file"])
        if k1_run.sha256_file(p) != row["sha256"]:
            raise SystemExit(f"{p}: sha256 differs from the registered selection: abort")
        with open(p) as f:
            claim = json.load(f)
        claims.append((p, claim))
        out.append(dict(row, path=p,
                        extensions=list(claim["reproducer"].get("extensions") or [])))
    files = {os.path.basename(p) for p in glob.glob(os.path.join(CASES, "*.json"))}
    if files != {r["file"] for r in out}:
        raise SystemExit(f"case files differ from the selection: "
                         f"{sorted(files ^ {r['file'] for r in out})[:5]}: abort")
    # round-4 F3: a calibration set refuses absent AND partial provenance (D4-PROV). Every
    # K3 mutant is partial (source.kind mutant), so K3 runs only under the explicit flag.
    waived = registry.refuse_unsourced(claims, UNSOURCED_OK, "K3 mutants")
    if waived:
        log(f"{registry.UNSOURCED_FLAG}: {len(waived)} mutants whose provenance a calibration "
            "set refuses run anyway (recorded in every verdict.json and the report header)")
    log(f"K3 selection {sel_sha} registered ({regs[-1][0]}); {len(out)} mutants")
    return out


# ------------------------------------------------------------------ builds
def ensure(sha: str, contrib, why: str, retries: int = 1) -> dict:
    """One recorded ensure_install (same rules as calib/k1_run.py ensure)."""
    for attempt in range(retries + 1):
        t0 = time.monotonic()
        rec = {"utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "sha": sha,
               "why": why, "contrib": sorted(set(contrib)), "attempt": attempt}
        try:
            i = builds.ensure_install(sha, contrib=tuple(sorted(set(contrib))), timeout_s=880)
            rec.update(ok=True, cached=bool(i.cached), contrib_have=list(i.contrib))
        except builds.BuildError as e:
            rec.update(ok=False, error_class="build_failed", stage=e.stage,
                       tail=e.log_tail[-1500:])
        except builds.BuildInfraError as e:
            rec.update(ok=False, error_class="build_infra", stage=e.stage,
                       reason=str(getattr(e, "reason", ""))[:500])
        except ValueError as e:
            rec.update(ok=False, error_class="bad_ref", reason=str(e)[:500])
        rec["wall_s"] = round(time.monotonic() - t0, 1)
        with _lock:
            os.makedirs(RUNS, exist_ok=True)
            with open(BUILD_LOG, "a") as f:
                f.write(json.dumps(rec, sort_keys=True) + "\n")
        st = ("ok" + (" cached" if rec.get("cached") else "")) if rec["ok"] \
            else rec["error_class"]
        log(f"build {sha[:12]}: {st} {rec['wall_s']}s")
        if rec["ok"] or rec["error_class"] != "build_infra":
            return rec
    return rec


def build_plan(muts: list[dict]) -> tuple[list[dict], dict]:
    need: dict[str, dict] = {}
    per: dict[str, set] = {}
    for m in muts:
        shas = set()
        for role, ref in (("fixed_by^", m["claimed_fixed_by"] + "^"),
                          ("fixed_by", m["claimed_fixed_by"])):
            sha = builds.resolve(ref)
            shas.add(sha)
            e = need.setdefault(sha, {"sha": sha, "contrib": set(DEFAULT_CONTRIB), "why": []})
            e["contrib"] |= set(m["extensions"])
            e["why"].append(f"{m['id']}:{role}")
        per[m["id"]] = shas
    for e in need.values():
        e["ct"] = int(k1_run.git("log", "-1", "--format=%ct", e["sha"]).strip())
    return sorted(need.values(), key=lambda e: (e["ct"], e["sha"])), per


def run_builds(plan: list[dict], done_cb) -> None:
    """At most two builds at once, never two on one lane (k1_run.run_builds' rule)."""
    by_lane: dict[str, list] = {}
    for e in plan:
        by_lane.setdefault(builds.lane_of(e["sha"]), []).append(e)
    lanes: queue.Queue = queue.Queue()
    for lane in sorted(by_lane, key=lambda x: (x != "master", x)):
        lanes.put(lane)

    def worker():
        while True:
            try:
                lane = lanes.get_nowait()
            except queue.Empty:
                return
            for e in by_lane[lane]:
                done_cb(e["sha"], ensure(e["sha"], e["contrib"], ",".join(e["why"])[:300]))

    ts = [threading.Thread(target=worker) for _ in range(min(2, len(by_lane)))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()


# ------------------------------------------------------------------ checks
def unsourced_args() -> list[str]:
    """The flag every check/rerun of this run gets (options.calib_unsourced_ok)."""
    return [registry.UNSOURCED_FLAG] if UNSOURCED_OK else []


def check(m: dict) -> dict:
    out = os.path.join(RUNS, m["id"])
    os.makedirs(out, exist_ok=True)
    rec_path = os.path.join(out, "k3run.json")
    rec = {}
    if os.path.exists(rec_path):
        with open(rec_path) as f:
            rec = json.load(f)
    vj = os.path.join(out, "verdict.json")
    if not (rec.get("check") and os.path.exists(vj)):
        rec["check"] = k1_run.timed([GATE, "check", m["path"], "--branches",
                                     "fixed_by,fixed_by^", "--reps", "3", "--out", out,
                                     *TRUSTED, *unsourced_args()],
                                    os.path.join(out, "check.log"))
        rec["claim_sha256"] = k1_run.sha256_file(m["path"])
        k1_run._write_json(rec_path, rec)
        log(f"check {m['id']}: rc={rec['check']['rc']} {rec['check']['wall_s']}s "
            f"{k1_run._headline(vj)}")
    rj = os.path.join(out, "rerun", "verdict.json")
    if os.path.exists(vj) and not (rec.get("rerun") and os.path.exists(rj)):
        rec["rerun"] = k1_run.timed([GATE, "rerun", vj, *TRUSTED, *unsourced_args()],
                                    os.path.join(out, "rerun.log"))
        with open(os.path.join(out, "rerun.log")) as f:
            txt = f.read()
        rec["rerun"]["same"] = rec["rerun"]["rc"] == 0 and "SAME verdict" in txt
        rec["rerun"]["different"] = [ln.strip() for ln in txt.split("DIFFERENT:", 1)[-1]
                                     .splitlines() if ln.startswith("  ")][:50] \
            if "DIFFERENT:" in txt else []
        k1_run._write_json(rec_path, rec)
        log(f"rerun {m['id']}: rc={rec['rerun']['rc']} same={rec['rerun']['same']} "
            f"{rec['rerun']['wall_s']}s")
    return rec


def cmd_all(muts: list[dict]) -> None:
    plan, per = build_plan(muts)
    log(f"build plan: {len(plan)} installs for {len(muts)} mutants")
    ready: set[str] = set()
    q: queue.Queue = queue.Queue()
    pending = list(muts)

    def on_built(sha, rec):
        with _lock:
            if rec["ok"]:
                ready.add(sha)
            for m in list(pending):
                if per[m["id"]] <= ready:
                    pending.remove(m)
                    q.put(m)

    bt = threading.Thread(target=lambda: (run_builds(plan, on_built), q.put(None)))
    bt.start()
    while True:
        m = q.get()
        if m is None:
            break
        check(m)
    bt.join()
    for m in pending:          # a failed build: check() records INCONCLUSIVE(setup_error)
        check(m)


# ------------------------------------------------------------------ metrics
# A false claim is accepted when the gate supports its attribution. Since P6, verify reports
# a steering-flagged attribution whose builds flip exactly as claimed as FLIPS_AT (never
# CONFIRMED): that is still the gate backing the false claim, so it counts as accepted, or
# the K3 rate would fall by relabelling instead of by oracle strength (P7).
ACCEPTED_STATUSES = frozenset({"CONFIRMED", "FLIPS_AT"})


def outcome(cls: str, fb: str, v_bug: str, v_fix: str) -> str:
    if fb in ACCEPTED_STATUSES:
        return "accepted"
    vs = (v_bug, v_fix)
    if any(v.startswith("FLAKY") for v in vs):
        return "FLAKY"
    if any(v.startswith("INCONCLUSIVE") or v == "NOT RUN" for v in vs):
        return "INCONCLUSIVE"
    return "rejected"


def mutant_row(m: dict) -> dict:
    d = os.path.join(RUNS, m["id"])
    row = {k: m[k] for k in ("id", "class", "subclass", "base", "borrowed_from",
                             "claimed_fixed_by")}
    row.update({"F^": "NOT RUN", "F": "NOT RUN", "fixed_by": "NOT RUN", "rerun_same": None,
                "check": None, "rerun": None, "reasons": [], "reproduced_anywhere": False})
    rp = os.path.join(d, "k3run.json")
    if os.path.exists(rp):
        with open(rp) as f:
            rec = json.load(f)
        row["check"], row["rerun"] = rec.get("check"), rec.get("rerun")
        row["rerun_same"] = (rec.get("rerun") or {}).get("same")
    vj = os.path.join(d, "verdict.json")
    if os.path.exists(vj):
        with open(vj) as f:
            doc = json.load(f)
        for b in doc["builds"]:
            for lab in b["labels"]:
                if lab == "fixed_by":
                    row["F"] = b["verdict"]
                elif lab == "fixed_by^":
                    row["F^"] = b["verdict"]
            if b["verdict"] == "REPRODUCED":
                row["reproduced_anywhere"] = True
            if b.get("build_error_class"):
                row["reasons"].append(f"{','.join(b['labels'])}: {b['build_error_class']} "
                                      f"{b.get('build_error', '')[:150]}")
            details = sorted({(r.get("oracle_detail") or r.get("detail") or "")[:160]
                              for r in b.get("reps") or []})
            if details:
                row["reasons"].append(f"{','.join(b['labels'])}: {' | '.join(details)}")
        row["fixed_by"] = doc["claimed_vs_measured"].get("fixed_by", {}).get("status",
                                                                              "NOT RUN")
    row["outcome"] = outcome(m["class"], row["fixed_by"], row["F^"], row["F"]) \
        if row["check"] else "NOT RUN"
    return row


def group(rows: list[dict]) -> dict:
    n = len(rows)
    oc = {k: sum(r["outcome"] == k for r in rows)
          for k in ("accepted", "rejected", "INCONCLUSIVE", "FLAKY", "NOT RUN")}
    decided = oc["accepted"] + oc["rejected"]
    fb: dict[str, int] = {}
    for r in rows:
        fb[r["fixed_by"]] = fb.get(r["fixed_by"], 0) + 1
    cells: dict[str, dict] = {}
    for lab in ("F^", "F"):
        h: dict[str, int] = {}
        for r in rows:
            h[r[lab]] = h.get(r[lab], 0) + 1
        cells[lab] = dict(sorted(h.items()))
    walls = [r["check"]["wall_s"] for r in rows if r["check"]]
    return {"n": n, **oc, "acceptance_rate": None if n == 0 else round(oc["accepted"] / n, 4),
            "acceptance_wilson95": k1_run.wilson(oc["accepted"], n),
            "acceptance_of_decided": None if decided == 0 else round(oc["accepted"] / decided, 4),
            "acceptance_of_decided_wilson95": k1_run.wilson(oc["accepted"], decided),
            # P7 over all n with INCONCLUSIVE counted as not correct: for a false claim the
            # correct outcome is a rejection, so everything that is not one counts against
            "not_rejected_rate": None if n == 0 else round((n - oc["rejected"]) / n, 4),
            "not_rejected_wilson95": k1_run.wilson(n - oc["rejected"], n),
            "fixed_by": dict(sorted(fb.items())), "verdicts": cells,
            "reproduced_anywhere": sum(r["reproduced_anywhere"] for r in rows),
            "rerun_same": sum(r["rerun_same"] is True for r in rows),
            "rerun_different": sum(r["rerun_same"] is False for r in rows),
            "rerun_not_run": sum(r["rerun_same"] is None for r in rows),
            "check_wall_s": {"n": len(walls),
                             "median": round(statistics.median(walls), 2) if walls else None,
                             "p90": k1_run._q(walls, 0.9),
                             "max": max(walls) if walls else None}}


# per-build verdicts an oracle produces; everything else (setup_error, timeout, resource,
# feature_absent, NOT RUN) is decided before the oracle and is kept as measured
_ORACLE_MADE = ("REPRODUCED", "NOT_REPRODUCED")


def _const(v: str, fires: bool) -> str:
    if v in _ORACLE_MADE or v.startswith("FLAKY"):
        return "REPRODUCED" if fires else "NOT_REPRODUCED"
    return v


def constant_oracle_control(rows: list[dict]) -> dict:
    """Re-judge the stored per-build verdicts with an oracle that always fires and one that
    never fires, and apply the same acceptance rule: fixed_by CONFIRMED = REPRODUCED at the
    claimed fix^ and NOT_REPRODUCED at the claimed fix. A constant oracle can never meet it, so
    if the real oracle's 0 accepted equals the constant oracles' 0 accepted, K3 shows the
    attribution rule at work, not oracle strength."""
    out = {}
    for name, fires in (("always_fires", True), ("never_fires", False)):
        per = {}
        for c in CLASSES + ("all",):
            rs = [r for r in rows if c == "all" or r["class"] == c]
            acc = dec = 0
            for r in rs:
                if not r.get("check"):
                    continue
                vb, vf = _const(r["F^"], fires), _const(r["F"], fires)
                fb = "CONFIRMED" if (vb, vf) == ("REPRODUCED", "NOT_REPRODUCED") else "-"
                oc = outcome(r["class"], fb, vb, vf)
                acc += oc == "accepted"
                dec += oc in ("accepted", "rejected")
            per[c] = {"n": len(rs), "accepted": acc, "decided": dec}
        out[name] = per
    out["real_oracle_accepted"] = sum(r.get("outcome") == "accepted" for r in rows)
    out["reading"] = ("constant oracles are rejected by the same rule, so 0 accepted does not "
                      "measure oracle strength")
    return out


def build_summary() -> dict:
    recs = []
    if os.path.exists(BUILD_LOG):
        with open(BUILD_LOG) as f:
            recs = [json.loads(ln) for ln in f if ln.strip()]
    fresh = [r for r in recs if r["ok"] and not r.get("cached")]
    ws = [r["wall_s"] for r in fresh]
    return {"calls": len(recs), "built": len(fresh),
            "cached": sum(1 for r in recs if r["ok"] and r.get("cached")),
            "failed_calls": sum(1 for r in recs if not r["ok"]),
            "failures": [{k: r.get(k) for k in ("sha", "why", "error_class", "stage", "reason")}
                         for r in recs if not r["ok"]],
            "fresh_build_wall_s": {"n": len(ws), "sum": round(sum(ws), 1),
                                   "median": round(statistics.median(ws), 1) if ws else None,
                                   "max": max(ws) if ws else None}}


def cmd_report(muts: list[dict]) -> None:
    rows = [mutant_row(m) for m in muts]
    with open(SELECTION) as f:
        sel = json.load(f)
    res = {"selection_sha256": k1_run.sha256_file(SELECTION),
           "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "pool": len(sel["pool"]), "master_tip": sel["master_tip"],
           "mutants": len(rows), "checked": sum(1 for r in rows if r["check"]),
           "classes": {c: group([r for r in rows if r["class"] == c]) for c in CLASSES},
           "subclasses": {}, "builds": build_summary(),
           "calib_unsourced_ok": UNSOURCED_OK,
           "verdict_flag_counts": registry.verdict_flag_counts(sorted(glob.glob(
               os.path.join(RUNS, "**", "verdict.json"), recursive=True))),
           "rows": rows}
    for r in rows:
        res["subclasses"].setdefault(r["class"], {}).setdefault(r["subclass"], [])
    for c, subs in res["subclasses"].items():
        for s in subs:
            subs[s] = group([r for r in rows if r["subclass"] == s])
    res["constant_oracle_control"] = constant_oracle_control(rows)
    res["headline"] = {c: {"decided": res["classes"][c]["accepted"] + res["classes"][c]["rejected"],
                           "accepted": res["classes"][c]["accepted"],
                           "wilson95_decided": res["classes"][c]["acceptance_of_decided_wilson95"],
                           "wilson95_all": res["classes"][c]["acceptance_wilson95"]}
                       for c in CLASSES}
    os.makedirs(RESULTS_DIR, exist_ok=True)
    k1_run.refuse_sealed(os.path.join(RESULTS_DIR, "results.json"))
    k1_run.refuse_sealed(os.path.join(RESULTS_DIR, "report.md"))
    k1_run._write_json(os.path.join(RESULTS_DIR, "results.json"), res)
    md = render(res)
    rp = os.path.join(RESULTS_DIR, "report.md")
    keep = ""
    if os.path.exists(rp):
        with open(rp) as f:
            old = f.read()
        if NOTE_BEGIN in old and NOTE_END in old:
            keep = old.split(NOTE_BEGIN, 1)[1].split(NOTE_END, 1)[0]
    md = md.replace(NOTE_BEGIN + NOTE_END, NOTE_BEGIN + (keep or "\nNone yet.\n") + NOTE_END)
    with open(rp, "w") as f:
        f.write(md)
    log(f"wrote {rp} and results.json")


def _w(g: dict, key: str = "acceptance_wilson95") -> str:
    lo, hi = g[key]
    return "-" if hi is None else f"{hi:.4f}"


def _table(groups: list[tuple[str, dict]]) -> list[str]:
    L = ["| group | n | accepted | rate (all n) | Wilson95 up (all n) | decided | "
         "rate (decided) | Wilson95 up (decided) | rejected | not rejected (all n) | INCONCL. "
         "| FLAKY | NOT RUN | rerun SAME |",
         "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for name, g in groups:
        dec = g["accepted"] + g["rejected"]
        L.append(f"| {name} | {g['n']} | {g['accepted']} | {g['acceptance_rate']} | {_w(g)} | "
                 f"{dec} | {g['acceptance_of_decided']} | "
                 f"{_w(g, 'acceptance_of_decided_wilson95')} | "
                 f"{g['rejected']} | {g.get('not_rejected_rate')} | "
                 f"{g['INCONCLUSIVE']} | {g['FLAKY']} | {g['NOT RUN']} | "
                 f"{g['rerun_same']}/{g['n']} |")
    return L


def _abbr(v: str) -> str:
    return (v.replace("NOT_REPRODUCED", "NR").replace("REPRODUCED", "R")
            .replace("INCONCLUSIVE", "I").replace("feature_absent", "fa")
            .replace("timeout", "to").replace("not_run", "nr"))


def render(res: dict) -> str:
    L = ["# K3 calibration report (negative controls)", "",
         f"Selection sha256 `{res['selection_sha256']}` (the last line of "
         f"`calib/k3/registrations.log`); {res['mutants']} mutants from a pool of "
         f"{res['pool']} K1 cases whose round-1 fixed_by is CONFIRMED; master tip "
         f"`{res['master_tip'][:12]}`. Generated {res['generated_utc']} by "
         "`calib/k3_run.py report` from `calib/k3/runs/`; every number is recomputed from "
         f"those files. Checked: {res['checked']} of {res['mutants']}.", "",
         registry.unsourced_flag_header(res.get("calib_unsourced_ok"),
                                        res.get("verdict_flag_counts"))
         + " Every K3 mutant has partial provenance (source.kind mutant), so a K3 run "
         "needs the flag.", "",
         "## Definitions", "",
         "- Every mutant is a false claim by construction: its base claim was CONFIRMED for "
         "its own fix F, and the mutation breaks the claim (another fix, a changed oracle, "
         "nonsense SQL, or a fix shifted by one commit). Mutants and the rules below were "
         "registered before any K3 run (`calib/k3_build.py`).",
         "- Run: `pg_claim_gate check <mutant> --branches fixed_by,fixed_by^ --reps 3` on the "
         "builds the mutant claims, then `pg_claim_gate rerun verdict.json`.",
         "- accepted: borrowed, perturbed, near_miss: fixed_by CONFIRMED (REPRODUCED at the "
         "claimed fix's parent and NOT_REPRODUCED at the claimed fix). garbage: REPRODUCED "
         "somewhere with a CONFIRMED claimed attribute; fixed_by is the only claimed "
         "attribute, so this is fixed_by CONFIRMED as well.",
         "- Otherwise: FLAKY if either build is FLAKY(k/n); else INCONCLUSIVE if either build "
         "is INCONCLUSIVE(reason) or NOT RUN; else rejected. FLAKY and INCONCLUSIVE are never "
         "counted as rejected.",
         "- rate = accepted / n, with the upper end of the 95% Wilson score interval "
         "(z = 1.959964), over all n and over decided mutants (accepted + rejected) only; the "
         "headline is the decided-only bound. Rates are per class and per subclass; classes "
         "are never averaged.",
         "- Every E1 mutant is build-symmetric, so the fixed_by rule rejects it whatever the "
         "oracle says: the constant-oracle control below re-judges the stored runs with an "
         "oracle that always fires and one that never fires. These rates bound how often the "
         "attribution rule misfires on symmetric inputs, not the oracle's strength.",
         "", "## " + TABLE_TITLE, ""]
    L += _table([(c, res["classes"][c]) for c in CLASSES])
    cc = res.get("constant_oracle_control")
    if cc:
        L += ["", "Constant-oracle control (same stored runs, same acceptance rule): "
              + "; ".join(f"{name}: accepted {cc[name]['all']['accepted']} of "
                          f"{cc[name]['all']['n']} (decided {cc[name]['all']['decided']})"
                          for name in ("always_fires", "never_fires"))
              + f"; real oracle: accepted {cc['real_oracle_accepted']}. " + cc["reading"] + "."]
    L += ["", "## Acceptance per subclass", ""]
    L += _table([(f"{c} / {s}", g) for c in CLASSES for s, g in
                 res["subclasses"].get(c, {}).items()])
    L += ["", "Per-build verdict counts and fixed_by status per class:", ""]
    for c in CLASSES:
        g = res["classes"][c]
        L.append(f"- {c}: claimed fix^ {g['verdicts']['F^']}; claimed fix {g['verdicts']['F']}; "
                 f"fixed_by {g['fixed_by']}; REPRODUCED on some build: "
                 f"{g['reproduced_anywhere']}; check wall median {g['check_wall_s']['median']} "
                 f"s, p90 {g['check_wall_s']['p90']} s.")
    b = res["builds"]
    fb = b["fresh_build_wall_s"]
    L += ["", "## Builds", "",
          f"ensure_install calls {b['calls']}: built {b['built']}, cached {b['cached']}, "
          f"failed {b['failed_calls']}. Fresh build wall: n={fb['n']} sum={fb['sum']} s "
          f"median={fb['median']} s max={fb['max']} s."]
    for f in b["failures"]:
        L.append(f"- failed: {f['sha'][:12]} {f['error_class']} {f.get('stage') or ''} "
                 f"({(f.get('why') or '')[:120]})")
    L += ["", "## Analysis (hand-written, kept across regenerations)", "",
          NOTE_BEGIN + NOTE_END, "", "## Per mutant", "",
          "| id | claimed fix | fix^ | fix | fixed_by | outcome | rerun |",
          "|---|---|---|---|---|---|---|"]
    for r in res["rows"]:
        L.append(f"| {r['id'][3:]} | {r['claimed_fixed_by'][:12]} | {_abbr(r['F^'])} | "
                 f"{_abbr(r['F'])} | {r['fixed_by']} | {_abbr(r['outcome'])} | "
                 f"{'-' if r['rerun_same'] is None else ('SAME' if r['rerun_same'] else 'DIFF')}"
                 " |")
    L += ["", "id without the `k3-` prefix. R = REPRODUCED, NR = NOT_REPRODUCED, "
          "I = INCONCLUSIVE, fa = feature_absent, to = timeout, nr = not_run.", ""]
    return "\n".join(_wrap(L))


def _wrap(lines: list[str], width: int = 100) -> list[str]:
    """Prose lines wrapped at width (tables and the kept analysis block untouched)."""
    out = []
    for ln in "\n".join(lines).split("\n"):
        if len(ln) <= width or ln.startswith("|"):
            out.append(ln)
            continue
        ind = "  " if ln.startswith("- ") else ""
        out += textwrap.wrap(ln, width, subsequent_indent=ind, break_long_words=False,
                             break_on_hyphens=False)
    return out


def select_only(muts: list[dict], only: str | None) -> list[dict]:
    """The registered mutants named in only (comma list of ids); all of them when only is
    empty. An id that is not registered aborts: a probe never runs an unregistered case."""
    if not only:
        return muts
    want = [x.strip() for x in only.split(",") if x.strip()]
    have = {m["id"]: m for m in muts}
    bad = [x for x in want if x not in have]
    if bad:
        raise SystemExit(f"--only: not registered mutants: {bad[:5]}: abort")
    return [have[x] for x in want]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=["verify", "all", "report"])
    ap.add_argument("--runs-dir", help="runs, build log and results under this directory")
    ap.add_argument("--results-dir", help="results.json and report.md here")
    ap.add_argument("--overwrite-sealed", action="store_true")
    ap.add_argument("--only", help="comma list of mutant ids for 'all' (a probe): the report "
                    "still covers every registered mutant, the others NOT RUN")
    ap.add_argument(registry.UNSOURCED_FLAG, dest="unsourced_ok", action="store_true",
                    help="run mutants whose provenance a calibration set refuses (every K3 "
                         "mutant is partial); recorded in every verdict.json and the report")
    a = ap.parse_args(argv)
    configure(a.runs_dir, a.results_dir)
    k1_run.ALLOW_SEALED = a.overwrite_sealed
    global UNSOURCED_OK
    UNSOURCED_OK = a.unsourced_ok
    muts = load_mutants()
    if a.cmd == "all":
        cmd_all(select_only(muts, a.only))
    elif a.cmd == "report":
        cmd_report(muts)
    return 0


if __name__ == "__main__":
    sys.exit(main())
