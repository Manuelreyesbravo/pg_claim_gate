# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""K1 calibration run: the registered sample, built, checked, re-run and reported.

    python3 calib/k1_run.py verify            selection.json against its registration
    python3 calib/k1_run.py build             prebuild fixed_by and fixed_by^ for every case
    python3 calib/k1_run.py run [--round N]   check + rerun every case (resumable)
    python3 calib/k1_run.py all [--round N]   build and run, pipelined (runs start as soon as
                                              both installs of a case exist)
    python3 calib/k1_run.py matrix            the matrix sample on the default matrix
    python3 calib/k1_run.py report            calib/k1/results.json and calib/k1/report.md

Round 0 writes calib/k1/runs/<sha12>/; a later round (after a harness fix) writes
calib/k1/runs/round<N>/<sha12>/, so first-pass results are never overwritten. Build records
go to calib/k1/runs/builds.jsonl (one line per ensure_install call).

--dir DIR (e.g. calib/k1e2) takes selection.json, registrations.log, cases/ and runs/ from one
set directory; a k1-selection/v1 row without a claim (NOT_EXPRESSIBLE after sampling, or the
isolation block until its claims exist) is loaded as NOT RUN, never dropped.

--runs-dir DIR puts runs, builds.jsonl, results.json and report.md under DIR instead (a
recalibration never writes into the sealed E1 runs); --results-dir overrides where
results.json and report.md go. K1 claims are harness-extracted committer tests, so check and
rerun are called with --trusted-regress.

Rates (contract 7, P7): every rate is given over ALL cases (an INCONCLUSIVE, FLAKY or NOT RUN
verdict counts as not correct) and over decided cases, each with a Wilson interval, plus a
stratum-weighted estimate (weights = the eligible stratum sizes of selection.json).

Rules this script keeps: the case list is exactly the registered sample (sha256 checked
before anything runs); no case is ever dropped because of how it ran; anything that did not
run is reported as NOT RUN.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import math
import os
import queue
import re
import resource
import statistics
import subprocess
import sys
import textwrap
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from pg_claim_gate import builds, verdict  # noqa: E402
import registry  # noqa: E402  (provenance refusal shared by every calibration runner)

K1 = os.path.join(HERE, "k1")
SELECTION = os.path.join(K1, "selection.json")
REGISTRATIONS = os.path.join(K1, "registrations.log")
CASES = os.path.join(HERE, "cases", "k1")
RUNS = os.path.join(K1, "runs")
BUILD_LOG = os.path.join(RUNS, "builds.jsonl")
GATE = os.path.join(ROOT, "bin", "pg_claim_gate")
DEFAULT_CONTRIB = ("amcheck", "pg_visibility")
MATRIX = ["master"] + [f"REL_{n}_STABLE" for n in range(19, 13, -1)]
MATRIX_N = 6
# round r27b (decision 2 of hard/r27/decisiones-p7.md): R1 re-checks E1's 7-branch matrix at
# the very tips E1 measured (hard/calib/k1e1/results.json, "matrix"), not today's tips, so
# every per-case difference is the hardened code's, never a newer commit's
E1_MATRIX_TIPS = {
    "master": "627c4df3b73ae00a0dfd08f4216514fb9ea44b5d",
    "REL_19_STABLE": "2f2c923c33504c32bc70d359756c451769110c05",
    "REL_18_STABLE": "7150d0fd494166107e6efcc7e786690fd76eff08",
    "REL_17_STABLE": "31af62f380c658301061f484e94151f1ef71b013",
    "REL_16_STABLE": "2dd680013e75e04e510a48968439ee704c6d456e",
    "REL_15_STABLE": "861a9c4026e6c99fbb589d20fe0b9304ef99433c",
    "REL_14_STABLE": "9e77656a91f4df3f584329aba9fdfc5ca6704d28",
}
MATRIX_PINS = "pins.json"        # in each case's matrix dir when the run was pinned
CHECK_CAP_S = 4 * 3600          # a hung check is killed (and recorded) after this
RESULTS_DIR = K1
# K1 claims are harness-extracted committer tests (regress mode, superuser): every K1 run is
# trusted. One constant, shared with calib/negatives/k1_oracle.py (round 10, D10-NEG); it is
# never read from a claim or a verdict.
TRUSTED_REGRESS = True
TRUSTED = ["--trusted-regress"] if TRUSTED_REGRESS else []
NEG_RESULTS = os.path.join(os.path.abspath(os.path.expanduser(
    os.environ.get("PCG_HOME", "~/lab-pg/report-gate"))), "neg", "results", "k1_oracle")
PRECISION_SCOPE = ("added statements of F, judged against F's own expected output (a "
                   "committer-written oracle); does not transfer to claims without one")
# round-4 F4: every precision figure a generator prints carries the scope of its set, next to
# the number (contract section 7). The truth sets built like K1 share its scope; kcrash and
# kerror judge F's own test with another committer-derived oracle.
PRECISION_SCOPES = {
    "k1": PRECISION_SCOPE, "k1h": PRECISION_SCOPE,
    "kcrash": ("F's own test file under the crash oracle (a server crash at F^, none at F); "
               "does not transfer to claims without a committer test"),
    "kerror": ("F's own test file, judged on the SQLSTATE of an errmsg() that F adds (absent "
               "at F^, raised at F); does not transfer to claims without one"),
}


def precision_note(set_name: str = "k1") -> str:
    """The parenthesised scope printed next to a precision figure of set_name."""
    return f"(scope: {PRECISION_SCOPES.get(set_name, PRECISION_SCOPE)})"
FIX_BEGIN, FIX_END = "<!-- harness-fixes:begin -->", "<!-- harness-fixes:end -->"
NEG_DIR = None                  # None: NEG_RESULTS
UNSOURCED_OK = False            # registry.UNSOURCED_FLAG given (round-4 F3)


def unsourced_args() -> list[str]:
    """The flag every check/rerun of this run gets, so options.calib_unsourced_ok is in
    every verdict.json the run writes."""
    return [registry.UNSOURCED_FLAG] if UNSOURCED_OK else []
_lock = threading.Lock()


NOT_RUNNABLE: list = []         # registered rows load_cases found without a claim (k1e2)


def configure(runs_dir: str | None = None, results_dir: str | None = None,
              set_dir: str | None = None) -> None:
    """Point runs, the build log and the results at other directories (a recalibration).
    set_dir (--dir, e.g. calib/k1e2): SELECTION, REGISTRATIONS, CASES (<dir>/cases) and RUNS
    (<dir>/runs) together, results in <dir>; runs_dir and results_dir still override."""
    global RUNS, BUILD_LOG, RESULTS_DIR, SELECTION, REGISTRATIONS, CASES
    if set_dir:
        d = os.path.abspath(set_dir)
        SELECTION = os.path.join(d, "selection.json")
        REGISTRATIONS = os.path.join(d, "registrations.log")
        CASES = os.path.join(d, "cases")
        RUNS = os.path.join(d, "runs")
        BUILD_LOG = os.path.join(RUNS, "builds.jsonl")
        RESULTS_DIR = d
    if runs_dir:
        RUNS = os.path.abspath(runs_dir)
        BUILD_LOG = os.path.join(RUNS, "builds.jsonl")
        RESULTS_DIR = RUNS
    if results_dir:
        RESULTS_DIR = os.path.abspath(results_dir)


SEAL_FILE = os.path.join(ROOT, "e1", "verificado.sha256")
ALLOW_SEALED = False


def refuse_sealed(path: str) -> None:
    """Refuse to overwrite a file whose current content is sealed in e1/verificado.sha256 (the
    E1 record); --overwrite-sealed lifts this (e1/verificar.sh restores the sealed copies)."""
    if ALLOW_SEALED or not os.path.exists(path) or not os.path.exists(SEAL_FILE):
        return
    have = sha256_file(path)
    with open(SEAL_FILE) as f:
        sealed = {ln.split()[0] for ln in f if ln.strip()}
    if have in sealed:
        raise SystemExit(f"{path} is sealed in {os.path.relpath(SEAL_FILE, ROOT)}: write the "
                         "new results elsewhere (--runs-dir / --results-dir) or pass "
                         "--overwrite-sealed")


def log(msg: str) -> None:
    with _lock:
        print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def git(*args: str, timeout: float = 120) -> str:
    return subprocess.run(["git", "-C", builds._origin(), *args], capture_output=True,
                          check=True, timeout=timeout).stdout.decode("utf-8", "replace")


def sha256_file(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


# ------------------------------------------------------------------ the registered sample
def load_cases() -> list[dict]:
    """The registered cases, verified: selection.json's sha256 equals the last registration,
    every case file was written from that selection, and the case set equals the sample.
    Raises SystemExit on any mismatch (nothing may run on an unregistered selection)."""
    sel_sha = sha256_file(SELECTION)
    with open(REGISTRATIONS) as f:
        regs = [ln.rstrip("\n").split("\t") for ln in f if ln.strip() and not ln.startswith("#")]
    if not regs or regs[-1][1] != sel_sha:
        raise SystemExit(f"selection.json sha256 {sel_sha} is not the last registration "
                         f"({regs[-1][1] if regs else 'none'}): abort")
    with open(SELECTION) as f:
        sel = json.load(f)
    rows = sel["sample"] if "sample" in sel else sel["core_contrib"] + sel["isolation"]
    sample = {r["sha12"]: r for r in rows}
    # k1-selection/v1: a registered row may lack a claim only when the selection says it is
    # NOT_EXPRESSIBLE after sampling, or when it is in the isolation block (claims of kind
    # isolation are written by a later writer); such rows are NOT RUN, never dropped
    allowed = {x["sha12"]: f"NOT_EXPRESSIBLE({x['reason']}): {x['detail']}"
               for x in sel.get("not_expressible_after_sampling", [])}
    allowed.update({r["sha12"]: "NOT RUN: isolation claim not written"
                    for r in sel.get("isolation", [])})
    out = []
    for p in sorted(glob.glob(os.path.join(CASES, "*.json"))):
        with open(p) as f:
            claim = json.load(f)
        s12 = os.path.basename(p)[:-5]
        notes = claim.get("notes") or "{}"
        got = (json.loads(notes) if isinstance(notes, str) else notes).get("selection_sha256")
        if got != sel_sha:
            raise SystemExit(f"{p}: selection_sha256 {got} != {sel_sha}: abort")
        if s12 not in sample or claim["claimed"]["fixed_by"] != sample[s12]["sha"]:
            raise SystemExit(f"{p}: not in the registered sample: abort")
        out.append({"sha12": s12, "path": p, "sha": sample[s12]["sha"], "claim": claim,
                    "extensions": list(claim["reproducer"].get("extensions") or []),
                    "row": sample[s12]})
    have = {c["sha12"] for c in out}
    missing = sorted(set(sample) - have - set(allowed))
    if missing:
        raise SystemExit(f"case files missing for {missing}: abort")
    NOT_RUNNABLE[:] = [{"sha12": s, "sha": sample[s]["sha"], "status": allowed[s]}
                       for s in sorted(set(sample) - have)]
    # round-4 F3: a calibration set refuses absent AND partial provenance (D4-PROV)
    waived = registry.refuse_unsourced([(c["path"], c.pop("claim")) for c in out],
                                       UNSOURCED_OK, "K1 cases")
    if waived:
        log(f"{registry.UNSOURCED_FLAG}: {len(waived)} cases whose provenance a calibration "
            "set refuses run anyway (recorded in every verdict.json and the report header)")
    log(f"selection {sel_sha} registered ({regs[-1][0]}); {len(out)} cases"
        + (f", {len(NOT_RUNNABLE)} registered rows not runnable (listed as such)"
           if NOT_RUNNABLE else ""))
    return out


# ------------------------------------------------------------------ builds
def _record_build(rec: dict) -> None:
    with _lock:
        os.makedirs(RUNS, exist_ok=True)
        with open(BUILD_LOG, "a") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")


def ensure(sha: str, contrib, why: str, retries: int = 1) -> dict:
    """One ensure_install, recorded. BuildInfraError (the machine) is retried once; a
    BuildError (the sha does not build) is final."""
    for attempt in range(retries + 1):
        t0, c0 = time.monotonic(), resource.getrusage(resource.RUSAGE_CHILDREN)
        rec = {"utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "sha": sha,
               "why": why, "contrib": sorted(set(contrib)), "attempt": attempt}
        try:
            i = builds.ensure_install(sha, contrib=tuple(sorted(set(contrib))), timeout_s=880)
            rec.update(ok=True, cached=bool(i.cached), prefix=i.prefix,
                       contrib_have=list(i.contrib))
        except builds.BuildError as e:
            rec.update(ok=False, error_class="build_failed", stage=e.stage,
                       tail=e.log_tail[-1500:])
        except builds.BuildInfraError as e:
            rec.update(ok=False, error_class="build_infra", stage=e.stage,
                       reason=str(getattr(e, "reason", ""))[:500])
        except ValueError as e:
            rec.update(ok=False, error_class="bad_ref", reason=str(e)[:500])
        c1 = resource.getrusage(resource.RUSAGE_CHILDREN)
        rec["wall_s"] = round(time.monotonic() - t0, 1)
        rec["cpu_children_s"] = round(c1.ru_utime + c1.ru_stime - c0.ru_utime - c0.ru_stime, 1)
        _record_build(rec)
        st = ("ok" + (" cached" if rec.get("cached") else "")) if rec["ok"] \
            else rec["error_class"]
        log(f"build {sha[:12]} ({why}): {st} {rec['wall_s']}s")
        if rec["ok"] or rec["error_class"] != "build_infra":
            return rec
    return rec


def build_plan(cases: list[dict]) -> list[dict]:
    """Every install the cases need, oldest commit first (incremental builds on one lane),
    each with the union of the contrib modules of the cases that use it."""
    need: dict[str, dict] = {}
    for c in cases:
        for role, ref in (("fixed_by^", c["sha"] + "^"), ("fixed_by", c["sha"])):
            sha = builds.resolve(ref)
            e = need.setdefault(sha, {"sha": sha, "contrib": set(DEFAULT_CONTRIB),
                                      "why": []})
            e["contrib"] |= set(c["extensions"])
            e["why"].append(f"{c['sha12']}:{role}")
    for e in need.values():
        e["ct"] = int(git("log", "-1", "--format=%ct", e["sha"]).strip())
    return sorted(need.values(), key=lambda e: (e["ct"], e["sha"]))


def run_builds(plan: list[dict], done_cb=None) -> dict:
    """Build the plan, at most two at a time and never two on the same lane (a lane has one
    tree and one lock: a second build there would only wait inside its deadline)."""
    by_lane: dict[str, list] = {}
    for e in plan:
        by_lane.setdefault(builds.lane_of(e["sha"]), []).append(e)
    lanes = queue.Queue()
    for lane in sorted(by_lane, key=lambda x: (x != "master", x)):
        lanes.put(lane)
    results: dict[str, dict] = {}

    def worker():
        while True:
            try:
                lane = lanes.get_nowait()
            except queue.Empty:
                return
            for e in by_lane[lane]:
                rec = ensure(e["sha"], e["contrib"], ",".join(e["why"])[:300])
                with _lock:
                    results[e["sha"]] = rec
                if done_cb:
                    done_cb(e["sha"], rec)

    ts = [threading.Thread(target=worker) for _ in range(min(2, len(by_lane)))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return results


# ------------------------------------------------------------------ preflight
# round r29d (night J, kcrashiso): a set whose every claim can only end INCONCLUSIVE by the
# gate's own rules measured nothing for a whole step (6/6 INCONCLUSIVE(superuser report)) and
# only the morning read said so. The rule is static and taken from the gate, never a copy:
# a run is superuser when its reproducer mode is regress (run.reproducer_mode) or the claim
# declares superuser; such a run decides only with --trusted-regress and, in addition, full
# provenance or --calib-unsourced-ok (oracles.harness_chose_sql, round 16c); regress mode
# without --trusted-regress is refused by run.build_spec.
def undecidable_by_construction(claim: dict, *, trusted: bool, unsourced_ok: bool) -> str:
    """'' when the gate can decide this claim with these flags, else why it never can."""
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)
    from pg_claim_gate import run as gate_run, verdict as gate_verdict
    rep = claim.get("reproducer") or {}
    regress = gate_run.reproducer_mode(claim) == "regress"
    if not (regress or rep.get("superuser")):
        return ""
    if regress and not trusted:
        return "regress mode without --trusted-regress (run.build_spec refuses it)"
    if not trusted:
        return "superuser run without --trusted-regress (oracles.SUPERUSER_UNTRUSTED)"
    if unsourced_ok:
        return ""
    lvl = gate_verdict.provenance_level(claim)
    if lvl != "full":
        return (f"superuser run with provenance {lvl} and no --calib-unsourced-ok "
                "(oracles.harness_chose_sql: SUPERUSER_UNTRUSTED)")
    return ""


def preflight(named: list, *, trusted: bool, unsourced_ok: bool, what: str) -> list:
    """named: [(id, claim)]. Logs every claim the gate can never decide with these flags and
    raises SystemExit (rc 3) when that is every claim: the step would measure nothing."""
    bad = [(cid, why) for cid, c in named
           if (why := undecidable_by_construction(c, trusted=trusted, unsourced_ok=unsourced_ok))]
    for cid, why in bad:
        log(f"preflight {what} {cid}: undecidable by construction: {why}")
    if named and len(bad) == len(named):
        print(f"REFUSED (preflight): every one of the {len(named)} claims of {what} is "
              f"undecidable by construction ({bad[0][1]}); nothing run", file=sys.stderr)
        raise SystemExit(3)
    return bad


# ------------------------------------------------------------------ checks
def timed(argv: list[str], out_path: str, cap_s: float = CHECK_CAP_S) -> dict:
    """Run argv, stdout+stderr to out_path; wall clock and the rusage of the process tree as
    reaped by wait4 (children that their parents waited for; a process the sandbox killed
    with its PID namespace may be missing from the CPU sum)."""
    t0 = time.monotonic()
    with open(out_path, "w") as f:
        p = subprocess.Popen(argv, stdout=f, stderr=subprocess.STDOUT, cwd=ROOT)
        killed = []
        timer = threading.Timer(cap_s, lambda: (killed.append(1), p.kill()))
        timer.start()
        try:
            _, status, ru = os.wait4(p.pid, 0)
        finally:
            timer.cancel()
        p.returncode = os.waitstatus_to_exitcode(status)
    return {"argv": [os.path.relpath(a, ROOT) if a.startswith(ROOT) else a for a in argv],
            "rc": p.returncode, "wall_s": round(time.monotonic() - t0, 2),
            "cpu_user_s": round(ru.ru_utime, 2), "cpu_sys_s": round(ru.ru_stime, 2),
            "maxrss_kb": ru.ru_maxrss, "killed_at_cap": bool(killed)}


def round_dir(rnd: int) -> str:
    return RUNS if rnd == 0 else os.path.join(RUNS, f"round{rnd}")


def check_case(c: dict, rnd: int, branches: str = "fixed_by,fixed_by^",
               sub: str = "") -> dict:
    out = os.path.join(round_dir(rnd), c["sha12"], sub) if sub else \
        os.path.join(round_dir(rnd), c["sha12"])
    os.makedirs(out, exist_ok=True)
    rec_path = os.path.join(out, "k1run.json")
    rec = {}
    if os.path.exists(rec_path):
        with open(rec_path) as f:
            rec = json.load(f)
    vj = os.path.join(out, "verdict.json")
    if not (rec.get("check") and os.path.exists(vj)):
        rec["check"] = timed([GATE, "check", c["path"], "--branches", branches, "--reps", "3",
                              "--out", out, *TRUSTED, *unsourced_args()],
                             os.path.join(out, "check.log"))
        rec["claim_sha256"] = sha256_file(c["path"])
        _write_json(rec_path, rec)
        log(f"check {c['sha12']}{'/' + sub if sub else ''} r{rnd}: rc={rec['check']['rc']} "
            f"{rec['check']['wall_s']}s {_headline(vj)}")
    rj = os.path.join(out, "rerun", "verdict.json")
    if os.path.exists(vj) and not (rec.get("rerun") and os.path.exists(rj)):
        rec["rerun"] = timed([GATE, "rerun", vj, *TRUSTED, *unsourced_args()],
                             os.path.join(out, "rerun.log"))
        with open(os.path.join(out, "rerun.log")) as f:
            txt = f.read()
        rec["rerun"]["same"] = rec["rerun"]["rc"] == 0 and "SAME verdict" in txt
        rec["rerun"]["different"] = [ln.strip() for ln in txt.split("DIFFERENT:", 1)[-1]
                                     .splitlines() if ln.startswith("  ")][:50] \
            if "DIFFERENT:" in txt else []
        _write_json(rec_path, rec)
        log(f"rerun {c['sha12']}{'/' + sub if sub else ''} r{rnd}: rc={rec['rerun']['rc']} "
            f"same={rec['rerun']['same']} {rec['rerun']['wall_s']}s")
    return rec


def _headline(vj: str) -> str:
    try:
        with open(vj) as f:
            return json.load(f)["summary"]["headline"]
    except (OSError, ValueError, KeyError):
        return "NO VERDICT"


def _write_json(path: str, obj) -> None:
    with open(path + ".tmp", "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
        f.write("\n")
    os.replace(path + ".tmp", path)


def cmd_all(cases: list[dict], rnd: int, build: bool = True) -> None:
    plan = build_plan(cases)
    log(f"build plan: {len(plan)} installs for {len(cases)} cases")
    if not build:
        for c in cases:
            check_case(c, rnd)
        return
    ready: set[str] = set()
    failed: set[str] = set()
    q: queue.Queue = queue.Queue()
    pending = list(cases)
    need = {c["sha12"]: {builds.resolve(c["sha"] + "^"), builds.resolve(c["sha"])}
            for c in cases}

    def on_built(sha, rec):
        with _lock:
            (ready if rec["ok"] else failed).add(sha)
            for c in list(pending):
                n = need[c["sha12"]]
                if n <= ready:
                    pending.remove(c)
                    q.put(c)

    bt = threading.Thread(target=lambda: (run_builds(plan, on_built), q.put(None)))
    bt.start()
    while True:
        c = q.get()
        if c is None:
            break
        check_case(c, rnd)
    bt.join()
    # cases with a failed build last: check() records INCONCLUSIVE(setup_error) for it
    for c in pending:
        check_case(c, rnd)


# ------------------------------------------------------------------ matrix sample
def matrix_cases(cases: list[dict]) -> list[dict]:
    """The first MATRIX_N cases in sha256(full sha hex) order whose commit message carries
    'Backpatch-through:' (decided from the message only, before any matrix run)."""
    order = sorted(cases, key=lambda c: hashlib.sha256(c["sha"].encode()).hexdigest())
    out = []
    for c in order:
        if "Backpatch-through:" in git("log", "-1", "--format=%B", c["sha"]):
            out.append(c)
        if len(out) == MATRIX_N:
            break
    return out


def _trailers(body: str, key: str) -> list[str]:
    return sorted(ln.split(":", 1)[1].strip() for ln in body.splitlines()
                  if ln.lower().startswith(key.lower() + ":"))


def backpatch_on(c: dict, branch: str, ref: str | None = None) -> dict:
    """Does origin/<branch> (or ref, a pinned tip of it) contain the fix? F itself (ancestor),
    or a commit with the same subject and the same Reported-by trailers committed within 60
    days of F."""
    ref = ref or f"origin/{branch}"
    r = subprocess.run(["git", "-C", builds._origin(), "merge-base", "--is-ancestor", c["sha"],
                        ref], capture_output=True, timeout=60)
    if r.returncode == 0:
        return {"contains_fix": True, "commit": c["sha"], "how": "ancestor"}
    subj = git("log", "-1", "--format=%s", c["sha"]).strip()
    body = git("log", "-1", "--format=%B", c["sha"])
    rep = _trailers(body, "Reported-by")
    ct = int(git("log", "-1", "--format=%ct", c["sha"]).strip())
    raw = git("log", f"--since={ct - 60 * 86400}", f"--until={ct + 60 * 86400}",
              "--format=%H%x00%s%x00%B%x01", ref)
    for ent in raw.split("\x01"):
        parts = ent.strip("\n").split("\x00")
        if len(parts) < 3:
            continue
        h, s, b = parts[0].strip(), parts[1], parts[2]
        if s.strip() == subj and _trailers(b, "Reported-by") == rep:
            return {"contains_fix": True, "commit": h, "how": "subject+Reported-by"}
    return {"contains_fix": False, "commit": "", "how": "no matching commit"}


def matrix_pins(pinned: bool) -> dict:
    """branch -> the sha its matrix build uses: E1's tips when pinned (each must resolve to
    itself in the origin), else today's tip of the branch."""
    out = {}
    for b in MATRIX:
        if pinned:
            sha = builds.resolve(E1_MATRIX_TIPS[b])
            if sha != E1_MATRIX_TIPS[b]:
                raise SystemExit(f"E1 tip of {b} {E1_MATRIX_TIPS[b]} resolves to {sha}: abort")
        else:
            sha = builds.resolve(b)
        out[b] = sha
    return out


def cmd_matrix(cases: list[dict], pinned: bool = False) -> None:
    mc = matrix_cases(cases)
    log("matrix cases: " + ", ".join(c["sha12"] for c in mc)
        + (" (pinned to E1's tips)" if pinned else ""))
    contrib = set(DEFAULT_CONTRIB)
    for c in mc:
        contrib |= set(c["extensions"])
    pins = matrix_pins(pinned)
    plan = [{"sha": pins[b], "contrib": contrib, "why": [f"matrix:{b}"]} for b in MATRIX]
    run_builds(plan)
    # pinned: the gate labels each build with the sha it was given; pins.json maps it back
    branches = ",".join(pins[b] for b in MATRIX) if pinned else ",".join(MATRIX)
    for c in mc:
        d = os.path.join(RUNS, c["sha12"], "matrix")
        if pinned:
            os.makedirs(d, exist_ok=True)
            _write_json(os.path.join(d, MATRIX_PINS), pins)
        check_case(c, 0, branches=branches, sub="matrix")
        bp = {b: backpatch_on(c, b, pins[b] if pinned else None) for b in MATRIX}
        _write_json(os.path.join(d, "backpatch.json"), bp)


# ------------------------------------------------------------------ metrics
def wilson_exact(k: int, n: int, z: float = 1.959964) -> list:
    """Wilson score interval of k of n, unrounded (for printing with a single rounding)."""
    if n == 0:
        return [None, None]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [max(0.0, c - h), min(1.0, c + h)]


def wilson(k: int, n: int, z: float = 1.959964) -> list:
    """Wilson interval rounded to 4 places, as stored in results.json."""
    lo, hi = wilson_exact(k, n, z)
    return [None, None] if lo is None else [round(lo, 4), round(hi, 4)]


def wilson_p(p: float | None, n: float, z: float = 1.959964) -> list:
    """Wilson score interval for a proportion p observed over an effective sample size n
    (n may be fractional: a Kish effective n of a stratified estimate)."""
    if p is None or not n or n <= 0:
        return [None, None]
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(max(0.0, p * (1 - p) / n + z * z / (4 * n * n))) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def _ratio(k: int, n: int):
    return None if n == 0 else round(k / n, 4)


def _counts(rows: list[dict]) -> dict:
    tp = sum(r["F^"] == "REPRODUCED" for r in rows)
    fn = sum(r["F^"] == "NOT_REPRODUCED" for r in rows)
    fp = sum(r["F"] == "REPRODUCED" for r in rows)
    tn = sum(r["F"] == "NOT_REPRODUCED" for r in rows)
    return {"n": len(rows), "TP": tp, "FN": fn, "FP": fp, "TN": tn,
            "undecided_at_F^": len(rows) - tp - fn, "undecided_at_F": len(rows) - fp - tn}


def rates(rows: list[dict]) -> dict:
    """K1 rates over ALL cases and over decided cases (P7). Every case is a positive at F^ and
    a negative at F by construction, so an undecided verdict (INCONCLUSIVE, FLAKY, NOT RUN) at
    F^ is a miss in recall_all and, at F, a possible false positive in precision_all."""
    c = _counts(rows)
    n, tp, fn, fp, tn = c["n"], c["TP"], c["FN"], c["FP"], c["TN"]
    und_f = c["undecided_at_F"]
    return {**c,
            "recall_all": _ratio(tp, n), "recall_all_wilson95": wilson(tp, n),
            "recall_decided": _ratio(tp, tp + fn),
            "recall_decided_wilson95": wilson(tp, tp + fn),
            "precision_decided": _ratio(tp, tp + fp),
            "precision_decided_wilson95": wilson(tp, tp + fp),
            "precision_all": _ratio(tp, tp + fp + und_f),
            "precision_all_wilson95": wilson(tp, tp + fp + und_f),
            "specificity_all": _ratio(tn, n), "specificity_all_wilson95": wilson(tn, n),
            "specificity_decided": _ratio(tn, tn + fp),
            "specificity_decided_wilson95": wilson(tn, tn + fp)}


RATE_DEFS = {
    "recall_all": "TP / n (n = every case; undecided at F^ is a miss)",
    "recall_decided": "TP / (TP + FN)",
    "precision_decided": "TP / (TP + FP)",
    "precision_all": "TP / (TP + FP + undecided at F) (undecided at F counted as FP)",
    "specificity_all": "TN / n",
    "specificity_decided": "TN / (TN + FP)",
}

# (numerator, denominator) per row for the stratified estimates: y_i and x_i, estimate =
# sum_h W_h ybar_h / sum_h W_h xbar_h (a combined ratio estimator; x_i = 1 gives a mean).
_RATIO_DEFS = {
    "recall_all": (lambda r: r["F^"] == "REPRODUCED", lambda r: True),
    "recall_decided": (lambda r: r["F^"] == "REPRODUCED",
                       lambda r: r["F^"] in ("REPRODUCED", "NOT_REPRODUCED")),
    "precision_decided": (lambda r: r["F^"] == "REPRODUCED",
                          lambda r: (r["F^"] == "REPRODUCED") + (r["F"] == "REPRODUCED")),
    "specificity_all": (lambda r: r["F"] == "NOT_REPRODUCED", lambda r: True),
}


def stratified_ratio(rows: list[dict], strata: dict, y, x) -> dict:
    """Stratified combined ratio estimate R = sum W_h ybar_h / sum W_h xbar_h with W_h = N_h / N
    (N_h = eligible stratum size), linearised variance with the finite population correction
    v = sum W_h^2 (1 - n_h/N_h) s2_h(z) / n_h, z_i = (y_i - R x_i) / X, and a Wilson interval
    on the Kish effective n = R(1-R)/v (the plain n when v = 0)."""
    by: dict[str, list] = {}
    for r in rows:
        by.setdefault(r["stratum"], []).append(r)
    N = sum(strata.values())
    unsampled = sorted(h for h, nh in strata.items() if nh and h not in by)
    unknown = sorted(h for h in by if h not in strata)
    if not N or unknown:
        return {"estimate": None, "wilson95": [None, None], "n_eff": None,
                "unsampled_strata": unsampled, "unknown_strata": unknown}
    Y = X = 0.0
    for h, rs in by.items():
        W = strata[h] / N
        Y += W * sum(float(y(r)) for r in rs) / len(rs)
        X += W * sum(float(x(r)) for r in rs) / len(rs)
    if X == 0:
        return {"estimate": None, "wilson95": [None, None], "n_eff": None,
                "unsampled_strata": unsampled, "unknown_strata": unknown}
    R = Y / X
    v = 0.0
    used = 0
    for h, rs in by.items():
        W, nh, Nh = strata[h] / N, len(rs), strata[h]
        z = [(float(y(r)) - R * float(x(r))) / X for r in rs]
        used += sum(1 for r in rs if x(r))
        if nh > 1:
            m = sum(z) / nh
            s2 = sum((zi - m) ** 2 for zi in z) / (nh - 1)
            v += W * W * (1 - nh / Nh) * s2 / nh
    n_eff = (R * (1 - R) / v) if v > 0 and 0 < R < 1 else float(used)
    return {"estimate": round(R, 4), "wilson95": wilson_p(R, n_eff),
            "n_eff": round(n_eff, 1), "variance": round(v, 6),
            "unsampled_strata": unsampled, "unknown_strata": unknown}


def weighted_estimates(rows: list[dict], strata: dict) -> dict:
    """Stratum-weighted K1 rates (weights = eligible share of each stratum, selection.json
    eligible.strata), next to the raw ones: the sample takes about 3 cases per stratum whatever
    the stratum's size, so the raw rates describe the sample, not the eligible population."""
    return {k: stratified_ratio(rows, strata, y, x) for k, (y, x) in _RATIO_DEFS.items()}


HARNESS_REASONS = ("INCONCLUSIVE(not_run)", "INCONCLUSIVE(setup_error)")


def harness_inconclusive(rows: list[dict]) -> dict:
    """INCONCLUSIVE builds caused by the harness (not_run or setup_error), per reason, as build
    verdicts (two per case) and as cases."""
    per = {k: 0 for k in HARNESS_REASONS}
    cases = set()
    for r in rows:
        for lab in ("F^", "F"):
            if r[lab] in per:
                per[r[lab]] += 1
                cases.add(r["sha12"])
    return {"builds": sum(per.values()), "cases": len(cases), "by_reason": per}


def precision_scope(neg_dir: str | None = None) -> dict:
    """What K1 precision measures, plus the precision when every block is judged (the
    negatives run: the same RunResults judged by an oracle mutant that ignores the judged
    flag). NOT RUN when that run's files are absent."""
    d = neg_dir or NEG_RESULTS
    files = sorted(glob.glob(os.path.join(d, "*.json"))) if os.path.isdir(d) else []
    rows = []
    for p in files:
        try:
            with open(p) as f:
                doc = json.load(f)
        except (OSError, ValueError):
            continue
        m = doc.get("oracle_ignores_judged")
        cur = doc.get("current")
        if not isinstance(m, dict) or not isinstance(cur, dict):
            continue
        rows.append({"sha12": doc.get("case", os.path.basename(p)[:-5]),
                     "F^": m.get("F^", "NOT RUN"), "F": m.get("F", "NOT RUN"),
                     "current_F": cur.get("F", "NOT RUN")})
    out = {"precision_scope": PRECISION_SCOPE}
    if not rows:
        out["precision_all_blocks"] = {"status": "NOT RUN", "source": d}
        return out
    c = rates(rows)
    out["precision_all_blocks"] = {
        "status": "ran", "source": d, "cases": c["n"], "TP": c["TP"], "FP_at_F": c["FP"],
        "precision_decided": c["precision_decided"],
        "precision_decided_wilson95": c["precision_decided_wilson95"],
        "precision_all": c.get("precision_all"),
        "precision_all_wilson95": c.get("precision_all_wilson95"),
        "fp_cases": sorted(r["sha12"] for r in rows if r["F"] == "REPRODUCED"),
        "rule": "every block judged (oracle mutant oracle_ignores_judged), same RunResults"}
    return out


def _q(xs: list[float], q: float):
    if not xs:
        return None
    xs = sorted(xs)
    # nearest-rank percentile
    return xs[max(0, math.ceil(q * len(xs)) - 1)]


def _cell(v: str) -> str:
    if v in ("REPRODUCED", "NOT_REPRODUCED"):
        return v
    if v.startswith("FLAKY"):
        return "FLAKY"
    if v.startswith("INCONCLUSIVE"):
        return v
    return "NOT RUN"


def round_metrics(cases: list[dict], rnd: int, strata: dict | None = None) -> dict:
    rows = []
    for c in cases:
        d = os.path.join(round_dir(rnd), c["sha12"])
        row = {"sha12": c["sha12"], "stratum": c["row"]["stratum"], "F": "NOT RUN",
               "F^": "NOT RUN", "fixed_by": "NOT RUN", "rerun_same": None, "check": None,
               "rerun": None, "build_errors": [], "refused": ""}
        rp = os.path.join(d, "k1run.json")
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
                if b.get("build_error_class") == "claim_refused":
                    row["refused"] = b["build_error"][:300]
                elif b.get("build_error_class"):
                    row["build_errors"].append(f"{','.join(b['labels'])}: "
                                               f"{b['build_error_class']}")
                for r in b.get("reps") or []:
                    if r.get("reason") or r.get("status") != "ok":
                        row.setdefault("rep_notes", []).append(
                            f"{','.join(b['labels'])} rep{r['rep']}: {r['status']} "
                            f"{r.get('reason', '')} {r.get('detail', '')[:120]}")
            row["fixed_by"] = doc["claimed_vs_measured"].get("fixed_by", {}).get("status",
                                                                                  "NOT RUN")
            row["verdict_wall_s"] = doc.get("wall_s")
        rows.append(row)
    cols = {}
    for lab in ("F^", "F"):
        h: dict[str, int] = {}
        for r in rows:
            k = _cell(r[lab])
            h[k] = h.get(k, 0) + 1
        cols[lab] = dict(sorted(h.items()))
    rt = rates(rows)
    walls = [r["check"]["wall_s"] for r in rows if r["check"]]
    cpus = [r["check"]["cpu_user_s"] + r["check"]["cpu_sys_s"] for r in rows if r["check"]]
    rwalls = [r["rerun"]["wall_s"] for r in rows if r["rerun"]]
    rcpus = [r["rerun"]["cpu_user_s"] + r["rerun"]["cpu_sys_s"] for r in rows if r["rerun"]]
    stat = lambda xs: {"n": len(xs), "median": None if not xs else  # noqa: E731
                       round(statistics.median(xs), 2), "p90": _q(xs, 0.9)}
    out = {
        "round": rnd, "cases": len(rows),
        "sample": ("first pass" if rnd == 0 else
                   "in-sample: harness fixes were chosen on these same cases"),
        "checked": sum(1 for r in rows if r["check"]),
        **{k: v for k, v in rt.items() if k != "n"}, "columns": cols,
        "harness_inconclusive": harness_inconclusive(rows),
        "weighted": weighted_estimates(rows, strata) if strata else None,
        "fixed_by": dict(sorted({s: sum(r["fixed_by"] == s for r in rows)
                                 for s in {r["fixed_by"] for r in rows}}.items())),
        "rerun_same": sum(1 for r in rows if r["rerun_same"] is True),
        "rerun_different": sum(1 for r in rows if r["rerun_same"] is False),
        "rerun_not_run": sum(1 for r in rows if r["rerun_same"] is None),
        "refused_at_run": sum(1 for r in rows if r["refused"]),
        "check_wall_s": stat(walls), "check_cpu_s": stat(cpus),
        "rerun_wall_s": stat(rwalls), "rerun_cpu_s": stat(rcpus),
        "rows": rows,
    }
    return out


NOT_EXPRESSIBLE = ("non_utf8_test_file", "needs_test_module", "disallowed_meta_command",
                   "runner_guard_rejects", "expected_unalignable",
                   "ambiguous_expected_alternative", "no_added_statement")


def build_summary() -> dict:
    recs = []
    if os.path.exists(BUILD_LOG):
        with open(BUILD_LOG) as f:
            recs = [json.loads(ln) for ln in f if ln.strip()]
    fresh = [r for r in recs if r["ok"] and not r.get("cached")]
    fails = [r for r in recs if not r["ok"]]
    last: dict[str, dict] = {}
    for r in recs:
        last[r["sha"]] = r
    ws = [r["wall_s"] for r in fresh]
    return {"calls": len(recs), "built": len(fresh),
            "cached": sum(1 for r in recs if r["ok"] and r.get("cached")),
            "failed_calls": len(fails),
            "shas_failing_at_last_call": sorted(s for s, r in last.items() if not r["ok"]),
            "failures": [{k: r.get(k) for k in ("sha", "why", "error_class", "stage",
                                                "reason", "wall_s")} for r in fails],
            "fresh_build_wall_s": {"n": len(ws), "sum": round(sum(ws), 1),
                                   "median": round(statistics.median(ws), 1) if ws else None,
                                   "p90": _q(ws, 0.9), "max": max(ws) if ws else None}}


def run_verdicts() -> list[str]:
    """Every verdict.json under RUNS (checks, reruns, matrix), for the flag header."""
    return sorted(glob.glob(os.path.join(RUNS, "**", "verdict.json"), recursive=True))


def rounds_present() -> list[int]:
    return [0] + sorted(int(os.path.basename(p)[5:]) for p in
                        glob.glob(os.path.join(RUNS, "round[0-9]*")))


def _load_json(path: str):
    with open(path) as f:
        return json.load(f)


def matrix_summary(cases: list[dict]) -> list:
    """Matrix cells with partial truth. A cell is 'ok' only when the same case REPRODUCED at
    F^ in the headline round (the reproducer is known to fire); a case that never fired there
    gives 'uninformative' cells, since an inert reproducer is NOT_REPRODUCED everywhere."""
    head = round_metrics(cases, rounds_present()[-1])
    fired = {r["sha12"] for r in head["rows"] if r["F^"] == "REPRODUCED"}
    out = []
    for c in cases:
        d = os.path.join(RUNS, c["sha12"], "matrix")
        if not os.path.isdir(d):
            continue
        ent = {"sha12": c["sha12"], "branches": [], "rerun_same": None,
               "fired_at_F^": c["sha12"] in fired}
        vj, bpj = os.path.join(d, "verdict.json"), os.path.join(d, "backpatch.json")
        doc = _load_json(vj) if os.path.exists(vj) else None
        bp = _load_json(bpj) if os.path.exists(bpj) else {}
        rp = os.path.join(d, "k1run.json")
        if os.path.exists(rp):
            ent["rerun_same"] = (_load_json(rp).get("rerun") or {}).get("same")
        pp = os.path.join(d, MATRIX_PINS)
        pins = _load_json(pp) if os.path.exists(pp) else {}
        if pins:
            ent["pinned"] = pins
        for b in MATRIX:
            v = "NOT RUN"
            sha = ""
            lab = pins.get(b, b)
            if doc:
                for e in doc["builds"]:
                    if lab in e["labels"]:
                        v, sha = e["verdict"], e["sha"]
            info = bp.get(b, {})
            if not info:
                truth = "NOT RUN"
            elif not info["contains_fix"]:
                truth = "no truth"
            elif v in ("NOT_REPRODUCED", "INCONCLUSIVE(setup_error)") and \
                    c["sha12"] not in fired:
                truth = "uninformative"
            elif v == "NOT_REPRODUCED":
                truth = "ok"
            elif v == "INCONCLUSIVE(setup_error)":
                truth = "ok if the test cannot run there (see reps)"
            elif v == "NOT RUN":
                truth = "NOT RUN"
            elif v == "REPRODUCED" or v.startswith("FLAKY"):
                truth = "VIOLATION"
            else:
                truth = "undecided"
            ent["branches"].append({"branch": b, "sha": sha, "verdict": v,
                                    "contains_fix": info.get("contains_fix"),
                                    "fix_commit": info.get("commit", ""),
                                    "how": info.get("how", ""), "truth": truth})
        out.append(ent)
    return out


def cmd_report(cases: list[dict]) -> None:
    with open(SELECTION) as f:
        sel = json.load(f)
    rounds = rounds_present()
    strata = sel.get("eligible", {}).get("strata") or {}
    metrics = [round_metrics(cases, r, strata) for r in rounds]
    head = metrics[-1]
    res = {"selection_sha256": sha256_file(SELECTION), "cases": len(cases),
           "registered_rows": len(cases) + len(NOT_RUNNABLE),
           "not_runnable": list(NOT_RUNNABLE),
           "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "exclusions": sel["exclusions"]["counts"],
           "not_expressible_static": {k: v for k, v in sel["exclusions"]["counts"].items()
                                      if k in NOT_EXPRESSIBLE},
           "not_expressible_cases": [{"sha": e["sha"][:12], "reason": e["reason"],
                                      "detail": e["detail"]}
                                     for e in sel["exclusions"]["cases"]
                                     if e["reason"] in NOT_EXPRESSIBLE],
           "builds": build_summary(),
           "universe_count": sel.get("universe", {}).get("count"),
           "eligible_strata": strata,
           "rate_definitions": RATE_DEFS,
           "headline": {"round": head["round"], "sample": head["sample"],
                        **{k: head[k] for k in RATE_DEFS},
                        **{k + "_wilson95": head[k + "_wilson95"] for k in RATE_DEFS},
                        "weighted": head["weighted"]},
           **precision_scope(NEG_DIR),
           "calib_unsourced_ok": UNSOURCED_OK,
           "verdict_flag_counts": registry.verdict_flag_counts(run_verdicts()),
           "rounds": metrics,
           "matrix": matrix_summary(cases)}
    os.makedirs(RESULTS_DIR, exist_ok=True)
    refuse_sealed(os.path.join(RESULTS_DIR, "results.json"))
    refuse_sealed(os.path.join(RESULTS_DIR, "report.md"))
    _write_json(os.path.join(RESULTS_DIR, "results.json"), res)
    md = render(res)
    rp = os.path.join(RESULTS_DIR, "report.md")
    fixes = ""
    if os.path.exists(rp):
        with open(rp) as f:
            old = f.read()
        if FIX_BEGIN in old and FIX_END in old:
            fixes = old.split(FIX_BEGIN, 1)[1].split(FIX_END, 1)[0]
    md = md.replace(FIX_BEGIN + FIX_END, FIX_BEGIN + (fixes or "\nNone.\n") + FIX_END)
    with open(rp, "w") as f:
        f.write(md)
    log(f"wrote {rp} and results.json")


def _abbr(v: str) -> str:
    return (v.replace("NOT_REPRODUCED", "NR").replace("REPRODUCED", "R")
            .replace("INCONCLUSIVE", "I"))


def _fmt(x) -> str:
    return "-" if x is None else str(x)


def render(res: dict) -> str:
    L = ["# K1 calibration report", "",
         f"Selection sha256 `{res['selection_sha256']}` (the last line of registrations.log), "
         f"{res['cases']} cases. Generated {res['generated_utc']} by `calib/k1_run.py report` "
         "from `calib/k1/runs/`; every number below is recomputed from those files.", "",
         registry.unsourced_flag_header(res.get("calib_unsourced_ok"),
                                        res.get("verdict_flag_counts")), "",
         "## Definitions", "",
         "- Truth per case: the bug is present at F^ (`fixed_by^`, the fix's first parent) and "
         "absent at F (`fixed_by`, the fix commit).",
         "- Per build label, from the per-build verdict of `pg_claim_gate check --branches "
         "fixed_by,fixed_by^ --reps 3`:",
         "  TP = REPRODUCED at F^; FN = NOT_REPRODUCED at F^; FP = REPRODUCED at F; "
         "TN = NOT_REPRODUCED at F.",
         "- FLAKY(k/n) and INCONCLUSIVE(reason) are their own columns: they are never TP, TN, "
         "FP or FN, and never counted as correct. A case that did not run is NOT RUN.",
         "- Every rate is given over ALL cases and over decided cases: "
         + "; ".join(f"{k} = {v}" for k, v in res.get("rate_definitions", RATE_DEFS).items())
         + ". 95% Wilson score intervals (z = 1.959964) on those raw counts.",
         "- Stratum-weighted: the same rates with each stratum weighted by its eligible size "
         "(selection.json eligible.strata), a combined ratio estimator with linearised "
         "variance and finite population correction, Wilson interval on the Kish effective n. "
         "The sample takes about 3 cases per stratum, so the raw rates describe the sample.",
         "- Precision scope: " + res.get("precision_scope", PRECISION_SCOPE) + ".",
         "- Matrix 'ok' needs the same case REPRODUCED at F^ in the headline round; a case "
         "that never fired there gives 'uninformative' cells.",
         "- fixed_by CONFIRMED = REPRODUCED at F^ and NOT_REPRODUCED at F (contract 3.2).",
         "- rerun SAME = `pg_claim_gate rerun verdict.json` exits 0 and prints `SAME verdict`.",
         "- Wall time per verdict = wall clock of the `check` process (builds were prebuilt, so "
         "it is runs plus cached-install lookups). CPU = user + sys rusage of the `check` "
         "process tree as reaped by wait4 (processes killed with the sandbox PID namespace "
         "may be missing: a lower bound). Medians are statistics.median "
         "(interpolated for even n); p90 is nearest-rank.",
         "- NOT_EXPRESSIBLE (static) = selection.json exclusions whose first reason is one of "
         + ", ".join(f"`{x}`" for x in NOT_EXPRESSIBLE) + " (the claim could not be written "
         "as a regress-mode claim); the other exclusions are out of scope for E1.", ""]
    L += ["## Exclusions (static, from selection.json)", "", "| reason | count |", "|---|---|"]
    for k, v in res["exclusions"].items():
        L.append(f"| {k}{' (NOT_EXPRESSIBLE)' if k in NOT_EXPRESSIBLE else ''} | {v} |")
    L += ["", "NOT_EXPRESSIBLE cases: " + "; ".join(
        f"{e['sha']} {e['detail']}" for e in res["not_expressible_cases"]) + ".", ""]
    b = res["builds"]
    fb = b["fresh_build_wall_s"]
    L += ["## Builds", "",
          f"ensure_install calls {b['calls']}: built {b['built']}, cached {b['cached']}, "
          f"failed calls {b['failed_calls']}; shas failing at their last call: "
          f"{len(b['shas_failing_at_last_call'])} {b['shas_failing_at_last_call']}.",
          f"Fresh build wall: n={fb['n']} sum={fb['sum']} s median={_fmt(fb['median'])} s "
          f"p90={_fmt(fb['p90'])} s max={_fmt(fb['max'])} s.", ""]
    for f_ in b["failures"]:
        L.append(f"- {f_['sha'][:12]} ({f_['why'][:80]}): {f_['error_class']} "
                 f"{_fmt(f_.get('stage'))} {_fmt(f_.get('reason'))[:200]}")
    for m in res["rounds"]:
        L += [f"## Round {m['round']}{' (first pass)' if m['round'] == 0 else ''}", "",
              f"Cases {m['cases']}, checked {m['checked']}.", "",
              "| per-build verdict | F^ | F |", "|---|---|---|"]
        keys = sorted(set(m['columns']['F^']) | set(m['columns']['F']))
        for k in keys:
            L.append(f"| {k} | {m['columns']['F^'].get(k, 0)} | {m['columns']['F'].get(k, 0)} |")
        n = m["cases"]
        hi = m.get("harness_inconclusive") or harness_inconclusive(m["rows"])
        L += ["", f"Sample: {m.get('sample', '-')}.",
              f"TP {m['TP']}, FN {m['FN']}, FP {m['FP']}, TN {m['TN']}; undecided at F^ "
              f"{m.get('undecided_at_F^', n - m['TP'] - m['FN'])}, at F "
              f"{m.get('undecided_at_F', n - m['FP'] - m['TN'])}.",
              f"recall over all cases {_fmt(m['recall_all'])} ({m['TP']}/{n}, Wilson 95% "
              f"{m['recall_all_wilson95']}); over decided {_fmt(m['recall_decided'])} "
              f"({m['TP']}/{m['TP'] + m['FN']}, Wilson 95% {m['recall_decided_wilson95']}).",
              f"precision over decided {_fmt(m['precision_decided'])} "
              f"({m['TP']}/{m['TP'] + m['FP']}, Wilson 95% {m['precision_decided_wilson95']}); "
              f"with undecided at F counted as FP {_fmt(m['precision_all'])} "
              f"(Wilson 95% {m['precision_all_wilson95']}). Precision scope: "
              + res.get("precision_scope", PRECISION_SCOPE) + ".",
              f"Harness INCONCLUSIVE (not_run + setup_error): {hi['builds']} builds in "
              f"{hi['cases']} cases {hi['by_reason']}."]
        for k, w in (m.get("weighted") or {}).items():
            L.append(f"- weighted {k}: {_fmt(w['estimate'])} (Wilson 95% {w['wilson95']}, "
                     f"Kish n_eff {_fmt(w['n_eff'])})")
        L += [
              f"fixed_by: {m['fixed_by']}.",
              f"rerun: SAME {m['rerun_same']}, DIFFERENT {m['rerun_different']}, NOT RUN "
              f"{m['rerun_not_run']}. Refused at run time (claim_refused): "
              f"{m['refused_at_run']}.",
              f"check wall s {m['check_wall_s']}; check CPU s {m['check_cpu_s']}; rerun wall s "
              f"{m['rerun_wall_s']}; rerun CPU s {m['rerun_cpu_s']}.", "",
              "Abbreviations: R = REPRODUCED, NR = NOT_REPRODUCED, I(x) = INCONCLUSIVE(x).", "",
              "Per-rep details (status, reason, detail) are in results.json `rows[].rep_notes`.",
              "", "| case | stratum | F^ | F | fixed_by | rerun same | wall s |",
              "|---|---|---|---|---|---|---|"]
        for r in m["rows"]:
            L.append(f"| {r['sha12']} | {r['stratum']} | {_abbr(r['F^'])} | {_abbr(r['F'])} | "
                     f"{r['fixed_by']} | {_fmt(r['rerun_same'])} | "
                     f"{_fmt((r['check'] or {}).get('wall_s'))} |")
        L.append("")
    pa = res.get("precision_all_blocks")
    if pa:
        L += ["## Precision with every block judged", ""]
        if pa.get("status") != "ran":
            L += ["NOT RUN (no negatives run files in the source directory).", ""]
        else:
            L += [f"From the negatives run ({pa['rule']}): {pa['FP_at_F']} false positives at F "
                  f"of {pa['cases']} cases; precision over decided "
                  f"{_fmt(pa['precision_decided'])} (Wilson 95% "
                  f"{pa['precision_decided_wilson95']}; scope: every block of F judged, not "
                  "only the added statements). K1 precision therefore depends on "
                  "judging only the fix's added statements against the fix's own expected file.",
                  ""]
    L += ["## Harness fixes", "", FIX_BEGIN + FIX_END, ""]
    L += ["## Matrix sample", "",
          f"The first {MATRIX_N} cases in sha256(full sha hex) order whose commit message "
          "carries `Backpatch-through:`, on master and REL_19_STABLE..REL_14_STABLE tips, "
          "3 reps. Partial truth: a branch that contains the fix (F is an ancestor, or a "
          "commit with F's subject and Reported-by trailers within 60 days of F) must be "
          "NOT_REPRODUCED, or INCONCLUSIVE(setup_error) when the test cannot run there. "
          "truth: ok = that, for a case that REPRODUCED at F^ in the headline round; "
          "uninformative = the same for a case that never fired at F^; "
          "VIOLATION = REPRODUCED or FLAKY on a branch with the fix; "
          "undecided = any other INCONCLUSIVE on a branch with the fix; no truth = the fix is "
          "not on the branch (nothing is known there).", ""]
    if not res["matrix"]:
        L.append("NOT RUN.")
    else:
        tally: dict[str, int] = {}
        for e in res["matrix"]:
            for x in e["branches"]:
                tally[x["truth"]] = tally.get(x["truth"], 0) + 1
        L += ["Totals over the " + str(sum(tally.values())) + " (case, branch) cells: "
              + "; ".join(f"{k}: {v}" for k, v in sorted(tally.items())) + ".", ""]
    for e in res["matrix"]:
        L += [f"### {e['sha12']} (rerun SAME: {_fmt(e['rerun_same'])})", "",
              "| branch | sha | verdict | contains fix | fix commit | truth |",
              "|---|---|---|---|---|---|"]
        for x in e["branches"]:
            how = {"ancestor": "F itself", "subject+Reported-by": "backpatch"}.get(x["how"], "-")
            L.append(f"| {x['branch']} | {x['sha'][:12]} | {_abbr(x['verdict'])} | "
                     f"{_fmt(x['contains_fix'])} | {x['fix_commit'][:12]} {how} | "
                     f"{x['truth']} |")
        L.append("")
    return "\n".join(_wrap(ln) for ln in L) + "\n"


def _wrap(line: str, width: int = 100) -> str:
    """Prose lines folded to the line limit; table rows and headings stay whole."""
    if len(line) <= width or line.startswith(("|", "#", "<!--")):
        return line
    ind = "  " if line.startswith(("- ", "  ")) else ""
    return textwrap.fill(line, width, subsequent_indent=ind, break_long_words=False,
                         break_on_hyphens=False)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="k1_run.py")
    p.add_argument("cmd", choices=("verify", "build", "run", "all", "matrix", "report"))
    p.add_argument("--round", type=int, default=0)
    p.add_argument("--pinned-e1", action="store_true",
                   help="matrix: build E1's 7 tips (E1_MATRIX_TIPS), not today's (round r27b)")
    p.add_argument("--only", help="comma list of sha12 (debugging; never for the report)")
    p.add_argument("--dir", help="a calibration set directory (e.g. calib/k1e2): its "
                                 "selection.json, registrations.log, cases/ and runs/")
    p.add_argument("--runs-dir", help="runs, build log and results under this directory "
                                      "(a recalibration; never the sealed E1 runs)")
    p.add_argument("--results-dir", help="results.json and report.md here")
    p.add_argument("--negatives-dir", help="k1_oracle negatives results (precision with every "
                                           "block judged)")
    p.add_argument("--overwrite-sealed", action="store_true",
                   help="allow overwriting results sealed in e1/verificado.sha256")
    p.add_argument(registry.UNSOURCED_FLAG, dest="unsourced_ok", action="store_true",
                   help="run cases whose provenance a calibration set refuses (absent or "
                        "partial); recorded in every verdict.json and in the report header")
    a = p.parse_args(argv)
    configure(a.runs_dir, a.results_dir, a.dir)
    global NEG_DIR, ALLOW_SEALED, UNSOURCED_OK
    NEG_DIR = a.negatives_dir
    ALLOW_SEALED = a.overwrite_sealed
    UNSOURCED_OK = a.unsourced_ok
    cases = load_cases()
    sub = cases
    if a.only:
        sub = [c for c in cases if c["sha12"] in a.only.split(",")]
    if a.cmd == "verify":
        return 0
    if a.cmd == "build":
        run_builds(build_plan(sub))
    elif a.cmd == "run":
        cmd_all(sub, a.round, build=False)
    elif a.cmd == "all":
        cmd_all(sub, a.round)
    elif a.cmd == "matrix":
        cmd_matrix(cases, pinned=a.pinned_e1)
    elif a.cmd == "report":
        cmd_report(cases)
    return 0


if __name__ == "__main__":
    sys.exit(main())
