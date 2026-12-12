#!/usr/bin/env python3
# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""E2 campaign driver (design-e2 9.2-9.7) over pg_claim_gate.sched.

  e2_run.py start  --dir calib/<campaign> [--trusted-regress] [--serial] [--cached-only]
                   [--calib-unsourced-ok]
  e2_run.py resume --dir calib/<campaign> [--trusted-regress] [--serial] [--cached-only]
                   [--calib-unsourced-ok]
  e2_run.py status --dir calib/<campaign>

<dir>/campaign.json (schema pg_claim_gate/campaign/v1) lists the jobs; <dir>/runs/ holds
journal.jsonl, checks/ (one verdict entry per check) and results.json. start refuses a journal
that already has records; resume replays it into fresh jobs (idempotent) and continues. The
resume command is printed at start. --trusted-regress comes from the command line only and must
equal the journal's earlier runs. --cached-only never builds: a sha whose install is not cached
gives build_infra (the pilot on cached installs). Like every calibration runner (E1.1 round 5,
D4-K3) a campaign refuses claims whose provenance is absent or partial unless
--calib-unsourced-ok is given; the flag is then passed to every check (options). The trusted
build workers are builds.pool_trees("master") (tree B only once its gate is open), and each
build goes to the tree the scheduler chose (builds.acquire_sha tree=). SIGTERM stops cleanly
(running work finishes and is journaled); stop a campaign by its PID (runs/e2_run.pid), never
by pattern.

Exit codes: 0 all jobs finished, 3 stopped (SIGTERM or the cost rule), 2 refused input.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import signal
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

if HERE not in sys.path:
    sys.path.insert(0, HERE)

from pg_claim_gate import bisect, sched  # noqa: E402
import registry  # noqa: E402  (provenance refusal shared by every calibration runner)

CAMPAIGN_SCHEMA = "pg_claim_gate/campaign/v1"
_JOB_TYPES = ("bisect", "twopoint", "matrix")
_HEX40 = set("0123456789abcdef")


def _sha40(v, what: str) -> str:
    if not isinstance(v, str) or len(v) != 40 or set(v) - _HEX40:
        raise ValueError(f"{what}: a full 40-hex sha is required")
    return v


def campaign_paths(d: str) -> dict:
    d = os.path.abspath(d)
    runs = os.path.join(d, "runs")
    return {"dir": d, "campaign": os.path.join(d, "campaign.json"), "runs": runs,
            "journal": os.path.join(runs, "journal.jsonl"),
            "checks": os.path.join(runs, "checks"),
            "results": os.path.join(runs, "results.json"),
            "pid": os.path.join(runs, "e2_run.pid")}


def resume_command(d: str, trusted_regress: bool, unsourced_ok: bool = False) -> str:
    return (f"python3 -I -B {os.path.join(HERE, 'e2_run.py')} resume --dir {os.path.abspath(d)}"
            + (" --trusted-regress" if trusted_regress else "")
            + (f" {registry.UNSOURCED_FLAG}" if unsourced_ok else ""))


def load_campaign(path: str) -> tuple[dict, str, dict]:
    """(campaign, campaign_sha256, claims by claim_sha256). Every claim file is read and its
    bytes must match the claim_sha256 the campaign pins."""
    with open(path, "rb") as f:
        raw = f.read()
    camp = json.loads(raw)
    if not isinstance(camp, dict) or camp.get("schema") != CAMPAIGN_SCHEMA:
        raise ValueError(f"{path}: schema must be {CAMPAIGN_SCHEMA}")
    jobs = camp.get("jobs")
    if not isinstance(jobs, list) or not jobs:
        raise ValueError(f"{path}: jobs must be a non-empty list")
    base = os.path.dirname(os.path.abspath(path))
    claims = {}
    for j in jobs:
        if not isinstance(j, dict) or j.get("type") not in _JOB_TYPES:
            raise ValueError(f"{path}: job type must be one of {_JOB_TYPES}")
        cp = os.path.normpath(os.path.join(base, str(j.get("claim") or "")))
        with open(cp, "rb") as f:
            cb = f.read()
        digest = hashlib.sha256(cb).hexdigest()
        if digest != j.get("claim_sha256"):
            raise ValueError(f"job {j.get('id')!r}: claim {cp} sha256 {digest[:12]} != pinned "
                             f"{str(j.get('claim_sha256'))[:12]}")
        claims[digest] = json.loads(cb)
    if any(j["type"] == "bisect" and j.get("direction") == "inverse" for j in jobs):
        cm = camp.get("cost_model")
        if not isinstance(cm, dict) or not all(isinstance(cm.get(k), (int, float))
                                               and cm.get(k) > 0 for k in
                                               ("builds_per_case", "wall_s_per_case")):
            raise ValueError("an inverse-bisect campaign needs the registered cost_model "
                             "{builds_per_case, wall_s_per_case} (design 9.7)")
    return camp, hashlib.sha256(raw).hexdigest(), claims


def build_jobs(camp: dict, claims: dict, *, trusted_regress: bool, grid=None,
               subject_of=None) -> list:
    from pg_claim_gate import verify
    flavor = str(camp.get("flavor") or "cassert")
    # round r30b: a campaign runs under the bisect rule it was registered with. Without
    # bisect_schema (E1, E2) that is bisect/v1 (FOUND at a feature boundary); E3 declares v2.
    schema = camp.get("bisect_schema", bisect.BISECT_SCHEMA_V1)
    if schema not in bisect.ACCEPTED_BISECT_SCHEMAS:
        raise ValueError(f"campaign bisect_schema {str(schema)[:60]!r} is not known")
    present_since = schema == bisect.BISECT_SCHEMA
    out = []
    for j in camp["jobs"]:
        jid, csha = str(j.get("id") or ""), j["claim_sha256"]
        reps = int(j.get("reps", 3))
        if j["type"] == "bisect":
            if grid is None:
                raise ValueError("a bisect job needs the campaign grid")
            lo = grid.idx(_sha40(j.get("lo"), f"job {jid} lo"))
            hi = grid.idx(_sha40(j.get("hi"), f"job {jid} hi"))
            spec = bisect.BisectSpec(direction=j.get("direction"), lo=lo, hi=hi,
                                     cap=int(j.get("cap", bisect.CAP_DEFAULT)),
                                     bound_moves=int(j.get("bound_moves", 2)), reps=reps,
                                     lo_back=int(j.get("lo_back", 0)))
            out.append(bisect.BisectJob(spec, grid, claim_sha256=csha,
                                        steering=verify.steering_flags(claims[csha]),
                                        trusted_regress=bisect.steering_trusted(
                                            claims[csha], trusted_regress), flavor=flavor,
                                        subject_of=subject_of, id=jid,
                                        present_since=present_since))
        elif j["type"] == "twopoint":
            out.append(sched.TwoPointJob(jid, bug_at=_sha40(j.get("bug_at"), "bug_at"),
                                         clean_at=_sha40(j.get("clean_at"), "clean_at"),
                                         claim_sha256=csha, flavor=flavor, reps=reps,
                                         grid=grid))
        else:
            out.append(sched.MatrixJob(jid, [_sha40(s, "shas") for s in j.get("shas") or []],
                                       claim_sha256=csha, flavor=flavor, reps=reps,
                                       grid=grid))
    return out


class RealExecutor:
    """build: builds.acquire_sha, held until release (L1). check: verify.measure on that one
    install (L2), with the scheduler's hold standing in for measure's own."""

    def __init__(self, claims: dict, *, contrib, regress_assets: bool, timeout_s: float,
                 trusted_regress: bool, cached_only: bool = False, log=None,
                 calib_unsourced_ok: bool = False):
        from pg_claim_gate import builds, verify
        self.builds, self.verify = builds, verify
        self.claims, self.contrib = claims, tuple(contrib)
        self.regress_assets, self.timeout_s = regress_assets, timeout_s
        self.trusted_regress, self.cached_only = trusted_regress, cached_only
        self.log = log or (lambda s: None)
        self.default_tree = builds.TREE_POOL["master"][0]
        self.calib_unsourced_ok = bool(calib_unsourced_ok)
        if cached_only:
            # hard guarantee for the pilot: acquire_sha re-checks the hit under its lock and
            # would build on a miss; in this mode a miss raises instead (whole-process mode)
            def _no_build(sha, *a, **k):
                raise builds.BuildInfraError("acquire", "", "", sha,
                                             "not cached and --cached-only")
            builds._miss = _no_build

    def precheck(self, need):
        claim = self.claims[need.claim_sha256]
        if not self.verify._precheck(claim, self.trusted_regress):
            return None
        return self._measure(need, claim, None)            # claim_refused entry, no build

    def _cached_hit(self, sha: str, flavor: str) -> bool:
        b = self.builds
        sha, contrib, flags, rule, digest, key, inst = b._plan(sha, flavor, self.contrib, ())
        return b._hit(b._load_meta(inst), sha, digest, contrib, self.regress_assets)

    def build(self, need, tree):
        b = self.builds
        if need.kind != "trusted":
            return sched.BuildOutcome(ok=False, error=ValueError("no untrusted executor"),
                                      error_class="build_infra")
        if tree not in b.pool_trees("master"):
            # a tree the pool does not offer now (tree B while its gate is closed): the
            # machine's configuration, never the sha's failure
            return sched.BuildOutcome(ok=False, error=ValueError(
                f"tree {tree} is not offered (builds.pool_trees)"), error_class="build_infra")
        if self.cached_only and not self._cached_hit(need.sha, need.flavor):
            return sched.BuildOutcome(ok=False, error=b.BuildInfraError(
                "acquire", "", "", need.sha, "not cached and --cached-only"),
                error_class="build_infra")
        cm = b.acquire_sha(need.sha, flavor=need.flavor, contrib=self.contrib,
                           regress_assets=self.regress_assets, timeout_s=self.timeout_s,
                           tree=tree)
        try:
            inst = cm.__enter__()
        except b.BuildError as e:
            return sched.BuildOutcome(ok=False, error=e, error_class="build_failed")
        except b.BuildTimeout as e:
            return sched.BuildOutcome(ok=False, error=e, error_class="build_timeout")
        except b.BuildInfraError as e:
            return sched.BuildOutcome(ok=False, error=e, error_class="build_infra")
        except ValueError as e:
            return sched.BuildOutcome(ok=False, error=e, error_class="bad_ref")
        return sched.BuildOutcome(ok=True, install=inst, handle=cm,
                                  cached=bool(getattr(inst, "cached", False)))

    def release(self, outcome):
        if outcome.handle is not None:
            outcome.handle.__exit__(None, None, None)

    def _measure(self, need, claim, outcome):
        v = self.verify

        def ensure(sha, flavor=None):
            if outcome is None:
                raise AssertionError("ensure called for a refused claim")
            if outcome.ok:
                return outcome.install
            raise outcome.error
        opts = v.Options(reps=need.reps, flavor=need.flavor, build_timeout_s=self.timeout_s,
                         build_slots=1, log=self.log, trusted_regress=self.trusted_regress,
                         calib_unsourced_ok=self.calib_unsourced_ok)
        target = v.Target(labels=["probe"], refs=[need.sha], sha=need.sha)
        m = v.measure(claim, opts, ensure=ensure, hold=lambda inst: contextlib.nullcontext(),
                      targets=[target])
        e = dict(m.builds[0])
        err = outcome.error if outcome is not None else None
        e["cached_negative"] = bool(getattr(err, "cached", False))
        return e

    def check(self, need, outcome):
        return self._measure(need, self.claims[need.claim_sha256], outcome)


def run_campaign(d: str, *, resume: bool, trusted_regress: bool, serial: bool = False,
                 executor=None, grid=None, gate=None, out=print, cached_only: bool = False,
                 install_signals: bool = True, calib_unsourced_ok: bool = False) -> int:
    p = campaign_paths(d)
    camp, csha, claims = load_campaign(p["campaign"])
    try:
        waived = registry.refuse_unsourced(
            [(f"claim {c[:12]}", claims[c]) for c in sorted(claims)],
            bool(calib_unsourced_ok), "campaign claims")
    except SystemExit as e:
        out(f"refused: {e}")
        return 2
    if waived:
        out(f"{registry.UNSOURCED_FLAG}: {len(waived)} campaign claims whose provenance a "
            "calibration set refuses run anyway (passed to every check)")
    if grid is None and any(j["type"] == "bisect" for j in camp["jobs"]):
        from pg_claim_gate import grid as gridmod
        g = camp.get("grid") or {}
        grid = gridmod.load_grid(_sha40(g.get("root"), "grid.root"),
                                 _sha40(g.get("tip"), "grid.tip"))
        if g.get("sha256") and grid.sha256 != g["sha256"]:
            raise ValueError(f"grid sha256 {grid.sha256[:12]} != campaign {g['sha256'][:12]}")
    jobs = build_jobs(camp, claims, trusted_regress=trusted_regress, grid=grid)
    cm = camp.get("cost_model")
    model = sched.CostModel(float(cm["builds_per_case"]), float(cm["wall_s_per_case"])) \
        if isinstance(cm, dict) else None
    journal = sched.Journal(p["journal"]).open()
    try:
        if resume and not journal.records:
            out("resume: the journal is empty; use start")
            return 2
        if not resume and journal.records:
            out(f"start: {p['journal']} already has {len(journal.records)} records; use resume")
            return 2
        if journal.torn_bytes:
            out(f"journal: cut a torn last line ({journal.torn_bytes} bytes)")
        if executor is None:
            from pg_claim_gate import verify
            bc = camp.get("build") or {}
            # one build serves every claim of the campaign: the union of their contrib needs
            contrib = set(bc.get("contrib") or ("amcheck", "pg_visibility"))
            for c in claims.values():
                contrib |= set(verify.contrib_for(c))
            executor = RealExecutor(claims, contrib=sorted(contrib),
                                    regress_assets=bool(bc.get("regress_assets", True)),
                                    timeout_s=float(bc.get("timeout_s", 880)),
                                    trusted_regress=trusted_regress, cached_only=cached_only,
                                    log=lambda s: out("  " + s),
                                    calib_unsourced_ok=calib_unsourced_ok)
        from pg_claim_gate import builds
        trees = builds.pool_trees("master")        # one trusted build worker per offered tree
        heads = {}
        if grid is not None:
            for t in trees:
                try:
                    heads[t] = grid.idx(builds._tree_head(t) or "")
                except (KeyError, ValueError):
                    heads[t] = None
        s = sched.Scheduler(jobs, executor, journal, campaign_sha256=csha,
                            trees=tuple(trees), heads=heads,
                            check_workers=int(camp.get("check_workers", sched.CHECK_WORKERS)),
                            gate=gate, cost_model=model, verdict_dir=p["checks"],
                            trusted_regress=trusted_regress, log=out)
        try:
            r = s.replay()
        except sched.CampaignStopped as e:
            out(f"refused: {e}")
            return 3
        out(f"pid {os.getpid()}; replayed {r['obs']} observations, {r['finished']} of "
            f"{len(jobs)} jobs finished")
        out("resume: " + resume_command(d, trusted_regress, calib_unsourced_ok))
        with open(p["pid"], "w") as f:
            f.write(f"{os.getpid()}\n")
        if install_signals:
            signal.signal(signal.SIGTERM, lambda *_: s.request_stop("SIGTERM"))
        t0 = time.monotonic()
        results = s.run(threaded=not serial)
        done = sum(1 for j in s.jobs.values() if j.need() is None)
        doc = {"schema": "pg_claim_gate/campaign-results/v1", "campaign_sha256": csha,
               "journal_records": len(journal.records), "finished": done,
               "jobs": len(jobs), "stopped": s.stop_reason, "results": results,
               "calls": s.calls, "wall_s": round(time.monotonic() - t0, 1),
               # round r24: the check records carry no options, so the flag and how many
               # claims it waived are recorded here for the report header (registry rule)
               "calib_unsourced_ok": bool(calib_unsourced_ok), "unsourced_waived": len(waived)}
        tmp = p["results"] + ".tmp"
        with open(tmp, "w") as f:
            json.dump(doc, f, indent=1, sort_keys=True)
            f.write("\n")
        os.replace(tmp, p["results"])
        out(f"{done} of {len(jobs)} jobs finished; builds {s.calls['build']}, checks "
            f"{s.calls['check']}, cache hits {s.calls['cached']}"
            + (f"; stopped: {s.stop_reason}" if s.stopping else ""))
        return 3 if s.stopping and done < len(jobs) else 0
    finally:
        journal.close()


def status(d: str, out=print) -> int:
    p = campaign_paths(d)
    if not os.path.exists(p["journal"]):
        out("no journal")
        return 0
    kinds, jobs = {}, {}
    with open(p["journal"], "rb") as f:
        for line in f:
            try:
                rec = json.loads(line)
            except ValueError:
                out("torn last line (cut on the next resume)")
                continue
            kinds[rec.get("type")] = kinds.get(rec.get("type"), 0) + 1
            if rec.get("type") == "obs":
                jobs[rec.get("job")] = jobs.get(rec.get("job"), 0) + 1
    out(f"records {kinds}; jobs with observations {len(jobs)}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cmd", choices=("start", "resume", "status"))
    ap.add_argument("--dir", required=True)
    ap.add_argument("--trusted-regress", action="store_true")
    ap.add_argument("--serial", action="store_true")
    ap.add_argument("--cached-only", action="store_true")
    ap.add_argument(registry.UNSOURCED_FLAG, dest="unsourced_ok", action="store_true",
                    help="run campaign claims whose provenance a calibration set refuses "
                         "(absent or partial); passed to every check")
    a = ap.parse_args(argv)
    if a.cmd == "status":
        return status(a.dir)
    try:
        return run_campaign(a.dir, resume=a.cmd == "resume", trusted_regress=a.trusted_regress,
                            serial=a.serial, cached_only=a.cached_only,
                            out=lambda s: print(s, flush=True),
                            calib_unsourced_ok=a.unsourced_ok)
    except (ValueError, sched.JournalError, OSError) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
