# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Campaign scheduler (design-e2 9.2-9.7). L0: it decides what to build and check next; the
executor it is given builds (L1, builds.acquire_sha) and runs checks (L2, verify.measure).

Jobs follow one protocol (bisect.BisectJob already does): ``id``, ``need() -> Need | None``
(one outstanding need at a time), ``feed(need, obs, verdict_ref)``, ``result() -> dict``. Jobs
are pure functions of their observations, so order changes time, never results.

- Dedup: one build per build_key (kind, sha, flavor, tree) while it is queued, running or held;
  one check per check_key (kind, claim_sha256, sha, flavor, reps). A finished check serves every
  later need with the same key from the journal's cache, except INFRA (the machine failed: a job
  that retries must get a new check; BisectJob retries once and then aborts, the scheduler never
  retries on its own).
- Holds: the install is held (the executor's handle, acquire_sha) from its build until the last
  check that depends on it is finished.
- Elevator: each trusted build worker owns one warm tree and builds the queued sha nearest to
  that tree's HEAD by grid index; ties go to the newer sha. A fresh build moves the HEAD; a cache
  hit does not.
- Memory gate: a build starts only when MemAvailable >= 4 GiB, a check only when >= 1.5 GiB;
  otherwise the worker waits GATE_WAIT_S and reads again. An unreadable /proc/meminfo blocks.
- Journal: append-only JSONL, one fsync per line. An observation is journaled BEFORE the job is
  fed (write-ahead), and the job is fed the journal's view of the entry, so a replay of the
  journal rebuilds exactly the state of the live run. A torn last line (power cut, kill -9) is
  cut off on open; any other bad line refuses the journal.
- Cost stop rule (9.7): once COST_RULE_CASES inverse-bisect cases have finished, their mean
  builds/case and slot-seconds/case are compared with the registered model, once per campaign
  sha256. Over COST_RULE_FACTOR x the model the campaign stops cleanly (a stop record), and it
  cannot be resumed under the same campaign file. Only cost fields are read.
"""
from __future__ import annotations

import dataclasses
import fcntl
import hashlib
import json
import math
import os
import threading
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class Need:
    """One observation a job needs (design 9.2), plus the grid idx. Defined here, before the
    bisect import: bisect.py imports it from this module (WP8 owns the job protocol)."""
    kind: str
    sha: str
    flavor: str = "cassert"
    tree: str = ""
    claim_sha256: str = ""
    reps: int = 3
    idx: int = -1


from .bisect import OBS, classify  # noqa: E402 - after Need (bisect imports it from here)

JOURNAL_SCHEMA = "pg_claim_gate/journal/v1"
BUILD_MIN_AVAIL = 4 << 30                 # bytes of MemAvailable before a build starts
CHECK_MIN_AVAIL = 3 << 29                 # 1.5 GiB before a check starts
GATE_WAIT_S = 30.0
CHECK_WORKERS = 3
MAX_COMPILE_SLOTS = 2                     # trusted trees + the untrusted worker
COST_RULE_CASES = 20
COST_RULE_FACTOR = 2.0
NOT_CACHED = frozenset({"INFRA"})
NEED_FIELDS = tuple(f.name for f in dataclasses.fields(Need))
# result() fields that record cost (fresh build or cache hit), not what was observed: they
# may differ between two orders of the same campaign; every other field may not.
RESULT_COST_FIELDS = frozenset({"cached", "fresh_build", "builds_used", "cached_negative"})
_NO_BUILD_CLASSES = frozenset({"bad_ref", "claim_refused", "unresolved"})


class JournalError(Exception):
    """The journal cannot be used: another runner holds it, a line in the middle is not a
    record, or a record does not follow from the campaign's jobs (tampered or another plan)."""


class CampaignStopped(Exception):
    """The cost stop rule stopped this campaign; it continues only under a new registration
    (another campaign file sha256)."""


# ----------------------------------------------------------------------------- keys
def need_dict(n: Need) -> dict:
    return {k: getattr(n, k) for k in NEED_FIELDS}


def check_key(n: Need) -> str:
    return f"{n.kind}|{n.claim_sha256}|{n.sha}|{n.flavor}|{n.reps}"


def build_key(n: Need) -> str:
    return f"{n.kind}|{n.sha}|{n.flavor}|{n.tree}"


def seek_key(idx: int, head: int | None) -> tuple:
    """Shortest seek first: distance from the tree HEAD, then the newer sha (higher index).
    An index off the grid (< 0) is farthest; a cold tree (head None) takes the newest."""
    if idx is None or idx < 0:
        return (math.inf, 0)
    return (0 if head is None else abs(idx - head), -idx)


def pick_nearest(cands, head: int | None):
    """cands: iterable of (key, idx). The key whose idx is the shortest seek from head."""
    best = min(cands, key=lambda c: (*seek_key(c[1], head), c[0]), default=None)
    return None if best is None else best[0]


# ----------------------------------------------------------------------------- memory gate
def mem_available(path: str = "/proc/meminfo") -> int | None:
    """MemAvailable in bytes, None when the file or the line cannot be read."""
    try:
        with open(path) as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    parts = line.split()
                    if len(parts) >= 3 and parts[2] == "kB" and parts[1].isdigit():
                        return int(parts[1]) * 1024
                    return None
    except OSError:
        return None
    return None


class MemoryGate:
    def __init__(self, read=mem_available, sleep=time.sleep, wait_s: float = GATE_WAIT_S,
                 log=None):
        self.read, self.sleep, self.wait_s = read, sleep, wait_s
        self.log = log or (lambda s: None)
        self.waits = 0

    def admit(self, need_bytes: int, stopping=lambda: False) -> bool:
        """True once MemAvailable >= need_bytes; False when stopping() turns true first."""
        while True:
            v = self.read()
            if v is not None and v >= need_bytes:
                return True
            if stopping():
                return False
            self.waits += 1
            self.log(f"memory gate: MemAvailable {v} < {need_bytes}, waiting {self.wait_s:g}s")
            self.sleep(self.wait_s)


# ----------------------------------------------------------------------------- journal
def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class Journal:
    """runs/journal.jsonl: append-only, one record per line, fsync per line, one runner."""

    def __init__(self, path: str):
        self.path = path
        self.fd: int | None = None
        self.lock_fd: int | None = None
        self.records: list[dict] = []
        self.torn_bytes = 0

    def open(self) -> "Journal":
        d = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(d, exist_ok=True)
        lfd = os.open(self.path + ".lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(lfd)
            raise JournalError(f"another runner holds {self.path}.lock") from None
        self.lock_fd = lfd
        new = not os.path.exists(self.path)
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC,
                          0o600)
        if new:
            dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        with open(self.path, "rb") as f:
            data = f.read()
        if data and not data.endswith(b"\n"):
            cut = data.rfind(b"\n") + 1
            os.ftruncate(self.fd, cut)
            os.fsync(self.fd)
            self.torn_bytes, data = len(data) - cut, data[:cut]
        for i, line in enumerate(data.split(b"\n")[:-1] if data else []):
            try:
                rec = json.loads(line)
            except ValueError:
                rec = None
            if not isinstance(rec, dict) or not isinstance(rec.get("type"), str):
                self.close()
                raise JournalError(f"{self.path}:{i + 1} is not a journal record (only a "
                                   f"torn last line is repaired)")
            self.records.append(rec)
        return self

    def append(self, rec: dict) -> None:
        line = (json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n").encode()
        n = os.write(self.fd, line)
        if n != len(line):
            raise JournalError(f"short write to {self.path} ({n} of {len(line)} bytes)")
        os.fsync(self.fd)
        self.records.append(rec)

    def close(self) -> None:
        for fd in (self.fd, self.lock_fd):
            if fd is not None:
                os.close(fd)
        self.fd = self.lock_fd = None


# ----------------------------------------------------------------------------- outcomes
@dataclass
class BuildOutcome:
    """What the executor's build gives back. ok False with error (the builds exception) and
    error_class (build_failed | build_timeout | build_infra | bad_ref | claim_refused)."""
    ok: bool
    install: object = None
    handle: object = None
    error: BaseException | None = None
    error_class: str = ""
    build_s: float = 0.0
    cached: bool = False
    tree: str = ""
    build_id: str = ""


def _install_key(inst: dict) -> str:
    sha, fd = str(inst.get("sha") or ""), str(inst.get("flags_digest") or "")
    return f"{sha[:12]}-{fd[:8]}" if sha and fd else ""


def obs_record(entry: dict, outcome: BuildOutcome | None, ck: str, *, verdict_path: str = "",
               verdict_sha256: str = "") -> dict:
    """The journal's view of one check (design 9.3 obs plus the cost fields)."""
    inst = entry.get("install") if isinstance(entry.get("install"), dict) else {}
    fresh = bool(outcome is not None and outcome.build_id and not outcome.cached
                 and outcome.error_class not in _NO_BUILD_CLASSES)
    return {"obs": classify(entry), "verdict": str(entry.get("verdict") or ""),
            "build_class": str(entry.get("build_error_class") or ""),
            "install_key": _install_key(inst), "install_digest": str(inst.get("install_digest")
                                                                     or ""),
            "cached": bool(inst.get("cached")) if inst else False,
            "cached_negative": bool(entry.get("cached_negative")),
            "verdict_path": verdict_path, "verdict_sha256": verdict_sha256, "check": ck,
            "build_id": outcome.build_id if outcome is not None else "", "fresh": fresh,
            "tree": outcome.tree if outcome is not None else "",
            "build_s": float(outcome.build_s if outcome is not None else 0.0),
            "runs_s": float(entry.get("runs_s") or 0.0)}


def ref_of(o: dict) -> dict:
    """The verdict entry a job is fed, rebuilt from the journal record only."""
    ref = {"verdict": o["verdict"], "build_error_class": o["build_class"],
           "cached_negative": bool(o["cached_negative"])}
    if o["install_key"] or o["install_digest"]:
        ref["install"] = {"key": o["install_key"], "install_digest": o["install_digest"],
                          "cached": bool(o["cached"])}
    return ref


def strip_cost(obj):
    """result() without its cost fields (RESULT_COST_FIELDS), for order-independence checks."""
    if isinstance(obj, dict):
        return {k: strip_cost(v) for k, v in obj.items() if k not in RESULT_COST_FIELDS}
    if isinstance(obj, list):
        return [strip_cost(v) for v in obj]
    return obj


# ----------------------------------------------------------------------------- cost rule
@dataclass(frozen=True)
class CostModel:
    builds_per_case: float
    wall_s_per_case: float        # slot-seconds: build_s of distinct builds + runs_s of checks


def case_costs(obs_lists) -> dict:
    """Cost of a set of cases from their journal obs only: distinct fresh builds (by build_id,
    so a shared probe counts once) and slot-seconds (build_s of those builds plus runs_s of
    distinct checks). Reads build_id, fresh, build_s, check and runs_s; nothing else."""
    builds, checks = {}, {}
    for lst in obs_lists:
        for o in lst:
            if o.get("fresh") and o.get("build_id"):
                builds[o["build_id"]] = float(o.get("build_s") or 0.0)
            if o.get("check"):
                checks[o["check"]] = float(o.get("runs_s") or 0.0)
    n = len(obs_lists)
    wall = sum(builds.values()) + sum(checks.values())
    return {"cases": n, "builds": len(builds), "wall_s": round(wall, 3),
            "builds_per_case": len(builds) / n if n else 0.0,
            "wall_s_per_case": wall / n if n else 0.0}


def cost_stop(cost: dict, model: CostModel, factor: float = COST_RULE_FACTOR) -> list[str]:
    """Reasons to stop (empty: continue). Strictly greater than factor x model."""
    why = []
    if cost["builds_per_case"] > factor * model.builds_per_case:
        why.append(f"builds/case {cost['builds_per_case']:.2f} > {factor:g} x model "
                   f"{model.builds_per_case:g}")
    if cost["wall_s_per_case"] > factor * model.wall_s_per_case:
        why.append(f"wall/case {cost['wall_s_per_case']:.1f}s > {factor:g} x model "
                   f"{model.wall_s_per_case:g}s")
    return why


def _is_inverse_bisect(job) -> bool:
    spec = getattr(job, "spec", None)
    return getattr(spec, "direction", None) == "inverse"


# ----------------------------------------------------------------------------- simple jobs
class MatrixJob:
    """Observe a fixed list of shas in order (one need at a time)."""

    SCHEMA = "pg_claim_gate/matrix/v1"

    def __init__(self, id: str, shas, *, claim_sha256: str, flavor: str = "cassert",
                 reps: int = 3, grid=None, labels=None, kind: str = "trusted"):
        if kind not in ("trusted", "patched"):
            raise ValueError("MatrixJob: kind is trusted or patched")
        self.id, self.kind = id, kind
        self.shas = [str(s) for s in shas]
        self.labels = list(labels) if labels else [f"p{i}" for i in range(len(self.shas))]
        if len(self.labels) != len(self.shas) or not self.shas:
            raise ValueError("MatrixJob: one label per sha, at least one sha")
        self.claim_sha256, self.flavor, self.reps, self.grid = claim_sha256, flavor, reps, grid
        self.points: list[dict] = []
        self.pending: Need | None = None

    def _idx(self, sha: str) -> int:
        try:
            return self.grid.idx(sha) if self.grid is not None else -1
        except (KeyError, ValueError):
            return -1

    def need(self) -> Need | None:
        if self.pending is None and len(self.points) < len(self.shas):
            sha = self.shas[len(self.points)]
            self.pending = Need(kind=self.kind, sha=sha, flavor=self.flavor,
                                claim_sha256=self.claim_sha256, reps=self.reps,
                                idx=self._idx(sha))
        return self.pending

    def feed(self, need: Need, obs: str, verdict_ref: dict | None = None) -> None:
        if self.pending is None or need != self.pending:
            raise ValueError("feed: not the outstanding need")
        if obs not in OBS:
            raise ValueError(f"feed: unknown observation {str(obs)[:20]!r}")
        ref = verdict_ref if isinstance(verdict_ref, dict) else {}
        if ref and classify(ref) != obs:
            raise ValueError("feed: obs does not follow from the verdict entry")
        inst = ref.get("install") if isinstance(ref.get("install"), dict) else {}
        self.points.append({"label": self.labels[len(self.points)], "sha": need.sha,
                            "obs": obs, "verdict": str(ref.get("verdict") or ""),
                            "build_class": str(ref.get("build_error_class") or ""),
                            "install_digest": str(inst.get("install_digest") or ""),
                            "cached": bool(inst.get("cached"))})
        self.pending = None

    def result(self) -> dict:
        return {"schema": self.SCHEMA, "id": self.id, "done": len(self.points) == len(self.shas),
                "points": [dict(p) for p in self.points]}


class TwoPointJob(MatrixJob):
    """bug_at then clean_at (design 7: the K1 two-point check)."""

    def __init__(self, id: str, *, bug_at: str, clean_at: str, **kw):
        super().__init__(id, [bug_at, clean_at], labels=["bug_at", "clean_at"], **kw)


# ----------------------------------------------------------------------------- scheduler
@dataclass
class _Held:
    outcome: BuildOutcome
    refs: int


class Scheduler:
    """Drives jobs through an executor with build(need, tree) -> BuildOutcome,
    check(need, outcome) -> verdict entry, release(outcome), and optionally
    precheck(need) -> entry | None (a refusal that needs no build)."""

    def __init__(self, jobs, executor, journal: Journal, *, campaign_sha256: str = "",
                 trees=("rg-master-cassert",), heads=None, untrusted: bool = False,
                 check_workers: int = CHECK_WORKERS, gate: MemoryGate | None = None,
                 cost_model: CostModel | None = None, verdict_dir: str | None = None,
                 trusted_regress: bool = False, log=None):
        self.jobs = {}
        for j in jobs:
            if not j.id or j.id in self.jobs:
                raise ValueError(f"job ids must be unique and non-empty ({j.id!r})")
            self.jobs[j.id] = j
        self.order = list(self.jobs)
        self.ex, self.journal = executor, journal
        self.campaign_sha256 = campaign_sha256
        self.trees = list(trees)
        self.untrusted = untrusted
        if not self.trees or len(self.trees) + (1 if untrusted else 0) > MAX_COMPILE_SLOTS:
            raise ValueError(f"at most {MAX_COMPILE_SLOTS} compile slots (trees + untrusted)")
        self.heads = {t: (heads or {}).get(t) for t in self.trees}
        self.check_workers = max(1, int(check_workers))
        self.gate = gate or MemoryGate(log=log)
        self.cost_model = cost_model
        self.verdict_dir = verdict_dir
        self.trusted_regress = trusted_regress
        self.log = log or (lambda s: None)
        self.cv = threading.Condition()
        self.seq = {j: 0 for j in self.jobs}
        self.job_obs = {j: [] for j in self.jobs}
        self.finished: list[str] = []
        self.cache: dict[str, dict] = {}
        self.waiting: dict[str, list] = {}         # check key -> [(job id, need)]
        self.check_need: dict[str, Need] = {}
        self.check_outcome: dict[str, BuildOutcome] = {}
        self.check_bk: dict[str, str] = {}
        self.check_queue: list[str] = []
        self.build_queue: list[str] = []
        self.build_need: dict[str, Need] = {}
        self.build_wait: dict[str, list] = {}       # build key -> [check keys]
        self.held: dict[str, _Held] = {}
        self.failed: dict[str, BuildOutcome] = {}
        self.running_builds = 0
        self.running_checks = 0
        self.stopping = False
        self.stop_reason = ""
        self.errors: list[BaseException] = []
        self.calls = {"build": 0, "check": 0, "cached": 0}
        self.cost_evaluated = False
        self._replaying = False

    # ------------------------------------------------------------------ replay
    def replay(self) -> dict:
        """Feed every journaled observation back into the (fresh) jobs. Raises JournalError
        when a record does not follow from the jobs, CampaignStopped when the cost rule
        stopped this same campaign."""
        n_obs = 0
        self._replaying = True
        try:
            n_obs = self._replay_records()
        finally:
            self._replaying = False
        self._cost_rule()          # killed between the deciding feed and its cost record
        return {"obs": n_obs, "finished": len(self.finished)}

    def _replay_records(self) -> int:
        n_obs = 0
        for i, rec in enumerate(self.journal.records):
            t = rec.get("type")
            if t == "obs":
                jid = rec.get("job")
                job = self.jobs.get(jid)
                if job is None:
                    raise JournalError(f"record {i + 1}: unknown job {str(jid)[:60]!r}")
                if rec.get("seq") != self.seq[jid]:
                    raise JournalError(f"record {i + 1}: job {jid} seq {rec.get('seq')!r}, "
                                       f"expected {self.seq[jid]}")
                n = job.need()
                if n is None or need_dict(n) != rec.get("need"):
                    raise JournalError(f"record {i + 1}: job {jid} does not need what the "
                                       f"journal says it observed")
                o = rec.get("obs")
                if not isinstance(o, dict) or o.get("check") != check_key(n):
                    raise JournalError(f"record {i + 1}: obs does not match its need")
                try:
                    job.feed(n, o["obs"], ref_of(o))
                except (KeyError, ValueError) as e:
                    raise JournalError(f"record {i + 1}: {e}") from None
                self._after_feed(jid, n, o)
                n_obs += 1
            elif t == "cost" and rec.get("campaign_sha256") == self.campaign_sha256:
                self.cost_evaluated = True
                if rec.get("stop"):
                    raise CampaignStopped(f"cost rule at {rec.get('utc')}: "
                                          f"{'; '.join(rec.get('why') or [])}; re-register "
                                          f"the plan before continuing")
            elif t == "stop" and rec.get("campaign_sha256") == self.campaign_sha256:
                raise CampaignStopped(f"stopped at {rec.get('utc')}: {rec.get('reason')}; "
                                      f"re-register the plan before continuing")
            elif t == "start" and "trusted_regress" in rec:
                if rec["trusted_regress"] is not self.trusted_regress:
                    raise JournalError("--trusted-regress differs from the journal's runs")
        return n_obs

    def _after_feed(self, jid: str, n: Need, o: dict) -> None:
        self.seq[jid] += 1
        self.job_obs[jid].append(o)
        if o["obs"] not in NOT_CACHED:
            self.cache.setdefault(o["check"], o)
        if self.jobs[jid].need() is None and jid not in self.finished:
            self.finished.append(jid)
            self._cost_rule()

    # ------------------------------------------------------------------ cost rule
    def _cost_rule(self) -> None:
        if self.cost_model is None or self.cost_evaluated or self._replaying:
            return
        inv = [j for j in self.finished if _is_inverse_bisect(self.jobs[j])]
        if len(inv) < COST_RULE_CASES:
            return
        cases = inv[:COST_RULE_CASES]
        cost = case_costs([self.job_obs[j] for j in cases])
        why = cost_stop(cost, self.cost_model)
        self.cost_evaluated = True
        self.journal.append({"type": "cost", "utc": _utc(), "campaign_sha256":
                             self.campaign_sha256, "cases": cases, "cost": cost,
                             "model": dataclasses.asdict(self.cost_model), "stop": bool(why),
                             "why": why})
        if why:
            self.journal.append({"type": "stop", "utc": _utc(), "campaign_sha256":
                                 self.campaign_sha256, "reason": "cost_rule: " + "; ".join(why)})
            self.request_stop("cost_rule")

    def request_stop(self, reason: str = "requested") -> None:
        with self.cv:
            if not self.stopping:
                self.stopping, self.stop_reason = True, reason
            self.cv.notify_all()

    # ------------------------------------------------------------------ core (under cv)
    def _feed(self, jid: str, n: Need, o: dict) -> None:
        rec = {"type": "obs", "utc": _utc(), "job": jid, "seq": self.seq[jid],
               "need": need_dict(n), "obs": o}
        self.journal.append(rec)                 # write-ahead: durable before the job moves
        self.jobs[jid].feed(n, o["obs"], ref_of(o))
        self._after_feed(jid, n, o)

    def _pull(self, jid: str) -> None:
        job = self.jobs[jid]
        while not self.stopping:
            n = job.need()
            if n is None:
                return
            ck = check_key(n)
            if ck in self.cache:
                self.calls["cached"] += 1
                self._feed(jid, n, self.cache[ck])
                continue
            self._register(jid, n, ck)
            return

    def _register(self, jid: str, n: Need, ck: str) -> None:
        if n.kind == "patched" and not self.untrusted:
            raise ValueError("a patched need without the untrusted worker")
        if n.kind not in ("trusted", "patched"):
            raise ValueError(f"unknown need kind {n.kind!r}")
        if ck in self.waiting:
            self.waiting[ck].append((jid, n))
            return
        self.waiting[ck] = [(jid, n)]
        self.check_need[ck] = n
        pre = getattr(self.ex, "precheck", None)
        entry = pre(n) if pre is not None else None
        if entry is not None:                    # refused before any build
            self._deliver(ck, entry, None)
            return
        bk = build_key(n)
        if bk in self.held:
            self.held[bk].refs += 1
            self._queue_check(ck, self.held[bk].outcome, bk)
        elif bk in self.failed:
            self._queue_check(ck, self.failed[bk], bk)
        elif bk in self.build_wait:
            self.build_wait[bk].append(ck)
        else:
            self.build_wait[bk] = [ck]
            self.build_need[bk] = n
            self.build_queue.append(bk)
        self.cv.notify_all()

    def _queue_check(self, ck: str, outcome: BuildOutcome, bk: str) -> None:
        self.check_outcome[ck] = outcome
        self.check_bk[ck] = bk
        self.check_queue.append(ck)

    def _claim_build(self, tree: str | None):
        kind = "patched" if tree is None else "trusted"
        cands = [(bk, self.build_need[bk].idx) for bk in self.build_queue
                 if self.build_need[bk].kind == kind
                 and (tree is None or self.build_need[bk].tree in ("", tree))]
        bk = pick_nearest(cands, self.heads.get(tree) if tree else None)
        if bk is None:
            return None
        self.build_queue.remove(bk)
        self.running_builds += 1
        return bk

    def _finish_build(self, bk: str, tree: str | None, outcome: BuildOutcome) -> None:
        self.running_builds -= 1
        n = self.build_need.pop(bk)
        outcome.tree = tree or "untrusted"
        if not outcome.build_id:
            outcome.build_id = f"{bk}@{time.time_ns()}"
        if tree and not outcome.cached and outcome.error_class in ("", "build_failed"):
            if n.idx is not None and n.idx >= 0:
                self.heads[tree] = n.idx         # the tree was checked out at this sha
        cks = self.build_wait.pop(bk, [])
        if outcome.ok:
            self.held[bk] = _Held(outcome, len(cks))
            if not cks:
                self._release(bk)
        elif outcome.error_class == "build_failed":
            self.failed[bk] = outcome            # a property of the sha (negative cache too)
        for ck in cks:
            self._queue_check(ck, outcome, bk)
        self.cv.notify_all()

    def _release(self, bk: str) -> None:
        h = self.held.pop(bk, None)
        if h is not None:
            try:
                self.ex.release(h.outcome)
            except Exception as e:              # noqa: BLE001 - recorded, campaign stops
                self.errors.append(e)
                self.stopping = True

    def _write_entry(self, ck: str, entry: dict) -> tuple[str, str]:
        if not self.verdict_dir:
            return "", ""
        os.makedirs(self.verdict_dir, exist_ok=True)
        data = (json.dumps(entry, sort_keys=True, indent=1) + "\n").encode()
        digest = hashlib.sha256(data).hexdigest()
        name = f"{hashlib.sha256(ck.encode()).hexdigest()[:16]}-{digest[:12]}.json"
        path = os.path.join(self.verdict_dir, name)
        tmp = path + f".tmp{os.getpid()}"
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        base = os.path.dirname(os.path.abspath(self.journal.path))
        return os.path.relpath(path, base), digest

    def _deliver(self, ck: str, entry: dict, outcome: BuildOutcome | None) -> None:
        vp, vs = self._write_entry(ck, entry)
        o = obs_record(entry, outcome, ck, verdict_path=vp, verdict_sha256=vs)
        waiters = self.waiting.pop(ck, [])
        self.check_need.pop(ck, None)
        for jid, n in waiters:
            self._feed(jid, n, o)
        for jid, _ in waiters:
            self._pull(jid)
        self.cv.notify_all()

    def _finish_check(self, ck: str, entry: dict) -> None:
        self.running_checks -= 1
        outcome = self.check_outcome.pop(ck)
        self._deliver(ck, entry, outcome)
        bk = self.check_bk.pop(ck, None)
        if bk in self.held and self.held[bk].outcome is outcome:
            self.held[bk].refs -= 1
            if self.held[bk].refs <= 0:
                self._release(bk)

    def _idle(self) -> bool:
        return (not self.build_queue and not self.check_queue and self.running_builds == 0
                and self.running_checks == 0)

    # ------------------------------------------------------------------ execution
    def _start(self) -> None:
        if self.journal.fd is not None:
            self.journal.append({"type": "start", "utc": _utc(), "pid": os.getpid(),
                                 "campaign_sha256": self.campaign_sha256,
                                 "schema": JOURNAL_SCHEMA,
                                 "trusted_regress": self.trusted_regress})
        with self.cv:
            for jid in self.order:
                self._pull(jid)

    def _do_build(self, bk: str, tree: str | None) -> BuildOutcome:
        n = self.build_need[bk]
        self.calls["build"] += 1
        t0 = time.monotonic()
        out = self.ex.build(n, tree or "untrusted")
        if not out.build_s:
            out.build_s = round(time.monotonic() - t0, 3)
        return out

    def _do_check(self, ck: str) -> dict:
        self.calls["check"] += 1
        return self.ex.check(self.check_need[ck], self.check_outcome[ck])

    def run(self, threaded: bool = True) -> dict:
        self._start()
        if threaded:
            self._run_threads()
        else:
            self._run_serial()
        with self.cv:
            for bk in list(self.held):
                self._release(bk)
        if self.errors:
            raise self.errors[0]
        done = all(j.need() is None for j in self.jobs.values())
        if not done and not self.stopping:
            raise RuntimeError("scheduler stalled: unfinished jobs and nothing to run")
        return self.results()

    def results(self) -> dict:
        return {jid: self.jobs[jid].result() for jid in self.order}

    def _run_serial(self) -> None:
        """Deterministic order: checks first (FIFO), then trusted builds tree by tree, then
        untrusted builds. Same gates as the threaded run."""
        while not self.stopping:
            if self.check_queue:
                if not self.gate.admit(CHECK_MIN_AVAIL, lambda: self.stopping):
                    return
                ck = self.check_queue.pop(0)
                self.running_checks += 1
                entry = self._do_check(ck)
                with self.cv:
                    self._finish_check(ck, entry)
                continue
            lanes = list(self.trees) + ([None] if self.untrusted else [])
            started = False
            for tree in lanes:
                with self.cv:
                    has = any(self.build_need[b].kind == ("trusted" if tree else "patched")
                              for b in self.build_queue)
                if not has:
                    continue
                if not self.gate.admit(BUILD_MIN_AVAIL, lambda: self.stopping):
                    return
                with self.cv:
                    bk = self._claim_build(tree)
                if bk is None:
                    continue
                out = self._do_build(bk, tree)
                with self.cv:
                    self._finish_build(bk, tree, out)
                started = True
                break
            if not started:
                return

    def _run_threads(self) -> None:
        def stopping():
            return self.stopping

        def build_worker(tree):
            kind = "trusted" if tree else "patched"
            while True:
                with self.cv:
                    while not self.stopping and not self._idle() and not any(
                            self.build_need[b].kind == kind for b in self.build_queue):
                        self.cv.wait(1.0)
                    if self.stopping or self._idle():
                        return
                if not self.gate.admit(BUILD_MIN_AVAIL, stopping):
                    return
                with self.cv:
                    if self.stopping:
                        return
                    bk = self._claim_build(tree)
                if bk is None:
                    continue
                try:
                    out = self._do_build(bk, tree)
                except BaseException as e:      # noqa: BLE001 - executor bug: stop
                    with self.cv:
                        self.running_builds -= 1
                        self.errors.append(e)
                        self.stopping = True
                        self.cv.notify_all()
                    return
                with self.cv:
                    try:
                        self._finish_build(bk, tree, out)
                    except BaseException as e:  # noqa: BLE001
                        self.errors.append(e)
                        self.stopping = True
                        self.cv.notify_all()
                        return

        def check_worker():
            while True:
                with self.cv:
                    while not self.stopping and not self._idle() and not self.check_queue:
                        self.cv.wait(1.0)
                    if self.stopping or self._idle():
                        return
                if not self.gate.admit(CHECK_MIN_AVAIL, stopping):
                    return
                with self.cv:
                    if self.stopping or not self.check_queue:
                        continue
                    ck = self.check_queue.pop(0)
                    self.running_checks += 1
                try:
                    entry = self._do_check(ck)
                except BaseException as e:      # noqa: BLE001
                    with self.cv:
                        self.running_checks -= 1
                        self.errors.append(e)
                        self.stopping = True
                        self.cv.notify_all()
                    return
                with self.cv:
                    try:
                        self._finish_check(ck, entry)
                    except BaseException as e:  # noqa: BLE001
                        self.errors.append(e)
                        self.stopping = True
                        self.cv.notify_all()
                        return

        ts = [threading.Thread(target=build_worker, args=(t,), daemon=True,
                               name=f"build-{t}") for t in self.trees]
        if self.untrusted:
            ts.append(threading.Thread(target=build_worker, args=(None,), daemon=True,
                                       name="build-untrusted"))
        ts += [threading.Thread(target=check_worker, daemon=True, name=f"check-{i}")
               for i in range(self.check_workers)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
