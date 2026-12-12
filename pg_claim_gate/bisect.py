# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Bisect engine (design-e2 4.3, reconciled in e2-status 3.4). Pure: no git, no builds, no runs.

A BisectJob asks for one observation at a time (need), takes it (feed) and, when it stops,
gives the bisect object of the verdict (result, design 4.5). The caller (verify, the
scheduler, a test) builds and runs; the job only decides which grid index comes next. The
same observations always give the same probe sequence: nothing depends on which installs are
cached or on scheduling (P-rules: deterministic skips, so rerun can replay them).

Observations (classify maps one per-build verdict entry, as verify.measure writes it):
  R      REPRODUCED                         NR    NOT_REPRODUCED
  FA     INCONCLUSIVE(feature_absent)       FLAKY FLAKY(k/n) or INCONCLUSIVE(nondeterministic)
  RES    INCONCLUSIVE(timeout|resource)     SKIP  build_error_class build_failed (a cached
         negative included) or INCONCLUSIVE(setup_error|not_run) without a build class
  INFRA  build_error_class build_timeout, build_infra, bad_ref, unresolved, or any class or
         reason this module does not know (never a skip: fail closed)
  REFUSED build_error_class claim_refused (the claim is refused before any build: every
         probe would give the same refusal, so the bisect is ABORTED, not retried)

Rules: endpoints first (lo, then hi); F-free bound moves to the midpoint, at most bound_moves
per side, else BOUNDS_INVALID; FOUND only when every recorded decisive observation agrees with
the transition (old before it, new from it on), else AMBIGUOUS(non_monotone); search at
(lo + hi) // 2; after a SKIP at p the next probe is
the first unobserved of m, m+1, m-1, m+2, ... strictly inside (lo, hi); FA is old for direct
(boundary "feature" when the last old observation was FA) and a skip for inverse; FLAKY and RES
stop; INFRA is retried once and then aborts; the cap counts every distinct probe, cached or
not, endpoints and skips included. A FOUND on a claim the steering policy caps
(psqlguard.steering_policy(...)["cap"]) is reported as FLIPS_AT with steering_risk (P6).

Round r30b (schema bisect/v2): a direct bisect whose transition has a feature boundary (the last
old observation was FA: the claim cannot run at X^) is PRESENT_SINCE, never FOUND. X is the
first commit where the claim can run and the behaviour is there from X on; it may be older,
and X is not named as the commit that introduced it. In E2 (bisect/v1) these were FOUND with
boundary "feature": 6 of 8 named a commit that adds the feature the test uses, thousands of
commits after the cited one. A v1 document replays under the v1 rule (no PRESENT_SINCE).

trusted_regress is recorded from the caller's argument (the command line) only; rerun_plan
refuses (claim_refused) a document that was run trusted when the rerun's own flag is absent.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import psqlguard

OBS = ("R", "NR", "FA", "SKIP", "FLAKY", "INFRA", "RES", "REFUSED")
BISECT_SCHEMA = "pg_claim_gate/bisect/v2"       # r30b: PRESENT_SINCE at a feature boundary
BISECT_SCHEMA_V1 = "pg_claim_gate/bisect/v1"    # E1/E2: FOUND with boundary "feature"
ACCEPTED_BISECT_SCHEMAS = (BISECT_SCHEMA_V1, BISECT_SCHEMA)
VERDICT_SCHEMA_V0 = "pg_claim_gate/verdict/v0"
VERDICT_SCHEMA_V1 = "pg_claim_gate/verdict/v1"
ACCEPTED_VERDICT_SCHEMAS = (VERDICT_SCHEMA_V0, VERDICT_SCHEMA_V1)
MAX_WINDOW = 1 << 14              # <= 14 midpoints + 2 endpoints = the cap of 16
CAP_DEFAULT = 16
CHECK_KEYS = ("blame", "fixed_by", "fixed_upstream")   # claimed_vs_measured entries

_SKIP_CLASSES = frozenset({"build_failed"})
_INFRA_CLASSES = frozenset({"build_timeout", "build_infra", "bad_ref", "unresolved"})
_REASON_OBS = {"feature_absent": "FA", "nondeterministic": "FLAKY", "timeout": "RES",
               "resource": "RES", "setup_error": "SKIP", "not_run": "SKIP",
               "build_infra": "INFRA"}
_INCONCLUSIVE_RE = re.compile(r"INCONCLUSIVE\(([a-z_]{1,40})\)")
_FLAKY_RE = re.compile(r"FLAKY\(\d{1,3}/\d{1,3}\)")


def schema_accepted(doc) -> bool:
    """rerun accepts v0 (E1) and v1 (E2) verdict documents."""
    return isinstance(doc, dict) and doc.get("schema") in ACCEPTED_VERDICT_SCHEMAS


def classify(entry: dict) -> str:
    """One per-build verdict entry -> Obs. The build class wins over the verdict text (verify
    writes build_timeout with reason "timeout" and bad_ref with reason "setup_error"; both are
    the machine or the ref, never the sha)."""
    if not isinstance(entry, dict):
        raise ValueError("classify: a verdict entry is a dict")
    bec = str(entry.get("build_error_class") or "")
    if bec == "claim_refused":
        return "REFUSED"
    if bec in _SKIP_CLASSES:
        return "SKIP"
    if bec:
        return "INFRA"                     # _INFRA_CLASSES, and unknown classes fail closed
    v = str(entry.get("verdict") or "")
    if v == "REPRODUCED":
        return "R"
    if v == "NOT_REPRODUCED":
        return "NR"
    if _FLAKY_RE.fullmatch(v):
        return "FLAKY"
    m = _INCONCLUSIVE_RE.fullmatch(v)
    if m:
        return _REASON_OBS.get(m.group(1), "INFRA")
    return "INFRA"


# The job protocol's Need lives in sched (WP8). Imported here, after OBS and classify: sched
# imports those two from this module, so either import order works.
from .sched import Need  # noqa: E402


def _int(v, name: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int):
        raise ValueError(f"BisectSpec.{name} must be an int")
    return v


@dataclass
class BisectSpec:
    direction: str                 # inverse: old=R new=NR -> first NR; direct: old=NR|FA new=R
    lo: int                        # grid index, old side
    hi: int                        # grid index, new side
    cap: int = CAP_DEFAULT
    bound_moves: int = 2
    reps: int = 3
    max_window: int = MAX_WINDOW
    lo_back: int = 0               # direct only, off by default: gallop the old bound back

    def __post_init__(self):
        if self.direction not in ("inverse", "direct"):
            raise ValueError("BisectSpec.direction must be inverse or direct")
        for name in ("lo", "hi", "cap", "bound_moves", "reps", "max_window", "lo_back"):
            _int(getattr(self, name), name)
        if not 0 <= self.lo < self.hi:
            raise ValueError("BisectSpec: 0 <= lo < hi required")
        if self.cap < 2 or self.bound_moves < 0 or not 1 <= self.reps <= 50:
            raise ValueError("BisectSpec: cap >= 2, bound_moves >= 0, reps 1..50")
        if not 0 <= self.lo_back <= 16 or (self.lo_back and self.direction != "direct"):
            raise ValueError("BisectSpec: lo_back 0..16, and only for a direct bisect")


class BisectJob:
    """need() -> Need | None, feed(need, obs, verdict_ref), result() -> dict."""

    def __init__(self, spec: BisectSpec, grid, *, claim_sha256: str = "",
                 steering=(), trusted_regress: bool = False, flavor: str = "cassert",
                 subject_of=None, id: str = "", present_since: bool = True):
        if present_since is not True and present_since is not False:
            raise ValueError("present_since must be a bool")
        if trusted_regress is not True and trusted_regress is not False:
            raise ValueError("trusted_regress must be a bool from the command line")
        self.spec, self.grid = spec, grid
        self.id = id
        self.claim_sha256, self.flavor = claim_sha256, flavor
        self.trusted_regress = trusted_regress
        self.steering = [str(s) for s in (steering or ())][:10]
        self.policy = psqlguard.steering_policy(self.steering, trusted_regress=trusted_regress)
        self.subject_of = subject_of
        self.present_since = present_since      # False only to replay a bisect/v1 document
        self.lo, self.hi = spec.lo, spec.hi
        self.lo_obs = None
        self.phase = "lo"
        self.obs: dict[int, str] = {}           # idx -> decisive observation (not INFRA)
        self.seen: set[int] = set()             # distinct probed indices (the cap counts these)
        self.infra: dict[int, int] = {}
        self.retry: int | None = None
        self.moves: list[dict] = []
        self.moves_used = {"lo": 0, "hi": 0, "lo_back": 0}
        self.back_step = spec.hi - spec.lo      # lo_back: the next step back doubles this
        self.skipped: list[int] = []
        self.steps: list[dict] = []
        self.builds_used = 0
        self.pending: Need | None = None
        self.status, self.reason, self.why = "RUNNING", "", ""
        self.at: int | None = None
        self.first: int | None = None
        self.boundary: str | None = None
        self.range: tuple[int, int] | None = None
        self.bounds_obs: str | None = None
        if spec.hi - spec.lo > spec.max_window:
            self._stop("BOUNDS_INVALID", "window_too_large",
                       f"window of {spec.hi - spec.lo} commits > {spec.max_window}: the cap "
                       f"of {spec.cap} cannot cover it")
        elif spec.hi > grid.last:
            self._stop("BOUNDS_INVALID", "off_grid", f"hi {spec.hi} is past the grid's last "
                                                     f"index {grid.last}")

    # ------------------------------------------------------------------------- engine
    def _stop(self, status: str, reason: str, why: str, at: int | None = None) -> None:
        self.status, self.reason, self.why, self.at = status, reason, why, at
        self.phase = "done"
        self.pending = None

    @property
    def done(self) -> bool:
        return self.phase == "done"

    def _next_probe(self) -> int | None:
        lo, hi = self.lo, self.hi
        m = (lo + hi) // 2
        order = [m] + [c for d in range(1, hi - lo) for c in (m + d, m - d)]
        for c in order:
            if lo < c < hi and c not in self.obs:
                return c
        return None

    def _choose(self) -> int | None:
        if self.retry is not None:
            return self.retry
        if self.phase == "lo":
            return self.lo
        if self.phase == "hi":
            return self.hi
        if self.hi - self.lo <= 1:
            self._found()
            return None
        p = self._next_probe()
        if p is None:
            self.range = (self.lo, self.hi)
            self._stop("AMBIGUOUS", "skips_straddle",
                       f"every commit strictly inside ({self.lo}, {self.hi}) was skipped")
        return p

    def need(self) -> Need | None:
        if self.done:
            return None
        if self.pending is not None:
            return self.pending
        while True:
            p = self._choose()
            if p is None:
                return None
            if p in self.obs and self.retry is None:      # already observed: no new probe
                self._apply(p, self.obs[p])
                if self.done:
                    return None
                continue
            break
        if p not in self.seen and len(self.seen) >= self.spec.cap:
            self.range = (self.lo, self.hi)
            self._stop("BUDGET", "cap", f"cap of {self.spec.cap} distinct probes reached")
            return None
        self.pending = Need(kind="trusted", sha=self.grid.at(p), flavor=self.flavor,
                            claim_sha256=self.claim_sha256, reps=self.spec.reps, idx=p)
        return self.pending

    def feed(self, need: Need, obs: str, verdict_ref: dict | None = None) -> None:
        if self.pending is None or need != self.pending:
            raise ValueError("feed: not the outstanding need")
        if obs not in OBS:
            raise ValueError(f"feed: unknown observation {str(obs)[:20]!r}")
        ref = verdict_ref if isinstance(verdict_ref, dict) else {}
        if ref and classify(ref) != obs:
            raise ValueError(f"feed: obs {obs} does not follow from the verdict entry "
                             f"({classify(ref)})")
        inst = ref.get("install") if isinstance(ref.get("install"), dict) else {}
        cached = bool(inst.get("cached")) if inst else bool(ref.get("cached_negative"))
        fresh_build = (bool(inst) or bool(ref.get("build_error_class"))) and not cached
        self.builds_used += fresh_build
        p = need.idx
        self.steps.append({
            "seq": len(self.steps), "sha": need.sha, "idx": p, "obs": obs,
            "verdict": str(ref.get("verdict") or ""),
            "build_class": str(ref.get("build_error_class") or ""),
            "install_key": str(inst.get("key") or _install_key(inst)),
            "install_digest": str(inst.get("install_digest") or ""),
            "cached": cached, "cached_negative": bool(ref.get("cached_negative")),
            "fresh_build": fresh_build})
        self.seen.add(p)
        self.pending = None
        self._apply(p, obs)

    def _apply(self, p: int, obs: str) -> None:
        if obs == "INFRA":
            self.infra[p] = self.infra.get(p, 0) + 1
            if self.infra[p] >= 2:
                self.retry = None
                self._stop("ABORTED", "infra_at", f"infrastructure failure twice at {p}", p)
            else:
                self.retry = p
            return
        self.retry = None
        if obs == "REFUSED":
            self._stop("ABORTED", "claim_refused", "the claim is refused before running", p)
            return
        if obs == "FLAKY":
            self._stop("STOPPED", "flaky_at", f"non-monotone signal (FLAKY) at {p}", p)
            return
        if obs == "RES":
            self._stop("STOPPED", "resource_at", f"timeout or resource limit at {p}", p)
            return
        self.obs[p] = obs
        inverse = self.spec.direction == "inverse"
        if self.phase == "lo":
            if (obs == "R") if inverse else obs in ("NR", "FA"):
                self.lo_obs = obs
                self.phase = "hi"
            elif obs == "R" and self.spec.lo_back:
                self._back(obs)
            else:
                self._move("lo", obs)
            return
        if self.phase == "hi":
            if (obs == "NR") if inverse else (obs == "R"):
                self.phase = "search"
            else:
                self._move("hi", obs)
            return
        role = self._role(obs)
        if role == "old":
            self.lo, self.lo_obs = p, obs
        elif role == "new":
            self.hi = p
        else:
            self.skipped.append(p)

    def _role(self, obs: str) -> str:
        if self.spec.direction == "inverse":
            return {"R": "old", "NR": "new"}.get(obs, "skip")        # FA, SKIP: skip
        return {"NR": "old", "FA": "old", "R": "new"}.get(obs, "skip")

    def _move(self, side: str, obs: str) -> None:
        mid = (self.lo + self.hi) // 2
        if self.moves_used[side] >= self.spec.bound_moves or mid in (self.lo, self.hi):
            self._stop("BOUNDS_INVALID", side,
                       f"{side} observed {obs} after {self.moves_used[side]} bound moves",
                       self.lo if side == "lo" else self.hi)
            self.bounds_obs = obs
            return
        frm = self.lo if side == "lo" else self.hi
        self.moves.append({"side": side, "from_idx": frm, "to_idx": mid, "obs": obs,
                           "from_sha": self.grid.at(frm), "to_sha": self.grid.at(mid)})
        self.moves_used[side] += 1
        if side == "lo":
            self.lo = mid
        else:
            self.hi = mid

    def _back(self, obs: str) -> None:
        """lo_back (direct, opt-in): the old bound reproduces, so the behaviour is older than the
        window. That bound becomes the new side (it is observed R) and the old bound gallops
        back by a step that doubles each move (never past index 0, never a window wider than
        max_window). Out of moves, or at index 0, it stops BOUNDS_INVALID as without lo_back."""
        used = self.moves_used["lo_back"]
        if used >= self.spec.lo_back or self.lo == 0:
            self._stop("BOUNDS_INVALID", "lo_back",
                       f"lo observed {obs} after {used} moves back"
                       + (" (at the grid's first index)" if self.lo == 0 else ""), self.lo)
            self.bounds_obs = obs
            return
        step = self.back_step if used == 0 else min(2 * self.back_step, self.spec.max_window)
        step = max(1, min(step, self.spec.max_window))
        frm, to = self.lo, max(0, self.lo - step)
        self.back_step = step
        self.moves.append({"side": "lo_back", "from_idx": frm, "to_idx": to, "obs": obs,
                           "from_sha": self.grid.at(frm), "to_sha": self.grid.at(to)})
        self.moves_used["lo_back"] += 1
        self.hi, self.lo = frm, to

    def _contradictions(self, first: int) -> list[int]:
        """Recorded decisive observations that a transition at `first` does not explain: an
        index before first observed on the new side, or one at or after first observed on the
        old side. Bound moves keep the observation of the bound they leave (a decisive wrong
        endpoint, or a skip), so in a non-monotone history the window can move past an
        observation that contradicts the pair it ends on (lens finding, r4/e2)."""
        bad = []
        for i, o in sorted(self.obs.items()):
            role = self._role(o)
            if (role == "new" and i < first) or (role == "old" and i >= first):
                bad.append(i)
        return bad

    def _found(self) -> None:
        first = self.hi
        bad = self._contradictions(first)
        if bad:
            # FOUND needs every decisive observation to agree with the transition it names
            self.range = (self.lo, self.hi)
            self._stop("AMBIGUOUS", "non_monotone",
                       f"{self.grid.at(first - 1)[:12]} old, {self.grid.at(first)[:12]} new, but "
                       f"{len(bad)} observation(s) disagree: "
                       + ", ".join(f"{i}={self.obs[i]}" for i in bad[:8]))
            return
        self.first = first
        self.boundary = ("feature" if self.spec.direction == "direct" and self.lo_obs == "FA"
                         else "strict")
        if self.policy["cap"]:
            self._stop("FLIPS_AT", "steering_risk",
                       "the outcome flips here, but the reproducer may steer on the build ("
                       + "; ".join(self.steering)[:200] + ")")
        elif self.boundary == "feature" and self.present_since:
            self._stop("PRESENT_SINCE", "feature_boundary",
                       f"{self.grid.at(first)[:12]} is the first commit where the claim runs and "
                       f"it is observed new there; {self.grid.at(first - 1)[:12]} has the "
                       "feature absent: present since then, possibly older")
        else:
            self._stop("FOUND", "", f"{self.grid.at(first - 1)[:12]} observed old, "
                                    f"{self.grid.at(first)[:12]} observed new")

    # ------------------------------------------------------------------------- result
    def result(self) -> dict:
        g, s = self.grid, self.spec
        first = None
        if self.first is not None:
            sha = g.at(self.first)
            subj = ""
            if self.subject_of is not None:
                try:
                    subj = str(self.subject_of(sha))[:200]
                except (ValueError, OSError):
                    subj = ""
            first = {"sha": sha, "subject": subj, "idx": self.first}

        def pt(i):
            return None if i is None else {"sha": g.at(i), "idx": i}
        return {
            "schema": BISECT_SCHEMA if self.present_since else BISECT_SCHEMA_V1,
            "status": self.status, "reason": self.reason,
            "direction": s.direction, "cap": s.cap, "bound_moves": s.bound_moves,
            "reps": s.reps, "steps_used": len(self.seen), "builds_used": self.builds_used,
            "steering_risk": bool(self.policy["steering_risk"]), "steering": self.steering,
            "trusted_regress": self.trusted_regress,
            "grid": g.describe(),
            "window": {"lo_sha": g.at(s.lo), "hi_sha": g.at(s.hi) if s.hi <= g.last else "",
                       "lo_idx": s.lo, "hi_idx": s.hi, "moves": [dict(m) for m in self.moves]},
            "first": first, "boundary": self.boundary, "bounds_obs": self.bounds_obs,
            "at": pt(self.at) if self.status in ("STOPPED", "ABORTED", "BOUNDS_INVALID")
            else None,
            "range": (None if self.range is None else
                      {"lo_idx": self.range[0], "hi_idx": self.range[1],
                       "lo_sha": g.at(self.range[0]), "hi_sha": g.at(self.range[1])}),
            "steps": [dict(x) for x in self.steps],
            "skipped": [g.at(i) for i in self.skipped],
            "why": self.why,
            # recorded only when used: a default result stays the one E1/E2 recorded
            **({"lo_back": s.lo_back} if s.lo_back else {})}


def window_from_refs(grid, direction: str, *, good: str, bad: str,
                     resolve=None) -> tuple[int, int]:
    """(lo, hi) grid indices for the CLI's --good/--bad. Both refs pass builds.resolve
    (published refs only: HEAD, local branches, reflog syntax are refused) and must be on the
    grid; inverse: lo = bad (old side, R), hi = good; direct: lo = good, hi = bad."""
    if direction not in ("inverse", "direct"):
        raise ValueError("direction must be inverse or direct")
    if resolve is None:
        from . import builds
        resolve = builds.resolve
    idx = {}
    for name, ref in (("good", good), ("bad", bad)):
        sha = resolve(ref)                       # ValueError for anything unpublished
        try:
            idx[name] = grid.idx(sha)
        except KeyError:
            raise ValueError(f"--{name} {str(ref)[:50]!r} ({sha[:12]}) is not on the grid "
                             f"{grid.root[:12]}..{grid.tip[:12]}") from None
    lo, hi = ((idx["bad"], idx["good"]) if direction == "inverse"
              else (idx["good"], idx["bad"]))
    if lo >= hi:
        raise ValueError(f"the old-side bound must precede the new-side bound on the grid "
                         f"({direction}: lo {lo}, hi {hi})")
    return lo, hi


def _install_key(inst: dict) -> str:
    sha, fd = str(inst.get("sha") or ""), str(inst.get("flags_digest") or "")
    return f"{sha[:12]}-{fd[:8]}" if sha and fd else ""


def run_job(job: BisectJob, observe) -> dict:
    """Drive a job with observe(need) -> verdict entry (tests, the bisect-step adapter)."""
    while True:
        n = job.need()
        if n is None:
            return job.result()
        ref = observe(n)
        job.feed(n, classify(ref), ref)


# ----------------------------------------------------------------------------- replay
class _StepGrid:
    """Minimal grid for replay without the origin: the shas the document itself records."""

    def __init__(self, res: dict):
        self.map: dict[int, str] = {}
        w = res["window"]
        pairs = [(w["lo_idx"], w["lo_sha"]), (w["hi_idx"], w["hi_sha"])]
        pairs += [(m["from_idx"], m["from_sha"]) for m in w.get("moves") or []]
        pairs += [(m["to_idx"], m["to_sha"]) for m in w.get("moves") or []]
        pairs += [(st["idx"], st["sha"]) for st in res.get("steps") or []]
        for i, sha in pairs:
            if isinstance(i, bool) or not isinstance(i, int) or not isinstance(sha, str):
                raise ValueError("replay: bad idx/sha")
            if self.map.setdefault(i, sha) != sha:
                raise ValueError(f"replay: two shas for index {i}")
        if len(set(self.map.values())) != len(self.map):
            raise ValueError("replay: one sha at two indices")
        self.desc = res["grid"]
        self.last = int(self.desc["n"]) - 1

    def at(self, i: int) -> str:
        return self.map.get(i, f"<unrecorded:{i}>")

    def describe(self) -> dict:
        return dict(self.desc)


def _ref_from_step(st: dict) -> dict:
    """The verdict entry a recorded step stands for (enough to re-feed it identically)."""
    if not st["verdict"] and not st["build_class"]:
        return {}
    return {"verdict": st["verdict"], "build_error_class": st["build_class"],
            "cached_negative": bool(st["cached_negative"]),
            "install": {"cached": not st["fresh_build"], "key": st["install_key"],
                        "install_digest": st["install_digest"]}}


_REPLAY_KEYS = ("schema", "status", "reason", "direction", "cap", "bound_moves", "reps",
                "steps_used", "builds_used", "steering_risk", "steering", "trusted_regress",
                "boundary", "range", "skipped", "grid", "window", "at", "bounds_obs")


def replay_consistent(result: dict, grid=None) -> bool:
    """True when every step follows from the rules and the recorded observations: the replayed
    job asks for exactly the recorded indices in order, each obs follows from its verdict entry,
    and the replayed status, first, moves, skips and counts equal the recorded ones. With a
    grid, its identity and every recorded sha must also match it."""
    try:
        if grid is not None:
            if result["grid"] != grid.describe():
                return False
            g = grid
        else:
            g = _StepGrid(result)
        if result.get("schema") not in ACCEPTED_BISECT_SCHEMAS:
            return False
        w = result["window"]
        spec = BisectSpec(result["direction"], w["lo_idx"], w["hi_idx"], cap=result["cap"],
                          bound_moves=result.get("bound_moves", 2), reps=result.get("reps", 3),
                          lo_back=result.get("lo_back", 0))
        job = BisectJob(spec, g, steering=result.get("steering") or (),
                        trusted_regress=result["trusted_regress"],
                        present_since=result["schema"] == BISECT_SCHEMA)
        for st in result["steps"]:
            n = job.need()
            if n is None or n.idx != st["idx"] or n.sha != st["sha"]:
                return False
            ref = _ref_from_step(st)
            if ref and classify(ref) != st["obs"]:
                return False
            job.feed(n, st["obs"], ref)
            if job.steps[-1] != st:
                return False
        if job.need() is not None:
            return False
        new = job.result()
        if any(new[k] != result.get(k) for k in _REPLAY_KEYS) or (
                new.get("lo_back", 0) != result.get("lo_back", 0)):
            return False
        a, b = new["first"], result.get("first")
        if (a is None) != (b is None) or (a is not None and (a["sha"], a["idx"]) != (
                b["sha"], b["idx"])):
            return False
        return new["steps"] == result["steps"]
    except (KeyError, TypeError, ValueError, IndexError, AttributeError):
        return False


def _bisects(doc: dict) -> list[tuple[str, dict]]:
    cvm = doc.get("claimed_vs_measured")
    out = []
    if isinstance(cvm, dict):
        for k in CHECK_KEYS:
            b = (cvm.get(k) or {}).get("bisect") if isinstance(cvm.get(k), dict) else None
            if isinstance(b, dict):
                out.append((k, b))
    return out


def _regress_mode(claim) -> bool:
    if not isinstance(claim, dict):
        return False
    rep = claim.get("reproducer") or {}
    if isinstance(rep, dict) and rep.get("mode"):
        return rep.get("mode") == "regress"
    return (claim.get("oracle") or {}).get("compare") == "regress"


def _exempt_claim(claim) -> bool:
    """The claim side of the steering exemption (verify.steering_exempt on the check path,
    D-H25 as amended by E1.1 round 5, F2): a regress-mode claim whose provenance is full. With
    partial or absent provenance some SQL is the claim's own (a K3-asym gate step appended to
    a committer test), so the premise 'the harness chose the SQL' fails and the cap holds."""
    if not _regress_mode(claim):
        return False
    from . import verdict                  # verdict imports verify imports bisect
    return verdict.provenance_level(claim) == "full"


def steering_trusted(claim, flag) -> bool:
    """The trusted_regress value a BisectJob takes: the command-line flag AND a regress-mode
    claim with full provenance (_exempt_claim; verify.steering_exempt on the check path). The
    flag alone never lifts the steering cap of a default-mode (reporter) claim, nor of a
    regress-mode claim whose provenance is partial or absent. Every caller that builds a
    BisectJob for a claim goes through this (verify.run_bisect, calib/e2_run.build_jobs)."""
    if flag is not True and flag is not False:
        raise ValueError("trusted_regress must be a bool from the command line")
    return flag and _exempt_claim(claim)


def rerun_plan(doc: dict, *, trusted_regress: bool = False, grid=None) -> dict:
    """What a bisect rerun of a verdict document re-measures (design 4.5, 8.4): replay_consistent
    on every recorded bisect, then the endpoints and the final pair. trusted_regress is the
    rerun's own command-line flag; the document's value is only compared against it. A
    document run trusted (any bisect or the options say so, or the claim is regress mode)
    without the flag now gives claim_refused: never a silent default-mode rerun. Pass the
    registered grid: without it a sha edited consistently in the document is not seen."""
    if trusted_regress is not True and trusted_regress is not False:
        raise ValueError("trusted_regress must be a bool from the command line")
    if not schema_accepted(doc):
        raise ValueError(f"not a {' or '.join(ACCEPTED_VERDICT_SCHEMAS)} document")
    bis = _bisects(doc)
    opts = doc.get("options") if isinstance(doc.get("options"), dict) else {}
    claim = ((doc.get("claim") or {}).get("document") if isinstance(doc.get("claim"), dict)
             else None)
    doc_trusted = (any(b.get("trusted_regress") is True for _, b in bis)
                   or opts.get("trusted_regress") is True or _regress_mode(claim))
    if doc_trusted and not trusted_regress:
        return {"status": "claim_refused", "trusted_regress": False, "bisects": [],
                "why": "the document was measured with --trusted-regress (or is a regress-mode "
                       "claim); a rerun without the flag is refused, never run in default mode"}
    plans = []
    for key, b in bis:
        # a bisect recorded as trusted on a claim that is not exempt (not regress mode, or
        # provenance not full) was never capped by the rule steering_trusted states: its FOUND
        # does not follow from the rules
        ok = (replay_consistent(b, grid=grid)
              and not (b.get("trusted_regress") is True and not _exempt_claim(claim)))
        pts = []
        if ok:
            w = b["window"]
            lo_sha, hi_sha = w["lo_sha"], w["hi_sha"]
            for m in w["moves"]:
                if m["side"] == "lo":
                    lo_sha = m["to_sha"]
                else:
                    hi_sha = m["to_sha"]
            pts = [lo_sha, hi_sha]
            f = b.get("first")
            if f:
                prev = [st["sha"] for st in b["steps"] if st["idx"] == f["idx"] - 1]
                pts += prev[:1] + [f["sha"]]
            pts = list(dict.fromkeys(pts))
        plans.append({"key": key, "replay_consistent": ok, "remeasure": pts})
    return {"status": "ok", "trusted_regress": trusted_regress, "bisects": plans, "why": ""}
