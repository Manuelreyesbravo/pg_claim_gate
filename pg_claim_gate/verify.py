# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Claim -> builds -> N repetitions -> per-build verdicts -> claimed vs measured.

The words are fixed by contract.md section 3. Nothing here reads an oracle's mind: per-build
verdicts come only from oracles.evaluate() (or oracles.cross_version() for cross_version
claims), and every rule that turns them into "claimed vs measured" is in this file.

Build list (``targets``), in this order, de-duplicated by commit:

* the default matrix: master and REL_19_STABLE down to REL_14_STABLE, resolved to the
  origin's tips when the check starts;
* ``claimed.blame`` X and its first parent X^ (labels ``blame`` and ``blame^``);
* ``claimed.fixed_by`` F and F^ (labels ``fixed_by`` and ``fixed_by^``).

``branches`` restricts the list: each token is one of those labels, a branch name, or any
published ref (a sha), which becomes a target of its own.

Per build: REPRODUCED (fired in all N), NOT_REPRODUCED (in none), FLAKY(k/n), or
INCONCLUSIVE(reason) when any repetition could not decide. A build that does not build is
INCONCLUSIVE(setup_error) for that build; a build whose install lock times out while it is
held for the runs is INCONCLUSIVE(build_infra), and the other builds still get verdicts.
N = 3 for sql.

Flavor ``auto`` measures every target on the cassert build and, for crash claims, also on the
sanitizer build (entries carry ``flavor``); other flavors measure one build per target.

Evidence classes are per repetition (OracleOutcome.evidence_class, with a superuser run
downgraded to symptom unless the run was started with --trusted-regress); verdict.py derives
the summary class from them, never from the oracle kind alone.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import inspect
import json
import os
import shutil
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from . import builds, oracles, psqlguard, run
from . import bisect as bisect_mod
from . import patches as patches_mod
from . import specparse
from .runner_inner import SpecError

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCHEMA_PATH = os.path.join(ROOT, "claim.schema.json")
DEFAULT_MATRIX = ["master"] + [f"REL_{n}_STABLE" for n in range(19, 13, -1)]
REPS = {"sql": 3, "isolation": 10}
# design-e2 4.2, e2-status 3.4: the first first-parent master commit whose committer date is on
# or after 2023-01-01 (the K1e2 grid root)
REGISTERED_GRID_ROOT = "d747dc85aec5"
ROLE_LABELS = ("blame", "blame^", "fixed_by", "fixed_by^")
BUILD_SLOTS = 2          # the build lane (compila) runs two builds at once; a third waits
BRANCH_TIP_RE = re.compile(r"^(?:master|REL_\d+_STABLE)$")
DEFAULT_CONTRIB = tuple(getattr(builds, "DEFAULT_CONTRIB", ("amcheck", "pg_visibility")))
_CONTRIB_NAME_RE = re.compile(r"^[a-z0-9_]{1,64}$")
# log_line_prefix '%m [%p] ' (runner_inner.py): timestamp and pid change on every run
_LOG_PREFIX_RE = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)? \S+ \[\d+\] ", re.M)
# The runner's per-run tokens in the log: the anchor statements' (runner_inner.anchor_text) and,
# since round 16c, the window-end sentinels' (runner_inner.sentinel_text: pcg-end-<token>-<label>;
# round 16d, verify-r16c seal V2). The marker nonce (psql \echo, client side) and the corruption
# phase's row token (after the steps window) never reach log_steps.
_ANCHOR_RE = re.compile(r"pcg-(a|end)-[0-9a-f]{16}-")
_RUN_DIR_RE = re.compile(r"/[^\s\"']*pcg-run-[^/\s\"']+")
_BRANCH_NAME_RE = re.compile(r"^(?:REL_?|PG_?|v)?(\d{2})(?:_STABLE)?$", re.I)


# ------------------------------------------------------------------ claim validation
def load_validator():
    """The claim validator of calib/k1_build.py (the JSON Schema subset claim.schema.json
    uses). Returns None when that file is not present."""
    path = os.path.join(ROOT, "calib", "k1_build.py")
    if not os.path.exists(path):
        return None
    import importlib.util
    spec = importlib.util.spec_from_file_location("pcg_k1_build", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.validate


def validate_claim(claim, claim_dir: str | None = None) -> list[str]:
    """Schema errors of a claim ([] = valid), then the rules the schema subset cannot say:
    an isolation reproducer must parse and pass specparse.check in its mode, and
    judge_permutations must index its permutations (specparse.check_judge; the field is for
    isolation only); with claim_dir, patches[] must load (patches.load_patches: one body
    source per entry, file sha256, unknown keys). Raises RuntimeError without a validator."""
    validate = load_validator()
    if validate is None:
        raise RuntimeError("no claim validator available (calib/k1_build.py is missing)")
    with open(SCHEMA_PATH) as f:
        schema = json.load(f)
    if not isinstance(claim, dict):
        return ["$: expected object"]
    errs = validate(claim, schema)
    if errs:
        return errs
    rep = claim.get("reproducer") or {}
    if rep.get("kind") == "isolation":
        if rep.get("steps"):
            errs.append("$.reproducer.steps: kind isolation takes its steps from the spec")
        errs += isolation_errors(claim)
    else:
        # the per-kind rule the schema subset cannot state: steps is required for sql and
        # cluster (an empty list is refused by the schema's minItems)
        if "steps" not in rep:
            errs.append("$.reproducer: missing steps")
        if "judge_permutations" in rep:
            errs.append("$.reproducer.judge_permutations: only for kind isolation")
        if "expected_files" in (claim.get("oracle") or {}):
            errs.append("$.oracle.expected_files: only for kind isolation")
    if claim.get("patches") and claim_dir is not None:
        try:
            patches_mod.load_patches(claim, claim_dir)
        except patches_mod.PatchLoadError as e:
            errs.append(f"$.patches: {str(e)[:300]}")
    return errs


def isolation_errors(claim: dict) -> list[str]:
    """Isolation claim rules (design-e2 5.1) in the claim validation path."""
    rep = claim.get("reproducer") or {}
    text = rep.get("spec")
    if not isinstance(text, str) or not text.strip():
        return ["$.reproducer.spec: an isolation reproducer needs the spec text"]
    try:
        spec = specparse.parse(text)
    except specparse.SpecError as e:
        return [f"$.reproducer.spec: {str(e)[:300]}"]
    out = []
    g = specparse.check(spec, mode=run.reproducer_mode(claim))
    if not g.ok:
        out.append(f"$.reproducer.spec: {g.reason[:300]}")
    j = specparse.check_judge(rep.get("judge_permutations"), spec)
    if not j.ok:
        out.append(f"$.reproducer.judge_permutations: {j.reason[:300]}")
    ef = (claim.get("oracle") or {}).get("expected_files")
    if ef is not None and not (isinstance(ef, dict) and ef and all(
            isinstance(k, str) and isinstance(x, str) for k, x in ef.items())):
        out.append("$.oracle.expected_files: a non-empty object of file name -> text")
    return out


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def canonical_sha256(obj) -> str:
    return sha256_bytes(json.dumps(obj, sort_keys=True, separators=(",", ":"),
                                   ensure_ascii=False).encode("utf-8"))


# ------------------------------------------------------------------ branch names
def normalize_branch(name: str) -> str:
    """'master', 'HEAD', 'REL_18_STABLE', 'REL18', 'PG18', '18' -> master / REL_18_STABLE.
    Anything else is returned unchanged (and will not match a matrix build)."""
    n = (name or "").strip()
    if n.lower() in ("master", "head", "origin/master"):
        return "master"
    if n.startswith("origin/"):
        n = n[len("origin/"):]
    m = _BRANCH_NAME_RE.match(n)
    if m:
        return f"REL_{int(m.group(1))}_STABLE"
    return n


# ------------------------------------------------------------------ targets
@dataclass
class Target:
    labels: list[str]
    refs: list[str]
    sha: str = ""
    error: str = ""                     # set when the ref does not resolve


@dataclass
class PatchedTarget:
    """A patched build (design-e2 6.7): the base commit sha plus the applied tree P. Two
    patched targets are one build only when both sha and tree are equal, and a patched
    target is never the same build as the plain sha (plan_targets dedups by sha alone)."""
    labels: list[str]
    refs: list[str]
    sha: str
    tree: str
    patch_id: str = ""
    error: str = ""

    @property
    def key(self) -> tuple[str, str]:
        return (self.sha, self.tree)


def plan_patched_targets(items: list) -> list:
    """One PatchedTarget per distinct (base sha, tree P) over the items whose apply gave a
    tree and that no gate stopped; labels patch:<id>@<branch>."""
    out, by = [], {}
    for it in items:
        tree = (it.get("apply") or {}).get("tree")
        if it.get("gate") or not tree or not it.get("base_sha"):
            continue
        lab = f"patch:{it['id']}@{it['branch']}"
        k = (it["base_sha"], tree)
        if k in by:
            by[k].labels.append(lab)
            continue
        t = PatchedTarget([lab], [it["base_sha"]], it["base_sha"], tree, it["id"])
        by[k] = t
        out.append(t)
    return out


def patch_base_label(p) -> str:
    return f"patch-base:{p.id}@{p.branch}"


def patch_base_ref(p) -> str:
    """The base a patch applies to: its base, else the tip of its branch (resolved once, at
    check time, and recorded; rerun reads the recorded sha)."""
    return p.base or normalize_branch(p.branch)


def plan_targets(claim: dict, branches: list[str] | None = None, *, resolve=None,
                 patch_list=None) -> list:
    """Ordered, sha-de-duplicated targets for a claim. resolve(ref) -> sha (builds.resolve);
    a ValueError makes that target unresolvable (it is kept and reported). patch_list (the
    claim's loaded patches) adds each patch's base as a target labelled patch-base:<id>@<br>:
    the base verdict of the same claim decides UNTESTED(base_not_reproduced)."""
    resolve = resolve or builds.resolve
    cl = claim.get("claimed") or {}
    wanted: list[tuple[str, str]] = [(b, b) for b in DEFAULT_MATRIX]
    if cl.get("blame"):
        wanted += [("blame", cl["blame"]), ("blame^", cl["blame"] + "^")]
    if cl.get("fixed_by"):
        wanted += [("fixed_by", cl["fixed_by"]), ("fixed_by^", cl["fixed_by"] + "^")]
    if branches:
        sel = []
        known = {lab: ref for lab, ref in wanted}
        for tok in branches:
            tok = tok.strip()
            if not tok:
                continue
            if tok in ROLE_LABELS:
                if tok not in known:
                    raise ValueError(f"--branches {tok}: the claim has no "
                                     f"claimed.{tok.rstrip('^')}")
                sel.append((tok, known[tok]))
                continue
            name = normalize_branch(tok)
            sel.append((name, name if name in DEFAULT_MATRIX or name.startswith("REL_")
                        else tok))
        wanted = sel
    for p in patch_list or ():
        wanted.append((patch_base_label(p), patch_base_ref(p)))
    out: list[Target] = []
    by_sha: dict[str, Target] = {}
    for label, ref in wanted:
        try:
            sha = resolve(ref)
        except ValueError as e:
            out.append(Target([label], [ref], "", str(e)[:300]))
            continue
        if sha in by_sha:
            t = by_sha[sha]
            if label not in t.labels:
                t.labels.append(label)
                t.refs.append(ref)
            continue
        t = Target([label], [ref], sha)
        by_sha[sha] = t
        out.append(t)
    return out


# ------------------------------------------------------------------ per-build verdict
def build_verdict(outcomes: list) -> tuple[str, str]:
    """(verdict, reason) from the OracleOutcomes of the N repetitions. Any undecided
    repetition makes the build INCONCLUSIVE with the first undecided reason."""
    if not outcomes:
        return "INCONCLUSIVE(not_run)", "not_run"
    undecided = [o for o in outcomes if o.fired is None]
    if undecided:
        reason = undecided[0].reason or "not_run"
        return f"INCONCLUSIVE({reason})", reason
    k, n = sum(1 for o in outcomes if o.fired), len(outcomes)
    if k == n:
        return "REPRODUCED", ""
    if k == 0:
        return "NOT_REPRODUCED", ""
    return f"FLAKY({k}/{n})", ""


def _inconclusive(reason: str) -> str:
    return f"INCONCLUSIVE({reason})"


def observed_sha256(r) -> str:
    """sha256 over what the oracles saw, from the parsed RunResult: per step its output,
    errors, lost_connection and executed flag, the differential variants, the plan guard,
    the corruption findings and the steps-window server log. Unlike RunResult.raw_sha256 it
    does not depend on which files the runner left in the run directory."""
    steps = [[s.index, s.output, s.errors, s.lost_connection, s.executed] for s in r.steps]
    log = _LOG_PREFIX_RE.sub("", r.log_steps or "")
    # per-run values the runner itself puts in the log: the token of each anchor and sentinel
    # statement and the run directory (pg_hba.conf:<line> in connection lines)
    log = _ANCHOR_RE.sub(r"pcg-\1-<token>-", log)
    log = _RUN_DIR_RE.sub("<run>", log)
    return canonical_sha256({"status": r.status, "steps": steps, "variants": r.variants,
                             "plan_guard": r.plan_guard, "corruption": r.corruption,
                             "log_steps": log, "setup_errors": r.setup_errors})


def calibration_table() -> dict:
    """oracles.CALIBRATION, the one source (P7)."""
    return dict(oracles.CALIBRATION)


def calibration_for(claim: dict) -> str | None:
    """The calibration label of the claim's oracle (set name and what it covers), or None
    when it is uncalibrated. From oracles.calibration_label, so verdict, outcomes and the
    results text say the same thing."""
    label = oracles.calibration_label(claim)
    return None if label == "uncalibrated" else label


def contrib_for(claim: dict) -> list[str]:
    """Contrib modules a claim's install needs: the corruption phase's defaults plus the
    reproducer's extensions mapped to contrib directories (and their contrib dependencies).
    Names that are not contrib modules (core, src/pl) or not valid module names are left to
    the runner, which refuses or reports them."""
    out = set(DEFAULT_CONTRIB) | set(builds.contrib_dirs(
        (claim.get("reproducer") or {}).get("extensions") or []))
    return sorted(out)


def _superuser_run(r) -> bool:
    return bool(getattr(r, "superuser_effective", False) or getattr(r, "superuser", False)
                or getattr(r, "mode", "default") == "regress")


def rep_evidence_class(r, o) -> str:
    """The evidence class of one repetition: the oracle's per-outcome class, downgraded to
    symptom when report SQL ran as superuser without --trusted-regress (P3)."""
    if o is None or o.fired is None:
        return "none"           # nothing was decided: no class (a rep that did not run)
    cls = o.evidence_class or "none"
    if (_superuser_run(r) and not getattr(r, "trusted_regress", False)
            and cls in ("self_evident", "regression")):
        return "symptom"
    return cls


def _brief_rep(r, o, rep: int) -> dict:
    return {
        "rep": rep, "status": r.status, "detail": (r.detail or "")[:500],
        "fired": None if o is None else o.fired,
        "reason": "" if o is None else o.reason,
        "evidence_class": rep_evidence_class(r, o),
        "superuser_effective": _superuser_run(r),
        "trusted_regress": bool(getattr(r, "trusted_regress", False)),
        "oracle_detail": "" if o is None else (o.detail or "")[:500],
        "server_version": r.server_version, "raw_sha256": r.raw_sha256,
        "observed_sha256": observed_sha256(r),
        "excerpts": list(r.excerpts or [])[:10], "wall_s": r.wall_s,
        "sandbox": dict(r.sandbox or {}),
        "uncorroborated_errors": len((r.evidence or {}).get("uncorroborated_errors") or []),
        "signatures": [oracles.signature(s) for s in r.steps][:200],
        # round r18: the schedule prefix replay as recorded (never judged) and the run's PGTZ
        "prefix": _brief_prefix(getattr(r, "prefix", None)),
        "pgtz": getattr(r, "pgtz", "") or "",
    }


def _brief_prefix(p) -> dict | None:
    if not isinstance(p, dict) or not p:
        return None
    return {k: p.get(k) for k in ("before", "groups", "tests", "same", "wall_s",
                                  "max_concurrent", "first_problem")} | {
        "differ": list(p.get("differ") or [])[:40],
        "psql_rc_nonzero": {t: rc for t, rc in (p.get("psql_rc") or {}).items() if rc}}


def _install_info(inst) -> dict:
    """Install facts for the verdict, without local paths (prefix, bindir, logs)."""
    m = getattr(inst, "meta", {}) or {}
    g = lambda k, d="": getattr(inst, k, d)            # noqa: E731
    return {"sha": g("sha"), "flavor": g("flavor", "cassert"), "flags": list(g("flags", [])),
            "flags_digest": g("flags_digest"), "install_digest": g("install_digest"),
            "lane": getattr(inst, "lane", ""), "server_version": m.get("server_version", ""),
            "std_rule": m.get("std_rule", ""), "contrib": list(getattr(inst, "contrib", [])),
            "cached": bool(getattr(inst, "cached", False))}


@dataclass
class Options:
    reps: int | None = None
    branches: list[str] | None = None
    flavor: str = "cassert"
    build_timeout_s: float = 880.0
    build_slots: int = BUILD_SLOTS
    limits: object = None                # sandbox.Limits override (tests)
    log: object = None                   # callable(str) for progress lines
    trusted_regress: bool = False        # only from the CLI flag, never from a document
    negative_cache: bool = True          # False: --no-negative-cache (builds.acquire_sha)
    regress_assets: bool | None = None   # None: the builds default; bisect probes pass mode
    bisect: str = "off"                  # check --bisect auto|off (direct bisect on WRONG)
    bisect_cap: int = bisect_mod.CAP_DEFAULT
    bisect_lo_back: int = 0              # bisect --lo-back N (direct only; off by default)
    grid_root: str = ""                  # "" = REGISTERED_GRID_ROOT
    grid_tip: str = ""                   # "" = the measured master tip (check), hi ref (bisect)
    grid: object = None                  # a grid.Grid (tests, or one the CLI loaded)
    subject_of: object = None            # sha -> commit subject (default grid.subject)
    patch_backend: str | None = None     # --patch-backend, argv only (patches.trust_gate)
    pstate: str = ""                     # patch state dir ("" = $PCG_HOME/pstate)
    # only from the CLI flag a calibration runner passes when its --calib-unsourced-ok waived
    # the provenance refusal (D4-K3); recorded in options of every verdict.json, no effect
    calib_unsourced_ok: bool = False
    # round r29e W4: the real L3 patched build (buildbox.patched_build on the held base). Only
    # the CLI sets it; library callers and tests pass patched_build themselves or get not_run
    l3_build: bool = False


@dataclass
class Measured:
    targets: list = field(default_factory=list)
    builds: list = field(default_factory=list)       # dicts, in target order
    runs: dict = field(default_factory=dict)         # sha -> [RunResult]
    wall_s: float = 0.0


def _accepts(fn, name: str) -> bool:
    try:
        return name in inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False


def _precheck(claim: dict, trusted_regress: bool = False) -> str:
    """A claim the harness refuses never needs a build: run.build_spec() with a dummy
    install gives the same refusal run_claim() would give on every build."""
    kw = {"trusted_regress": trusted_regress} if _accepts(run.build_spec,
                                                          "trusted_regress") else {}
    try:
        run.build_spec(claim, run.LocalInstall("/nonexistent/bin"), "precheck", **kw)
    except SpecError as e:
        return str(e)
    if (run.reproducer_mode(claim) == "regress" and not trusted_regress
            and not kw):
        # the runner side does not refuse yet: refuse here (regress runs as superuser)
        return "regress mode is reserved for harness-extracted claims (--trusted-regress)"
    return ""


def _default_ensure(claim: dict, opts: "Options"):
    contrib = contrib_for(claim)
    exts = [str(e) for e in (claim.get("reproducer") or {}).get("extensions") or []]
    extra = {"extensions": exts} if _accepts(builds.ensure_install, "extensions") else {}

    if _accepts(builds.ensure_install, "negative_cache"):
        extra["negative_cache"] = bool(opts.negative_cache)

    def ensure(sha, flavor=None):
        return builds.ensure_install(sha, flavor=flavor or _base_flavor(opts.flavor),
                                     contrib=contrib, timeout_s=opts.build_timeout_s, **extra)
    return ensure


def _default_acquire(claim: dict, opts: "Options", extra_contrib=()):
    """acquire(sha, flavor) -> context manager yielding an install that is already held
    (builds.acquire_sha: the hit is re-checked under the shared lock, so an lru_gc between the
    cache check and the runs cannot evict it)."""
    contrib = sorted(set(contrib_for(claim)) | set(extra_contrib))
    exts = [str(e) for e in (claim.get("reproducer") or {}).get("extensions") or []]
    kw = {"negative_cache": bool(opts.negative_cache)}
    if opts.regress_assets is not None:
        kw["regress_assets"] = bool(opts.regress_assets)
    if opts.grid is not None:
        # design-e2 9.4: a miss builds in the pool tree nearest by grid index (builds.pick_tree;
        # while the tree-B gate is closed that is the lane's one tree)
        kw["grid"] = opts.grid

    def acquire(sha, flavor):
        return builds.acquire_sha(sha, flavor=flavor, contrib=contrib, extensions=exts,
                                  timeout_s=opts.build_timeout_s, **kw)
    return acquire


def _default_run_one(opts: "Options"):
    kw = {"limits": opts.limits}
    if _accepts(run.run_claim, "trusted_regress"):
        kw["trusted_regress"] = opts.trusted_regress
    if _accepts(run.run_claim, "calib_unsourced_ok"):      # round 16c (oracles.harness_chose_sql)
        kw["calib_unsourced_ok"] = bool(opts.calib_unsourced_ok)
    return lambda c, inst, rep: run.run_claim(c, inst, rep=rep, **kw)


def _base_flavor(flavor: str) -> str:
    return "cassert" if flavor == "auto" else flavor


def flavors_for(claim: dict, flavor: str) -> list[str]:
    """Builds per target: one of the given flavor, or for 'auto' cassert plus san for crash
    claims (a sanitizer sees memory errors an assert build survives)."""
    if flavor != "auto":
        return [flavor]
    if (claim.get("oracle") or {}).get("kind") == "crash":
        return ["cassert", "san"]
    return ["cassert"]


def measure(claim: dict, opts: Options, *, ensure=None, run_one=None, resolve=None,
            hold=None, targets=None, acquire=None) -> Measured:
    """Build every target, run the claim N times on each, evaluate each run.

    Default (no ensure, no hold given): acquire(sha, flavor) = builds.acquire_sha, a context
    manager whose install is already held when it is handed out and stays held until the
    target's runs end, so an lru_gc cannot evict it between the cache check and the runs.
    With ensure (tests, the scheduler's executor) the E1 path stays: ensure(sha) or
    ensure(sha, flavor="san"), then hold(inst) around the runs. The default build asks for
    the contrib modules the claim's reproducer.extensions need (contrib_for), not only the
    corruption defaults, and passes opts.negative_cache (--no-negative-cache)."""
    say = opts.log or (lambda s: None)
    default_build = acquire is None and ensure is None
    if acquire is None and ensure is None and hold is None:
        acquire = _default_acquire(claim, opts)
    ensure = ensure or _default_ensure(claim, opts)
    run_one = run_one or _default_run_one(opts)
    hold = hold or builds.hold
    t0 = time.monotonic()
    kind = (claim.get("reproducer") or {}).get("kind", "sql")
    n = opts.reps or REPS.get(kind, 3)
    m = Measured()
    m.targets = targets if targets is not None else plan_targets(claim, opts.branches,
                                                                 resolve=resolve)
    if (default_build or acquire is not None) and any(isinstance(t, PatchedTarget)
                                                      for t in m.targets):
        # design-e2 6: a patch never goes through builds (acquire_sha/ensure_install build
        # and run binaries on the host); patched installs come from patched_build (L3) only
        raise ValueError("patched targets never go through acquire_sha or ensure_install")
    flavors = flavors_for(claim, opts.flavor)
    primary = _base_flavor(opts.flavor)
    entries = {}
    for t in m.targets:
        for fl in flavors:
            entries[(id(t), fl)] = {
                "labels": t.labels, "refs": t.refs, "sha": t.sha, "flavor": fl,
                "install": None, "build_error": "", "build_error_class": "", "build_s": 0.0,
                "runs_s": 0.0, "reps": [], "verdict": "", "reason": "", "fired": None,
                "cached_negative": False}
            if isinstance(t, PatchedTarget):
                entries[(id(t), fl)]["tree"] = t.tree
    refused = _precheck(claim, opts.trusted_regress)
    pending = []
    for (tid, fl), e in entries.items():
        t = next(x for x in m.targets if id(x) == tid)
        if t.error:
            e["build_error"], e["build_error_class"] = t.error, "unresolved"
            e["verdict"], e["reason"] = _inconclusive("setup_error"), "setup_error"
        elif refused:
            e["verdict"], e["reason"] = _inconclusive("setup_error"), "setup_error"
            e["build_error"] = "NOT BUILT: the claim is refused before running: " + refused
            e["build_error_class"] = "claim_refused"
        else:
            pending.append((t, fl))

    def _build(t, fl):
        # L1 only (trusted shas): a BuildError's log tail is ours to quote. Patched (L3)
        # builds never come here: patched_build() records hashes and classes only (2.8).
        tb = time.monotonic()
        cm = None
        try:
            if acquire is not None:
                cm = acquire(t.sha, fl)
                inst = cm.__enter__()
            else:
                inst = ensure(t.sha) if fl == primary else ensure(t.sha, flavor=fl)
            return t, fl, inst, None, time.monotonic() - tb, cm
        except builds.BuildError as ex:          # the sha itself does not build
            return t, fl, None, ("build_failed", f"{ex.stage}: {ex.log_tail[-600:]}",
                                 bool(getattr(ex, "cached", False))), \
                time.monotonic() - tb, None
        except builds.BuildTimeout as ex:        # the build's time budget ran out
            return t, fl, None, ("build_timeout", f"{ex.stage}: {ex.reason}", False), \
                time.monotonic() - tb, None
        except builds.BuildInfraError as ex:     # the machine failed: retry, never a skip
            return t, fl, None, ("build_infra", f"{ex.stage}: {ex.reason}", False), \
                time.monotonic() - tb, None
        except ValueError as ex:
            return t, fl, None, ("bad_ref", str(ex)[:600], False), time.monotonic() - tb, \
                None

    with ThreadPoolExecutor(max_workers=max(1, min(opts.build_slots, BUILD_SLOTS))) as ex:
        futs = [ex.submit(_build, t, fl) for t, fl in pending]
        for fut in as_completed(futs):
            t, fl, inst, err, bs, cm = fut.result()
            e = entries[(id(t), fl)]
            tag = f"{t.sha[:12]} {','.join(t.labels)}" + ("" if fl == primary else f" [{fl}]")
            e["build_s"] = round(bs, 1)
            if err:
                e["build_error_class"], e["build_error"], e["cached_negative"] = err
                why = {"build_timeout": "timeout", "build_infra": "build_infra"}.get(
                    err[0], "setup_error")
                e["verdict"], e["reason"] = _inconclusive(why), why
                # round r17g: a machine failure names its cause on the same line (kit.log)
                cause = " ".join(str(err[1]).split())[:220] if err[0] == "build_infra" else ""
                say(f"build {tag}: {err[0]} ({bs:.0f}s)" + (f" -- {cause}" if cause else ""))
                continue
            e["install"] = _install_info(inst)
            say(f"build {tag}: ok ({bs:.0f}s"
                f"{', cached' if e['install']['cached'] else ''})")
            tr = time.monotonic()
            results, outcomes = [], []
            try:
                with (_held(cm) if cm is not None else hold(inst)):
                    for rep in range(n):
                        r = run_one(claim, inst, rep)
                        o = oracles.evaluate(claim, r)
                        results.append(r)
                        outcomes.append(o)
                        e["reps"].append(_brief_rep(r, o, rep))
                        say(f"  run {tag} rep {rep}: {r.status} fired={o.fired} "
                            f"{o.reason} ({r.wall_s:.1f}s)")
                        if r.status == "setup_error" and not r.sandbox:
                            break                # refused before the sandbox: deterministic
            except builds.BuildInfraError as ex:         # BuildTimeout included
                # the install lock was not granted in time (a rebuild holds it), or the
                # machine failed: not the claim's fault; the other targets still get verdicts.
                # BuildTimeout is INCONCLUSIVE(timeout) (cross-package interface), any other
                # machine failure INCONCLUSIVE(build_infra).
                why = "timeout" if isinstance(ex, builds.BuildTimeout) else "build_infra"
                e["runs_s"] = round(time.monotonic() - tr, 1)
                e["build_error_class"] = "build_timeout" if why == "timeout" else "build_infra"
                e["build_error"] = (f"install lock: {getattr(ex, 'stage', '')}: "
                                    f"{getattr(ex, 'reason', '') or type(ex).__name__}")[:600]
                e["verdict"], e["reason"] = _inconclusive(why), why
                e["fired"] = sum(1 for o in outcomes if o.fired)
                say(f"  hold {tag}: {type(ex).__name__} -> INCONCLUSIVE({why})")
                continue
            m.runs[t.sha if fl == primary else f"{t.sha}@{fl}"] = results
            e["runs_s"] = round(time.monotonic() - tr, 1)
            e["verdict"], e["reason"] = build_verdict(outcomes)
            e["fired"] = sum(1 for o in outcomes if o.fired)
    m.builds = [entries[(id(t), fl)] for t in m.targets for fl in flavors]
    m.wall_s = round(time.monotonic() - t0, 1)
    return m


@contextlib.contextmanager
def _held(cm):
    """The runs of a target acquired through acquire_sha: the lock taken at build time is
    released when the runs end (also when they raise)."""
    try:
        yield
    finally:
        cm.__exit__(None, None, None)


# ------------------------------------------------------------------ claimed vs measured
def _by_label(m: Measured) -> dict:
    """label -> entry; with --flavor auto the primary (cassert) entry of a target wins (it
    comes first in m.builds), so blame/fixed_by and branch lists use one flavor."""
    out = {}
    for e in m.builds:
        for lab in e["labels"]:
            out.setdefault(lab, e)
    return out


def steering_flags(claim: dict) -> list[str]:
    """psqlguard.steering_scan over the reproducer (P6): reasons the reproducer may read the
    server version or probe features/catalog, so its outcome can be steered by the build.
    Returns ["steering scan not available"] when the guard has no scan, so a CONFIRMED is
    never given without the scan having run."""
    scan = getattr(psqlguard, "steering_scan", None)
    if scan is None:
        return ["steering scan not available in this build of the tool"]
    return list(scan(claim.get("reproducer") or {}) or [])


def _commit_check(lab: dict, x: str, xp: str, *, bug_at: str, clean_at: str,
                  kind: str, steering: list | None = None, cap: bool = True) -> dict:
    """Shared rule for blame and fixed_by. bug_at must be REPRODUCED and clean_at
    NOT_REPRODUCED for CONFIRMED; the opposite observation at either end is WRONG.
    CONFIRMED means "the reproducer's outcome flips at X", not "X caused the bug". When the
    steering scan flagged the reproducer (it reads the version or probes features), the best
    status is FLIPS_AT with steering_risk=true: a reproducer can branch on the build. cap=False
    (steering_exempt: a --trusted-regress claim whose provenance is full, i.e. a
    harness-extracted committer test) records steering_risk but keeps CONFIRMED."""
    a, b = lab.get(bug_at), lab.get(clean_at)
    va = a["verdict"] if a else "NOT RUN"
    vb = b["verdict"] if b else "NOT RUN"
    res = {"claimed": x, "measured": {bug_at: va, clean_at: vb}, "status": "UNTESTED",
           "why": ""}
    if a is None or b is None:
        res["why"] = f"{bug_at if a is None else clean_at} was not in the build list"
        return res
    if va == "REPRODUCED" and vb == "NOT_REPRODUCED":
        if steering and cap:
            res["status"] = "FLIPS_AT"
            res["steering_risk"] = True
            res["steering"] = list(steering)[:10]
            res["why"] = (f"reproduced at {bug_at}, not at {clean_at}; the reproducer may "
                          f"steer on the build ({'; '.join(steering)[:200]})")
            return res
        res["status"] = "CONFIRMED"
        res["steering_risk"] = bool(steering)
        res["why"] = (f"reproduced at {bug_at}, not at {clean_at} (the reproducer's outcome "
                      f"flips at this commit)")
        if steering:
            res["steering"] = list(steering)[:10]
            res["why"] += ("; steering scan flagged it, not capped: --trusted-regress "
                           "(harness-extracted committer tests)")
        return res
    wrong = []
    if vb == "REPRODUCED":
        wrong.append(f"it also reproduces at {clean_at}")
    if va == "NOT_REPRODUCED":
        wrong.append(f"it does not reproduce at {bug_at}")
    if wrong:
        res["status"] = "WRONG"
        res["why"] = "; ".join(wrong)
        if kind == "blame":
            res["first_bad_commit"] = None
            res["bisect"] = "NOT RUN"
        return res
    res["why"] = f"undecided: {bug_at}={va}, {clean_at}={vb}"
    return res


def trusted_regress_claim(claim: dict, m: "Measured") -> bool:
    """D-H25: a regress-mode claim whose every run was started with --trusted-regress (the
    RunResult attribute run.py sets from the CLI flag, never from a document)."""
    runs = [r for rs in m.runs.values() for r in rs]
    return (run.reproducer_mode(claim) == "regress" and bool(runs)
            and all(getattr(r, "trusted_regress", False) is True for r in runs))


def harness_chose_sql(claim: dict, m: "Measured") -> bool:
    """The one predicate behind both --trusted-regress exemptions: the steering cap (P6,
    D-H25 as amended in round 4, F2) and the superuser evidence-class rule (P3). True only
    when trusted_regress_claim (every run started with --trusted-regress) AND provenance
    coverage is "full" (verdict.provenance_coverage: every reporter-written element
    harness-verified against the git source, and the reproducer exactly the harness's own
    extraction of the committer test, NEW-PROV-1). Both exemptions rest on the premise that
    the committer, not the report, wrote and selected the SQL; with partial or absent
    provenance some of it is the claim's own (a K3-asym gate step appended to a committer
    test, a dropped or truncated step), so the P6 cap holds (FLIPS_AT, never CONFIRMED) and
    superuser runs keep the symptom class."""
    if not trusted_regress_claim(claim, m):
        return False
    from . import verdict                  # verdict imports verify: import at call time
    return verdict.provenance_level(claim) == "full"


def steering_exempt(claim: dict, m: "Measured") -> bool:
    """P6 exemption from the steering cap: harness_chose_sql (shared with P3)."""
    return harness_chose_sql(claim, m)


def superuser_exempt(claim: dict, m: "Measured") -> bool:
    """P3 exemption of superuser runs from the symptom class: harness_chose_sql (shared
    with P6)."""
    return harness_chose_sql(claim, m)


_PINNED_RE = re.compile(r"^[0-9a-f]{7,40}$")


def pinned_commits(claim: dict) -> set:
    """Commit shas a cross_version claim names as keys of oracle.expect_by_branch (round r27,
    decision 1): the claim pins its expected outputs to those commits, so the builds labelled
    with exactly that sha are scope builds like master and REL_*. Only those keys: a sha in
    claimed.affected_branches alone, or a blame/bisect/patch label, never enters."""
    orc = claim.get("oracle") or {}
    if orc.get("kind") != "cross_version":
        return set()
    return {k.strip() for k in (orc.get("expect_by_branch") or {})
            if isinstance(k, str) and _PINNED_RE.match(k.strip())}


def is_scope_label(lab: str, pinned: set) -> bool:
    """A build label that names a branch scope: master, REL_*, or a commit the claim pins."""
    return lab == "master" or lab.startswith("REL_") or lab in pinned


def _branch_lists(claim: dict, m: Measured, steering: list | None = None) -> dict:
    """Branch scope. P6 (A04): a reproducer the steering scan flags can choose the branches
    it reproduces on, so a split between branch tips is then the report's: steering_risk is
    set, scope_evidence_class is symptom and the summary says so."""
    cl = claim.get("claimed") or {}
    aff_raw = list(cl.get("affected_branches") or [])
    una_raw = list(cl.get("unaffected_branches") or [])
    aff = [normalize_branch(b) for b in aff_raw]
    una = [normalize_branch(b) for b in una_raw]
    lab = _by_label(m)
    pinned = pinned_commits(claim)
    measured = {b: lab[b]["verdict"] for b in lab if is_scope_label(b, pinned)}
    rep = [b for b, v in measured.items() if v == "REPRODUCED"]
    notrep = [b for b, v in measured.items() if v == "NOT_REPRODUCED"]
    steering = list(steering or [])
    split = bool(rep) and bool(notrep)
    summary = _branch_summary(aff, rep, notrep)
    if steering and split:
        summary += ("; branch scope may be steered (the reproducer reads the version or "
                    "probes): symptom")
    return {
        "measured": measured,
        "claimed_affected": aff, "claimed_unaffected": una,
        "confirmed": [b for b in aff if b in rep],
        "claimed_but_not_reproduced": [b for b in aff if b in notrep],
        "reproduced_but_not_claimed": [b for b in rep if b not in aff],
        "claimed_unaffected_but_reproduced": [b for b in una if b in rep],
        "claimed_not_measured": [b for b in aff + una if b not in measured],
        "undecided": [b for b, v in measured.items()
                      if v not in ("REPRODUCED", "NOT_REPRODUCED")],
        "summary": summary,
        "steering_risk": bool(steering), "steering": steering[:10],
        "scope_evidence_class": "symptom" if steering and split else None,
    }


def _branch_summary(aff, rep, notrep) -> str:
    if not aff:
        return f"claimed no branches; reproduces on {len(rep)} of {len(rep) + len(notrep)} " \
               f"decided"
    return f"claimed {len(aff)} branch(es), reproduces on {len(rep)} of " \
           f"{len(rep) + len(notrep)} decided"


def claimed_vs_measured(claim: dict, m: Measured) -> dict:
    cl = claim.get("claimed") or {}
    lab = _by_label(m)
    out = {}
    steering = steering_flags(claim)
    # D-H25: the scan runs and is recorded on every claim; it caps blame/fixed_by at FLIPS_AT
    # unless the claim is exempt (steering_exempt: --trusted-regress AND full provenance).
    # One rule, psqlguard.steering_policy, fed the exemption.
    policy = getattr(psqlguard, "steering_policy", None)
    trusted = steering_exempt(claim, m)
    cap = (policy(steering, trusted_regress=trusted)["cap"] if policy is not None
           else bool(steering))
    if cl.get("blame"):
        out["blame"] = _commit_check(lab, cl["blame"], cl["blame"] + "^", bug_at="blame",
                                     clean_at="blame^", kind="blame", steering=steering,
                                     cap=cap)
    else:
        out["blame"] = {"status": "UNTESTED", "why": "the claim names no blame commit"}
    if cl.get("fixed_by"):
        out["fixed_by"] = _commit_check(lab, cl["fixed_by"], cl["fixed_by"] + "^",
                                        bug_at="fixed_by^", clean_at="fixed_by",
                                        kind="fixed_by", steering=steering, cap=cap)
    else:
        out["fixed_by"] = {"status": "UNTESTED", "why": "the claim names no fix commit"}
    out["branches"] = _branch_lists(claim, m, steering)
    # the items come from patch_items (verdict.check passes them to make_doc); without
    # them the patches were not verified, which this says
    out["patches"] = {"status": "NOT RUN" if claim.get("patches") else "NONE",
                      "why": "patch items were not computed" if claim.get("patches") else
                      "the claim carries no patches"}
    return out


def cross_version_outcome(claim: dict, m: Measured) -> dict | None:
    """Claim-level cross_version oracle over the branch-named builds (None for other
    oracles). Builds are keyed by their branch label; round r27: also by a commit sha the
    claim pins in oracle.expect_by_branch (pinned_commits)."""
    if (claim.get("oracle") or {}).get("kind") != "cross_version":
        return None
    pinned = pinned_commits(claim)
    per = {}
    for e in m.builds:
        runs = m.runs.get(e["sha"])
        if runs is None:
            continue
        for lab in e["labels"]:
            if is_scope_label(lab, pinned):
                per[lab] = runs
    cv = oracles.cross_version(claim, per)
    # P6 (A04): a reproducer that reads the version or probes features chooses which branch
    # shows what, so a flagged cross_version outcome is the report's: symptom, steering_risk
    steering = steering_flags(claim)
    cv["steering_risk"] = bool(steering)
    cv["steering"] = steering[:10]
    if steering and cv.get("evidence_class") not in ("symptom", "none"):
        cv["evidence_class"] = "symptom"
    if steering:
        cv["detail"] = (cv.get("detail", "") + "; steering_risk: the reproducer may steer on "
                        f"the build ({'; '.join(steering)[:160]}): symptom")
    return cv


def apply_cross_version(claim: dict, m: Measured) -> dict | None:
    """Run the claim-level cross_version oracle and give each branch build the verdict it
    implies: REPRODUCED when the branch behaves as claimed (expect_by_branch match, or
    differs from the reference), NOT_REPRODUCED when it does not, INCONCLUSIVE otherwise.
    The reference branch and non-branch builds keep INCONCLUSIVE(not_run) with their
    signature: one build alone cannot decide a cross-version claim."""
    cv = cross_version_outcome(claim, m)
    if cv is None:
        return None
    base = (oracles.SUPERUSER_UNTRUSTED if cv.get("reason") == oracles.SUPERUSER_UNTRUSTED
            else "not_run")                 # round 16b (hardening-e1.md 20.1)
    for e in m.builds:
        if e["install"] is None:
            continue
        e["verdict"], e["reason"] = _inconclusive(base), base
        for lab in e["labels"]:
            if lab in cv["signatures"]:
                e["signature"] = cv["signatures"][lab]
            pb = cv["per_branch"].get(lab)
            if not pb:
                continue
            got = pb.get("match", pb.get("differs"))
            if got is True:
                e["verdict"], e["reason"] = "REPRODUCED", ""
            elif got is False:
                e["verdict"], e["reason"] = "NOT_REPRODUCED", ""
    return cv


# ------------------------------------------------------------------ bisect (design-e2 4.5)
BISECT_LABEL = "bisect:"


def is_bisect_entry(e: dict) -> bool:
    """A build added only to re-measure a bisect's endpoints and final pair: it backs the
    bisect object, never the headline state or the branch lists."""
    return bool(e.get("labels")) and all(str(x).startswith(BISECT_LABEL) for x in e["labels"])


def _grid_for(opts: Options, tip: str):
    if opts.grid is not None:
        return opts.grid
    from . import grid as gridmod
    return gridmod.load_grid(opts.grid_root or REGISTERED_GRID_ROOT, tip)


def _subject_of(opts: Options):
    if opts.subject_of is not None:
        return opts.subject_of
    from . import grid as gridmod
    return gridmod.subject


def probe_entry(claim: dict, opts: Options, sha: str, cache: dict, mkw: dict) -> dict:
    """The per-build verdict entry of the claim at sha (primary flavor only): from cache when
    this check already measured it (the cap counts it all the same), else measured now. An
    INFRA entry is never served again from the cache: the job's one retry re-measures."""
    hit = cache.get(sha)
    if hit is not None and bisect_mod.classify(hit) != "INFRA":
        return hit
    import dataclasses
    o = dataclasses.replace(opts, branches=None, flavor=_base_flavor(opts.flavor),
                            log=opts.log)
    if o.regress_assets is None:
        o.regress_assets = run.reproducer_mode(claim) == "regress"   # design-e2 3.1
    t = Target([BISECT_LABEL + "probe"], [sha], sha)
    e = measure(claim, o, targets=[t], **mkw).builds[0]
    cache[sha] = e
    return e


def run_bisect(claim: dict, opts: Options, spec, grid, *, trusted_regress: bool,
               cache: dict, mkw: dict) -> tuple[dict, dict]:
    """Drive one BisectJob with probe_entry. Returns (bisect object, idx -> entry)."""
    job = bisect_mod.BisectJob(spec, grid, claim_sha256=canonical_sha256(claim),
                               steering=steering_flags(claim),
                               trusted_regress=bisect_mod.steering_trusted(
                                   claim, bool(trusted_regress)),
                               flavor=_base_flavor(opts.flavor), subject_of=_subject_of(opts))
    seen: dict = {}
    if opts.grid is None:
        # the probes' builds route by this grid (builds.pick_tree through _default_acquire)
        import dataclasses
        opts = dataclasses.replace(opts, grid=grid)

    def observe(n):
        e = probe_entry(claim, opts, n.sha, cache, mkw)
        seen[n.idx] = e
        return e
    return bisect_mod.run_job(job, observe), seen


def remeasure_points(res: dict) -> list[tuple[str, str]]:
    """(role, sha) a rerun re-measures (design-e2 4.5): the endpoints after bound moves and,
    when a transition was found, the final pair X^, X."""
    w = res.get("window") or {}
    lo, hi = w.get("lo_sha", ""), w.get("hi_sha", "")
    for mv in w.get("moves") or []:
        if mv.get("side") == "lo":
            lo = mv.get("to_sha", lo)
        else:
            hi = mv.get("to_sha", hi)
    pts = [("lo", lo), ("hi", hi)]
    f = res.get("first")
    if f:
        prev = [st["sha"] for st in res.get("steps") or [] if st.get("idx") == f["idx"] - 1]
        pts += [("first^", prev[0])] if prev else []
        pts.append(("first", f["sha"]))
    return [(r, s) for r, s in pts if s]


def add_bisect_entries(m: Measured, key: str, res: dict, by_sha: dict,
                       primary: str = "cassert") -> None:
    """Put the re-measure points into m.builds (labels bisect:<key>:<role>), so a rerun
    re-measures them; a sha the check already measured only gains the label."""
    have = {e["sha"]: e for e in m.builds if e.get("sha") and not e.get("tree")
            and (e.get("flavor") or "cassert") == primary}
    for role, sha in remeasure_points(res):
        lab = f"{BISECT_LABEL}{key}:{role}"
        e = have.get(sha)
        if e is not None:
            if lab not in e["labels"]:
                e["labels"] = list(e["labels"]) + [lab]
                e["refs"] = list(e["refs"]) + [sha]
            continue
        src = by_sha.get(sha)
        if src is None:
            continue
        e = dict(src, labels=[lab], refs=[sha])
        m.builds.append(e)
        have[sha] = e


def _bisect_obj(res: dict, key: str) -> dict:
    out = {"bisect": res}
    st, f = res.get("status"), res.get("first")
    sha = f["sha"] if f else None
    if key == "blame":
        out["first_bad_commit"] = sha if st == "FOUND" else None
    else:
        out["first_fixed_commit"] = sha if st == "FOUND" else None
    if st == "FLIPS_AT":
        out["flips_at"] = sha
    if st == "PRESENT_SINCE":
        # r30b: the first commit where the claim runs, never a first bad commit
        out["present_since"] = sha
    return out


def bisect_for_check(claim: dict, m: Measured, opts: Options, **mkw) -> dict:
    """check --bisect auto (design-e2 4.5): when blame is WRONG, a direct bisect from measured
    bounds only (never a tag gallop): bad = the oldest measured REPRODUCED build on the grid,
    good = the newest measured NOT_REPRODUCED/feature_absent build on the grid older than bad.
    Returns {"blame": {...}} to merge into claimed_vs_measured, or {} when blame is not WRONG
    or --bisect is off."""
    if opts.bisect != "auto":
        return {}
    cmp = claimed_vs_measured(claim, m)
    if (cmp.get("blame") or {}).get("status") != "WRONG":
        return {}
    primary = _base_flavor(opts.flavor)

    def nrun(why):
        return {"blame": {"bisect": f"NOT RUN: {why}", "first_bad_commit": None}}
    lab = _by_label(m)
    tip = opts.grid_tip or ((lab.get("master") or {}).get("sha") or "")
    if not tip:
        return nrun("no measured master tip bounds the grid (give --grid-tip)")
    try:
        grid = _grid_for(opts, tip)
    except (ValueError, OSError) as e:
        return nrun(f"grid: {str(e)[:200]}")
    cache, on = {}, []
    for e in m.builds:
        if e.get("tree") or (e.get("flavor") or "cassert") != primary or not e.get("sha"):
            continue
        cache.setdefault(e["sha"], e)
        try:
            on.append((grid.idx(e["sha"]), bisect_mod.classify(e), e))
        except KeyError:
            continue
    bad = min((i for i, o, _ in on if o == "R"), default=None)
    if bad is None:
        return nrun("no measured REPRODUCED build on the grid")
    good = max((i for i, o, _ in on if o in ("NR", "FA") and i < bad), default=None)
    if good is None:
        return nrun("no measured good ancestor")
    kind = (claim.get("reproducer") or {}).get("kind", "sql")
    spec = bisect_mod.BisectSpec("direct", good, bad, cap=opts.bisect_cap,
                                 reps=opts.reps or REPS.get(kind, 3))
    res, _seen = run_bisect(claim, opts, spec, grid,
                            trusted_regress=trusted_regress_claim(claim, m),
                            cache=cache, mkw=mkw)
    add_bisect_entries(m, "blame", res, cache, primary)
    return {"blame": _bisect_obj(res, "blame")}


def bisect_request(claim: dict, opts: Options, *, direction: str, good: str, bad: str,
                   resolve=None, **mkw) -> tuple[Measured, dict]:
    """The `bisect` command: a bisect between two published refs on one grid (cross-lane is
    NOT RUN in E2). direct -> claimed_vs_measured.blame.bisect, inverse ->
    claimed_vs_measured.fixed_upstream.bisect. The grid tip defaults to the new-side ref."""
    resolve = resolve or builds.resolve
    hi_ref = good if direction == "inverse" else bad
    tip = opts.grid_tip or resolve(hi_ref)
    grid = _grid_for(opts, tip)
    lo, hi = bisect_mod.window_from_refs(grid, direction, good=good, bad=bad, resolve=resolve)
    kind = (claim.get("reproducer") or {}).get("kind", "sql")
    spec = bisect_mod.BisectSpec(direction, lo, hi, cap=opts.bisect_cap,
                                 reps=opts.reps or REPS.get(kind, 3),
                                 lo_back=opts.bisect_lo_back if direction == "direct" else 0)
    m = Measured()
    cache: dict = {}
    t0 = time.monotonic()
    res, _seen = run_bisect(claim, opts, spec, grid,
                            trusted_regress=bool(opts.trusted_regress), cache=cache,
                            mkw=dict(mkw, resolve=resolve))
    key = "blame" if direction == "direct" else "fixed_upstream"
    add_bisect_entries(m, key, res, cache, _base_flavor(opts.flavor))
    for e in m.builds:
        m.targets.append(Target(list(e["labels"]), list(e["refs"]), e["sha"]))
    m.wall_s = round(time.monotonic() - t0, 1)
    return m, {key: _bisect_obj(res, key)}


# ------------------------------------------------------------------ patches (design-e2 6)
_DIAG_RE = re.compile(r"^(?:\./)?([A-Za-z0-9_+-][A-Za-z0-9_./+-]{0,199}):(\d{1,7}):(\d{1,5}): "
                      r"error: ")
_L3_BUILD_KEYS = ("ok", "class", "install_key", "install_digest", "base_install_digest",
                  "flags_digest", "build_profile", "ccache_mode", "wall_s", "base_built",
                  "sandbox")
L3_DIAG_MAX = 10
L3_HOST_CLASSES = ("infra", "timeout", "resource")


def l3_diagnostics(log: bytes, files: dict | None) -> list[str]:
    """Compiler error lines of an L3 (patched) build log that name a file the patch touches
    (design-e2 2.8): '<path>:<line>:<col>: error: ...', at most 10, each cut to 200 chars.
    Everything else in the log is the patch's text and never reaches the verdict."""
    f = files or {}
    paths = set(f.get("touched") or ()) | set(f.get("added") or ())
    paths |= {r[1] for r in f.get("renamed") or () if isinstance(r, (list, tuple))}
    out = []
    for line in (log or b"").decode("utf-8", "replace").splitlines():
        mt = _DIAG_RE.match(line)
        if not mt:
            continue
        p = mt.group(1)
        if ".." in p.split("/"):
            continue
        if p in paths or any(t.endswith("/" + p) for t in paths):
            out.append(line[:200])
            if len(out) >= L3_DIAG_MAX:
                break
    return out


def l3_build_record(section: dict, log: bytes, files: dict | None) -> dict:
    """item.build for a patched build: the hash and class fields of buildbox.build_section
    only (any other key, a log tail or the sandbox output, is dropped), log_sha256 computed
    here from the bytes, plus l3_diagnostics flagged patch_controlled_text."""
    rec = {k: section.get(k) for k in _L3_BUILD_KEYS if k in section}
    sb = rec.get("sandbox")
    if isinstance(sb, dict):
        rec["sandbox"] = {k: sb.get(k) for k in ("backend", "landlock_abi", "mountns",
                                                 "limits")}
    rec["log_sha256"] = sha256_bytes(log or b"")
    rec["ccache_mode"] = "disabled"
    diag = l3_diagnostics(log, files)
    rec["diagnostics"] = diag
    rec["patch_controlled_text"] = bool(diag)
    # round r29e: a host-side failure (base tree, timeout, resource) says why; that text is
    # the gate's own (buildbox host_only, before any patch byte runs), never the patch's
    why = section.get("why")
    if rec.get("class") in L3_HOST_CLASSES and isinstance(why, str) and why:
        rec["why"] = why[:300]
    return rec


def load_patch_list(claim: dict, claim_dir: str | None, embedded: dict | None = None) -> list:
    """The claim's patches. With embedded ({id: [base64 body, ...]}, from a verdict) the
    bytes come from the verdict, never from files next to the claim (rerun is
    self-contained)."""
    if embedded is None:
        return patches_mod.load_patches(claim, claim_dir or os.getcwd())
    shadow = []
    for i, ent in enumerate(claim.get("patches") or []):
        if not isinstance(ent, dict):
            raise patches_mod.PatchLoadError(f"patches[{i}] is not an object")
        pid = ent.get("id", f"p{i}")
        bodies = embedded.get(pid)
        if not isinstance(bodies, list) or not bodies or not all(
                isinstance(b, str) for b in bodies):
            raise patches_mod.PatchLoadError(f"verdict: no embedded bytes for patch {pid!r}")
        e = {k: v for k, v in ent.items() if k not in ("body", "body_b64", "file", "series")}
        e["id"] = pid
        if len(bodies) == 1:
            e["body_b64"] = bodies[0]
        else:
            e["series"] = [{"body_b64": b} for b in bodies]
        shadow.append(e)
    return patches_mod.load_patches({"patches": shadow}, "/nonexistent")


def embed_patches(plist) -> dict:
    return {p.id: [base64.b64encode(b).decode("ascii") for b in p.bodies] for p in plist}


def _default_layout(base_sha: str):
    from . import suites
    out = builds._git("ls-tree", "-r", "-d", "--name-only", base_sha, repo=builds._origin())
    return suites.Layout.from_lines(out)


def _tests_section(adm, layout) -> dict:
    """Suite selection for the item (suites.select on the patch's own file list). No suite
    runner exists in this round (WP3 'suite' field): every selected suite is listed NOT RUN,
    so a patched NOT_REPRODUCED gives INCONCLUSIVE(tests_not_run), never FIXES (D4)."""
    from . import suites
    f = adm.files
    sel = suites.select(f.touched, f.added, f.deleted, f.renamed, layout=layout)
    runnable, not_run = suites.plan(sel)
    not_run += [{"dir": s.dir, "kind": s.kind, "why": "suite_runner_not_wired"}
                for s in runnable]
    return {"selection": [s.to_dict() for s in sel], "not_run": not_run, "harness": "base",
            "baseline": None, "patched": None, "new_failures": [], "patch_test_failures": [],
            "preexisting": [], "flaky": [], "fixed_by_patch": [],
            "expected_changed_by_patch": [], "removed_by_patch": [], "unjudged_changed": [],
            "coverage": suites.coverage(f.touched, f.added, f.deleted, f.renamed)}


def patch_items(claim: dict, m: Measured, opts: Options, *, plist, pstate: str = "",
                recorded_bases: dict | None = None, apply=None, resolve=None, layout_of=None,
                patched_build=None, run_one=None) -> list[dict]:
    """claimed_vs_measured.patches.items (design-e2 6.7), one per (patch, branch).

    Admission, trust gate (opts.patch_backend, argv only), apply in a private index, the
    upstream check (patches.prepare_item), then the base verdict of this claim (the
    patch-base target), the suite selection, and the patched build. patched_build(item,
    admitted, base_entry) -> {"build": section, "log": bytes, "install": inst | None,
    "close": callable (optional)} is the L3 buildbox: make_patched_build when opts.l3_build
    (the CLI), else the caller's; without one the item's build is NOT RUN and its status
    INCONCLUSIVE(not_run). "close" releases the held base after the item's runs. A patched
    install is measured as a PatchedTarget (sha, tree), never through
    acquire_sha/ensure_install; its entry joins m.builds.
    recorded_bases (rerun) gives each patch's base sha: never re-resolved."""
    pstate = pstate or opts.pstate or os.path.join(builds._home(), "pstate")
    if patched_build is None and opts.l3_build:
        patched_build = make_patched_build(claim, opts, pstate)
    lab = _by_label(m)
    layout_of = layout_of or _default_layout
    items = []
    for p in plist:
        be = lab.get(patch_base_label(p))
        base_sha = (recorded_bases or {}).get(p.id) or (be or {}).get("sha") or ""
        if not base_sha:
            it = patches_mod.new_item(p, "")
            it["gate"] = "UNTESTED(base_unresolved)"
            it["why"] = ((be or {}).get("build_error") or "the base did not resolve")[:300]
            it["status"] = patches_mod.patch_verdict(it)
            items.append(it)
            continue
        try:
            it, adm = patches_mod.prepare_item(p, base_sha, pstate=pstate,
                                               backend=opts.patch_backend, apply=apply,
                                               resolve=resolve)
        except (ValueError, OSError, subprocess.SubprocessError) as e:
            # host-observed: the private index/object dir could not be used (a pstate
            # without reflink, a git timeout); never the patch's fault, never a pass
            it, adm = patches_mod.new_item(p, base_sha), None
            it["gate"] = "INCONCLUSIVE(infra)"
            it["why"] = f"apply: {type(e).__name__}: {str(e)[:200]}"
            it["status"] = patches_mod.patch_verdict(it)
        if it["status"] is None:
            base_v = (be or {}).get("verdict") if be and be.get("install") else None
            it["reproducer"] = {"base_verdict": base_v, "patched_verdict": None, "reps": [],
                                "client": None}
            if be is None or not be.get("install"):
                it["gate"] = "UNTESTED(base_not_built)"
            else:
                try:
                    it["tests"] = _tests_section(adm, layout_of(base_sha))
                except (ValueError, OSError) as e:
                    it["tests"] = None
                    it["why"] = f"suite selection: {str(e)[:200]}"
                out = patched_build(it, adm, be) if patched_build else None
                try:
                    _patched_item(claim, opts, it, out, m, run_one, pstate)
                finally:
                    close = (out or {}).get("close")
                    if callable(close):
                        close()
            it["status"] = patches_mod.patch_verdict(it)
        it["fixes_reproducer"] = patches_mod.fixes_reproducer(it)
        if it["patch_controlled_text"] is False and (it.get("build") or {}).get(
                "patch_controlled_text"):
            it["patch_controlled_text"] = True
        items.append(it)
    return items


def suites_not_run(t0: dict, why: str) -> dict:
    """The tests section of an item whose suites could not run at all: every selected suite
    NOT RUN with why, nothing judged (round r29e, review #4)."""
    sel = list((t0 or {}).get("selection") or [])
    out = {k: [] for k in ("new_failures", "patch_test_failures", "preexisting", "flaky",
                           "fixed_by_patch", "expected_changed_by_patch", "removed_by_patch",
                           "unjudged_changed", "passed", "runs")}
    out.update(selection=sel, harness="base", coverage=(t0 or {}).get("coverage"),
               not_run=[{"dir": s.get("dir"), "kind": s.get("kind"), "why": why[:200]}
                        for s in sel] or [{"dir": None, "kind": None, "why": why[:200]}])
    return out


def _patched_item(claim, opts, it, out, m, run_one, pstate="") -> None:
    """The build record of one item and, when it built, its patched reproducer (and, round
    r29e W6, its suites), while the base install is still held."""
    if out is None:
        it["build"] = {"ok": None, "class": "not_run",
                       "why": "L3 buildbox not given: only the CLI wires it "
                              "(Options.l3_build, round r29e)"}
        return
    it["build"] = l3_build_record(out.get("build") or {}, out.get("log", b""), it["files"])
    it["build"]["base_built"] = True
    inst = out.get("install")
    if it["build"].get("class") == "ok" and inst is not None:
        e = _measure_patched(claim, opts, it, inst, run_one)
        m.builds.append(e)
        # round r29e W5: run.client_spec gives an untrusted install the BASE's client
        it["reproducer"]["client"] = "base" if (getattr(inst, "meta", None) or {}).get(
            "trust") == "untrusted" else "same install"
        base = out.get("base_install")
        if it.get("tests") is not None and patches_mod.client_paths(it.get("files")):
            # round r29f: the base client cannot judge a client change; nothing is run
            it["tests"] = suites_not_run(it["tests"], patches_mod.CLIENT_NOT_RUN)
        elif base is not None and it.get("tests") is not None:
            # round r29e W6: the suites, while the base is still held (make_patched_build)
            from . import suiterun
            work = builds._p("ptrees", f"suites-{it['id']}-{os.getpid()}")
            try:
                it["tests"] = suiterun.run_item_suites(it, base, inst, pstate=pstate,
                                                       work=work)
            except Exception as ex:          # noqa: BLE001 - review r29e #4
                # a machine failure in the suites is the host's: this item's tests are NOT
                # RUN (never FIXES, never BREAKS), and the other items still get verdicts
                it["tests"] = suites_not_run(it["tests"], f"infra: {type(ex).__name__}")
            finally:
                shutil.rmtree(work, ignore_errors=True)
        it["reproducer"]["patched_verdict"] = e["verdict"]
        it["reproducer"]["reps"] = [r.get("fired") for r in e["reps"]]


def make_patched_build(claim: dict, opts: Options, pstate: str):
    """Round r29e W3/W4: patched_build(item, admitted, base_entry) for the real path. The base
    install is acquired again (builds.acquire_sha: a cache hit, held under the shared lock) and
    stays held until patch_items calls the returned "close", after the patched reproducer and
    the suites: lru_gc cannot evict the judge, the client or the baseline meanwhile (design
    6.3 step 1). A base that cannot be acquired again, or an overlay the host refuses, is the
    host's (class infra): never DOES_NOT_BUILD, never a pass."""
    from . import buildbox
    flavor = _base_flavor(opts.flavor)

    def host_infra(why: str) -> dict:
        return {"build": {"ok": False, "class": "infra", "why": why[:300]}, "log": b"",
                "install": None}

    def patched_build(it, adm, be):
        del adm, be
        # decision (d): the contrib modules of the selected contrib suites, in both installs
        mods = sorted({s["dir"].split("/", 1)[1] for s in ((it.get("tests") or {}).get(
            "selection") or []) if s.get("dir", "").startswith("contrib/")
            and s.get("kind") != "tap" and builds._CONTRIB_RE.match(s["dir"].split("/", 1)[1])})
        cm = _default_acquire(claim, opts, extra_contrib=mods)(it["base_sha"], flavor)
        try:
            base = cm.__enter__()
        except (builds.BuildError, builds.BuildInfraError, ValueError) as e:
            return host_infra(f"base install: {type(e).__name__}: {str(e)[:200]}")
        try:
            out = buildbox.patched_build(it, base, pstate=pstate)
        except (ValueError, OSError) as e:
            cm.__exit__(None, None, None)
            return host_infra(f"patched build: {type(e).__name__}: {str(e)[:200]}")
        except BaseException:
            cm.__exit__(None, None, None)
            raise
        out["base_install"] = base
        out["close"] = lambda: cm.__exit__(None, None, None)
        return out
    return patched_build


def _measure_patched(claim: dict, opts: Options, it: dict, inst, run_one) -> dict:
    t = PatchedTarget([f"patch:{it['id']}@{it['branch']}"], [it["base_sha"]], it["base_sha"],
                      it["apply"]["tree"], it["id"])
    import dataclasses
    o = dataclasses.replace(opts, flavor=_base_flavor(opts.flavor), branches=None)
    mm = measure(claim, o, targets=[t], ensure=lambda sha, flavor=None: inst,
                 hold=lambda i: contextlib.nullcontext(), run_one=run_one)
    return mm.builds[0]


def patches_result(items: list[dict], backend) -> dict:
    return {"status": patches_mod.aggregate_status(items), "items": items,
            "backend": backend, "precedence": list(patches_mod.PRECEDENCE)}
