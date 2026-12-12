# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""pg_claim_gate command line.

    pg_claim_gate check claim.json [--branches a,b,..] [--reps N] [--out DIR] [--flavor F]
                        [--trusted-regress] [--bisect auto|off] [--grid-root R] [--grid-tip R]
                        [--patch-backend local] [--no-negative-cache]
    pg_claim_gate rerun verdict.json [--out DIR] [--trusted-regress] [--patch-backend local]
                        [--no-negative-cache]
    pg_claim_gate bisect claim.json --direction inverse|direct --good REF --bad REF
                        [--max-steps 16] [--lo-back N] [--grid-root R] [--grid-tip R] [--out DIR]
                        [--trusted-regress] [--reps N]
    pg_claim_gate bisect-step --claim c.json --direction inverse|direct [--sha REF]
    pg_claim_gate matrix [claim.json] [--branches ..]     resolve the build list, build nothing
    pg_claim_gate build REF [--flavor F]                    ensure one install

Exit status: 0 the check ran (whatever the verdict); 1 rerun gave a different verdict;
2 bad input (invalid claim, bad ref, bad option, a refused rerun); 3 an internal error.
bisect-step keeps git bisect run's contract (uncalibrated, for humans): 0 old, 1 new, 125 skip,
128 abort (infra, flaky, resource, refused claim).

check --bisect auto runs a direct bisect when blame is WRONG, from measured bounds only (design
4.5). --patch-backend local lets trust:local patches run (argv only, never from a document);
trust:external patches stay UNTESTED in E2.

--trusted-regress is for harness-extracted committer tests only: it allows regress mode (which
runs report SQL as superuser) and keeps the oracles' evidence classes for such runs. rerun takes
it from its own command line, never from the verdict document. --flavor auto measures crash
claims on both the cassert and the sanitizer build.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time

from . import builds, verdict, verify


def _branches(s: str | None):
    return [x for x in (s or "").split(",") if x.strip()] or None


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)


def _cmd_check(a) -> int:
    opts = verify.Options(reps=a.reps, branches=_branches(a.branches), flavor=a.flavor,
                          build_timeout_s=a.build_timeout, log=None if a.quiet else _log,
                          trusted_regress=a.trusted_regress, bisect=a.bisect,
                          grid_root=a.grid_root or "", grid_tip=a.grid_tip or "",
                          patch_backend=a.patch_backend,
                          negative_cache=not a.no_negative_cache,
                          calib_unsourced_ok=a.calib_unsourced_ok,
                          l3_build=True)          # round r29e W4: the real patched build
    try:
        doc = verdict.check(a.claim, opts)
    except (ValueError, json.JSONDecodeError) as e:
        print(f"pg_claim_gate: {e}", file=sys.stderr)
        return 2
    out = a.out or os.path.join(os.getcwd(), "verdict-" + (doc["claim"]["id"] or
                                                           doc["claim"]["sha256"][:12]))
    jp, mp = verdict.write(doc, out)
    print(doc["summary"]["headline"])
    print(jp)
    print(mp)
    return 0


def _cmd_rerun(a) -> int:
    opts = verify.Options(build_timeout_s=a.build_timeout, log=None if a.quiet else _log,
                          patch_backend=a.patch_backend,
                          negative_cache=not a.no_negative_cache,
                          l3_build=True)          # round r29e W4: the real patched build
    try:
        doc, d = verdict.rerun(a.verdict, opts, trusted_regress=a.trusted_regress,
                               calib_unsourced_ok=a.calib_unsourced_ok)
    except (ValueError, KeyError, json.JSONDecodeError) as e:
        print(f"pg_claim_gate: {e}", file=sys.stderr)
        return 2
    out = a.out or os.path.join(os.path.dirname(os.path.abspath(a.verdict)), "rerun")
    jp, _mp = verdict.write(doc, out)
    print(doc["summary"]["headline"])
    print(f"old verdict signature: {doc['rerun_check']['old_signature']}")
    print(jp)
    if d:
        print("DIFFERENT:")
        for x in d:
            print("  " + x)
        return 1
    print("SAME verdict")
    return 0


def _cmd_bisect(a) -> int:
    opts = verify.Options(reps=a.reps, flavor=a.flavor, build_timeout_s=a.build_timeout,
                          log=None if a.quiet else _log, trusted_regress=a.trusted_regress,
                          bisect_cap=a.max_steps, bisect_lo_back=a.lo_back,
                          grid_root=a.grid_root or "",
                          grid_tip=a.grid_tip or "",
                          negative_cache=not a.no_negative_cache)
    try:
        doc = verdict.bisect_doc(a.claim, opts, direction=a.direction, good=a.good, bad=a.bad)
    except (ValueError, json.JSONDecodeError) as e:
        print(f"pg_claim_gate: {e}", file=sys.stderr)
        return 2
    out = a.out or os.path.join(os.getcwd(), "bisect-" + (doc["claim"]["id"] or
                                                          doc["claim"]["sha256"][:12]))
    jp, mp = verdict.write(doc, out)
    print(doc["summary"]["headline"])
    print(jp)
    print(mp)
    return 0


STEP_EXIT = {"direct": {"NR": 0, "FA": 0, "R": 1},
             "inverse": {"R": 0, "NR": 1, "FA": 125}}


def step_exit(direction: str, obs: str) -> int:
    """git bisect run's exit codes for one observation: 0 old, 1 new, 125 skip, 128 abort.
    FLAKY and RES are never a skip (a non-monotone or starved signal), INFRA never either."""
    if obs == "SKIP":
        return 125
    return STEP_EXIT[direction].get(obs, 128)


def _bisect_head() -> str:
    for ref in ("BISECT_HEAD", "HEAD"):
        try:
            r = subprocess.run(["git", "rev-parse", "--verify", "--quiet", ref],
                               capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            return ""
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.decode().strip()
    return ""


def _cmd_bisect_step(a, *, measure_kw=None) -> int:
    sha = a.sha or _bisect_head()
    if not sha:
        print("pg_claim_gate: bisect-step: no --sha and no BISECT_HEAD/HEAD here",
              file=sys.stderr)
        return 128
    opts = verify.Options(reps=a.reps, flavor=a.flavor, build_timeout_s=a.build_timeout,
                          log=None if a.quiet else _log, trusted_regress=a.trusted_regress,
                          negative_cache=not a.no_negative_cache)
    try:
        _raw, claim = verdict._load_claim(a.claim)
        mkw = dict(measure_kw or {})
        full = (mkw.get("resolve") or builds.resolve)(sha)  # published refs only
        e = verify.measure(claim, opts, targets=[verify.Target(["bisect-step"], [sha], full)],
                           **mkw).builds[0]
    except (ValueError, json.JSONDecodeError) as ex:
        print(f"pg_claim_gate: bisect-step: {ex}", file=sys.stderr)
        return 128
    from . import bisect as bisect_mod
    obs = bisect_mod.classify(e)
    rc = step_exit(a.direction, obs)
    print(f"bisect-step {full[:12]}: {obs} ({e['verdict']}) -> exit {rc} "
          f"({a.direction}; uncalibrated)")
    return rc


def _cmd_matrix(a) -> int:
    claim = {}
    if a.claim:
        with open(a.claim) as f:
            claim = json.load(f)
    try:
        ts = verify.plan_targets(claim, _branches(a.branches))
    except ValueError as e:
        print(f"pg_claim_gate: {e}", file=sys.stderr)
        return 2
    for t in ts:
        print(f"{(t.sha or '-')[:12]:12}  {','.join(t.labels):30}  {t.error}")
    return 0


def _cmd_build(a) -> int:
    t0 = time.monotonic()
    try:
        i = builds.ensure_install(a.ref, flavor=a.flavor, timeout_s=a.build_timeout)
    except ValueError as e:
        print(f"pg_claim_gate: {e}", file=sys.stderr)
        return 2
    except (builds.BuildError, builds.BuildInfraError) as e:
        print(f"pg_claim_gate: {e}", file=sys.stderr)
        return 3
    print(json.dumps({"sha": i.sha, "flavor": i.flavor, "flags_digest": i.flags_digest,
                      "install_digest": i.install_digest, "cached": i.cached,
                      "wall_s": round(time.monotonic() - t0, 1)}))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="pg_claim_gate",
                                description="A report claims, PostgreSQL decides.")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="verify one claim")
    c.add_argument("claim")
    c.add_argument("--branches", help="comma list: branch names, refs, or blame, blame^, "
                                      "fixed_by, fixed_by^ (default: the full matrix)")
    c.add_argument("--reps", type=int, default=None, help="repetitions (default 3 for sql)")
    c.add_argument("--out", help="output directory for verdict.json and verdict.md")
    c.add_argument("--flavor", default="cassert", choices=tuple(builds.FLAVORS) + ("auto",),
                   help="auto: cassert, plus the sanitizer build for crash claims")
    r = sub.add_parser("rerun", help="re-execute a verdict and diff")
    r.add_argument("verdict")
    r.add_argument("--out")
    mx = sub.add_parser("matrix", help="print the resolved build list")
    mx.add_argument("claim", nargs="?")
    mx.add_argument("--branches")
    b = sub.add_parser("build", help="ensure one install")
    b.add_argument("ref")
    b.add_argument("--flavor", default="cassert", choices=builds.FLAVORS)
    c.add_argument("--bisect", choices=("off", "auto"), default="off",
                   help="auto: direct bisect when blame is WRONG (measured bounds only)")
    bi = sub.add_parser("bisect", help="bisect a claim between two published refs")
    bi.add_argument("claim")
    bi.add_argument("--direction", required=True, choices=("inverse", "direct"))
    bi.add_argument("--good", required=True)
    bi.add_argument("--bad", required=True)
    bi.add_argument("--max-steps", type=int, default=16)
    bi.add_argument("--lo-back", type=int, default=0,
                    help="direct only: when the good ref reproduces, gallop it back up to N "
                         "times (default 0: off; each move is one more probe)")
    bi.add_argument("--out")
    st = sub.add_parser("bisect-step", help="one git-bisect-run step (exit 0/1/125/128)")
    st.add_argument("--claim", required=True)
    st.add_argument("--direction", required=True, choices=("inverse", "direct"))
    st.add_argument("--sha", help="default: BISECT_HEAD, else HEAD of the current repo")
    for s in (bi, st):
        s.add_argument("--reps", type=int, default=None)
        s.add_argument("--flavor", default="cassert", choices=tuple(builds.FLAVORS))
    for s in (c, bi):
        s.add_argument("--grid-root", help=f"default {verify.REGISTERED_GRID_ROOT}")
        s.add_argument("--grid-tip", help="default: the measured master tip (check) or the "
                                          "new-side ref (bisect)")
    for s in (c, r):
        s.add_argument("--patch-backend", choices=("local",), default=None,
                       help="let trust:local patches run (external stays UNTESTED)")
    for s in (c, r, b, bi, st):
        s.add_argument("--build-timeout", type=float, default=880.0)
    for s in (c, r, bi, st):
        s.add_argument("-q", "--quiet", action="store_true")
        s.add_argument("--trusted-regress", action="store_true",
                       help="harness-extracted committer test: allow regress mode")
        s.add_argument("--no-negative-cache", action="store_true",
                       help="rebuild a sha whose failed build is cached")
    for s in (c, r):
        s.add_argument("--calib-unsourced-ok", action="store_true",
                       help="calibration runners only: record in verdict.json that the "
                            "runner's provenance refusal was waived; with --trusted-regress "
                            "it also lifts the superuser-untrusted rule for claims without "
                            "full provenance (oracles.harness_chose_sql)")
    a = p.parse_args(argv)
    if a.cmd in ("check", "bisect", "bisect-step") and a.reps is not None \
            and not 1 <= a.reps <= 50:
        p.error("--reps must be between 1 and 50")
    if a.cmd == "bisect" and not 2 <= a.max_steps <= 64:
        p.error("--max-steps must be between 2 and 64")
    if a.cmd == "bisect" and not 0 <= a.lo_back <= 16:
        p.error("--lo-back must be between 0 and 16")
    if a.cmd == "bisect" and a.lo_back and a.direction != "direct":
        p.error("--lo-back is for --direction direct")
    if a.cmd == "bisect-step":
        try:
            return _cmd_bisect_step(a)
        except KeyboardInterrupt:
            return 128
        except Exception as e:     # noqa: BLE001 - git bisect run: abort, never a verdict
            print(f"pg_claim_gate: internal error: {type(e).__name__}: {e}", file=sys.stderr)
            return 128
    try:
        return {"check": _cmd_check, "rerun": _cmd_rerun, "matrix": _cmd_matrix,
                "build": _cmd_build, "bisect": _cmd_bisect}[a.cmd](a)
    except KeyboardInterrupt:
        return 130
    except Exception as e:     # noqa: BLE001 - report, never pretend a verdict
        print(f"pg_claim_gate: internal error: {type(e).__name__}: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
