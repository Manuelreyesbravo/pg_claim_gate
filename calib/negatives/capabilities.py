# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Capability negatives: for each capability, run the suite that proves it against the current
package (it must pass) and against a variant with the capability taken away (it must fail).

    python3 calib/negatives/capabilities.py <name>...   names: sandbox lockdown unprivileged
                                                        verify oracle_units (or: all)

Results (one JSON per name, with the outcome of every test in both runs) go to
$PCG_HOME/neg/results/. K1 numbers under oracle mutants are calib/negatives/k1_oracle.py.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mutants  # noqa: E402
import variant  # noqa: E402

RESULTS = os.path.join(variant.NEG_HOME, "results")
PGBIN = os.environ.get("PCG_TEST_PGBIN", os.path.expanduser("~/pg19/bin"))

SANDBOX_IDS = ["tests.test_sandbox"]
LOCKDOWN_IDS = ["tests.test_lockdown.ExecLockdown"]
UNPRIV_IDS = ["tests.test_runner.ReviewEndToEnd.test_unprivileged_by_default"]
VERIFY_IDS = ["tests.test_verify.Measure"]
ORACLE_UNIT_IDS = ["tests.test_oracles"]


def _pair(name: str, ids: list[str], mutant_names: list[str], env: dict | None = None,
          current_env: dict | None = None, mutant_env: dict | None = None) -> dict:
    """Run ids on the current copy and on each mutant; return both outcomes."""
    os.makedirs(RESULTS, exist_ok=True)
    out = {"name": name, "ids": ids, "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                                 time.gmtime()),
           "runs": {}}
    plan = [("current", {}, {**(env or {}), **(current_env or {})})]
    plan += [(m, mutants.MUTANTS[m]["swaps"], {**(env or {}), **(mutant_env or {})})
             for m in mutant_names]
    for vname, swaps, e in plan:
        root = variant.make_variant(vname, swaps)
        t0 = time.monotonic()
        r = variant.run_unittest(root, ids, env=e,
                                 out_json=os.path.join(RESULTS, f"{name}.{vname}.tests.json"),
                                 log_path=os.path.join(RESULTS, f"{name}.{vname}.log"))
        r["wall_s"] = round(time.monotonic() - t0, 1)
        r["failing"], r["passing"] = variant.failing(r), variant.passing(r)
        r["diff"] = "".join(variant.file_diff(vname, rel) for rel in swaps
                            if not isinstance(swaps[rel], str))
        r["swapped_files"] = {rel: src for rel, src in swaps.items() if isinstance(src, str)}
        out["runs"][vname] = r
    with open(os.path.join(RESULTS, f"{name}.json"), "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)
    return out


def _disposable_install() -> str:
    """A fresh copy of the test install for the plain-subprocess stand-in, which really writes
    into the install (test_cannot_write_into_install). Round r17j: never for the real sandbox
    run. The copy's programs keep the RUNPATH of the install they were built for (here
    /home/manu/pg19-fc45/lib, a link to ~/pg19), which the sandbox's Landlock layer does not
    open when only the copy is read-only: inside the sandbox they load the HOST's libpq (Fedora's
    libpq 18 and its Kerberos/LDAP/SASL libraries) instead of the install's own. Outside the
    sandbox, as the stand-in runs, they load their own."""
    src = os.path.dirname(os.path.normpath(PGBIN))
    dst = os.path.join(variant.NEG_HOME, "install-copy")
    if os.path.isdir(dst):
        shutil.rmtree(dst)
    shutil.copytree(src, dst, symlinks=True)
    return os.path.join(dst, "bin")


def sandbox() -> dict:
    fake_home = os.path.join(variant.NEG_HOME, "fake-home")
    shutil.rmtree(fake_home, ignore_errors=True)
    os.makedirs(fake_home)
    events = os.path.join(RESULTS, "sandbox.guard-events.jsonl")
    os.makedirs(RESULTS, exist_ok=True)
    if os.path.exists(events):
        os.unlink(events)
    escaped_tmp = "/tmp/pcg-escaped"
    # test_cannot_write_host_path asserts this file does not exist: a leftover (e.g. from an
    # interrupted stand-in run) would fail the REAL sandbox run for a reason that is not its.
    if os.path.exists(escaped_tmp):
        raise RuntimeError(f"{escaped_tmp} exists before the run: remove it first")
    pre_existing = False
    # Round r17j: the real sandbox run uses the suite's own install (PGBIN, as suite.test_sandbox
    # does every night), the stand-in the disposable copy. Night A 20261114T104324Z and
    # 20261116T013600Z: with the copy, psql/initdb/pg_isready inside the sandbox loaded the host's
    # libpq, not the install's (see _disposable_install), and test_connection_storm_is_capped ran
    # 57.998 s / 56.787 s against its 35 s bound, while the same test passed in the suite step at
    # 26-30 s (e2-status.md section 29). The real sandbox writes nothing into a read-only
    # install, so this run adds no risk the suite step does not already take; a planted file in
    # the real install is checked before (a leftover would fail the run for another reason) and
    # after (the sandbox let a control write: recorded and fatal for the negative).
    real_planted = os.path.join(PGBIN, "pcg-planted")
    if os.path.exists(real_planted):
        raise RuntimeError(f"{real_planted} exists before the run: remove it first")
    bindir = _disposable_install()
    preload = os.path.join(variant.HERE, "preload_plain_sandbox.py")
    # "current" = the real sandbox on the suite's install; the stand-in variant is the same
    # package copy plus the preload that swaps sandbox.run for plain subprocess (no file of the
    # package changes), on the disposable install copy.
    mutants.MUTANTS.setdefault("plain_subprocess_sandbox", {
        "capability": "sandbox", "what": "sandbox.run replaced by plain subprocess "
        "(calib/negatives/plain_sandbox.py)", "swaps": {}})
    try:
        out = _pair("sandbox", SANDBOX_IDS, ["plain_subprocess_sandbox"],
                    current_env={"PCG_TEST_PGBIN": PGBIN},
                    mutant_env={"PCG_TEST_PGBIN": bindir, "PCG_NEG_PRELOAD": preload,
                                "PCG_NEG_FAKE_HOME": fake_home, "PCG_NEG_EVENTS": events})
    finally:
        planted = os.path.join(bindir, "pcg-planted")
        out_extra = {"planted_in_install_copy": os.path.exists(planted),
                     "planted_in_real_install": os.path.exists(real_planted),
                     "current_pgbin": PGBIN, "mutant_pgbin": bindir,
                     "tmp_escaped_created": (not pre_existing) and os.path.exists(escaped_tmp)}
        if out_extra["tmp_escaped_created"]:
            os.unlink(escaped_tmp)
    ev = []
    if os.path.exists(events):
        with open(events) as f:
            ev = [json.loads(x) for x in f if x.strip()]
    out.update(out_extra, guard_events=ev, install_copy=os.path.dirname(bindir))
    with open(os.path.join(RESULTS, "sandbox.json"), "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)
    return out


def lockdown() -> dict:
    return _pair("lockdown", LOCKDOWN_IDS, ["runner_before_lockdown"])


def unprivileged() -> dict:
    return _pair("unprivileged", UNPRIV_IDS, ["runner_steps_as_superuser"])


def verify() -> dict:
    return _pair("verify", VERIFY_IDS, ["verify_fixed_by_inverted",
                                        "verify_wrong_ignores_clean_end",
                                        "verify_branches_drop_unclaimed"])


def oracle_units() -> dict:
    return _pair("oracle_units", ORACLE_UNIT_IDS, ["oracle_ignores_judged", "oracle_no_rstrip"])


ALL = {"sandbox": sandbox, "lockdown": lockdown, "unprivileged": unprivileged,
       "verify": verify, "oracle_units": oracle_units}


def main(argv: list[str]) -> int:
    names = list(ALL) if argv in ([], ["all"]) else argv
    for n in names:
        r = ALL[n]()
        for vname, v in r["runs"].items():
            print(f"{n} / {vname}: rc={v['rc']} ran={len(v['tests'])} "
                  f"pass={len(v['passing'])} fail={len(v['failing'])} wall={v['wall_s']}s")
            for t in v["failing"]:
                print(f"    FAIL {t}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
