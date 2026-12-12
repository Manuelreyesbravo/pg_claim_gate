# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Gate for tests that need a working sandbox and a PostgreSQL install.

The hardened sandbox refuses to run (setup_error) where its mount layer cannot be built, for
example inside a Landlock domain that forbids mount(2). A refusal is not a pass: every live
test is then skipped with a reason that starts "NOT RUN", which calib/seal.py counts as NOT
RUN (never as passed). With PCG_REQUIRE_SANDBOX=1 nothing is skipped for this reason, so a
refusing sandbox makes the live tests fail instead (use it wherever the gate is meant to run).
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from pg_claim_gate import sandbox  # noqa: E402

PGBIN = os.environ.get("PCG_TEST_PGBIN", os.path.expanduser("~/pg19/bin"))
REQUIRE = os.environ.get("PCG_REQUIRE_SANDBOX") == "1"
_CACHE: dict = {}


def sandbox_refusal() -> str:
    """"" when a trivial sandboxed run works here, else why not (cached per process)."""
    if "why" not in _CACHE:
        work = tempfile.mkdtemp(prefix="pcg-live-", dir="/dev/shm")
        try:
            r = sandbox.run([sys.executable, "-I", "-B", "-c", "print('LIVE_OK')"], workdir=work,
                            limits=sandbox.Limits(wall_s=30))
            ok = r.status == "ok" and "LIVE_OK" in r.output
            _CACHE["why"] = "" if ok else f"{r.status}: {r.output.strip()[-200:]}"
        except Exception as ex:  # noqa: BLE001 - the reason is the result
            _CACHE["why"] = f"{type(ex).__name__}: {ex}"[:300]
        finally:
            shutil.rmtree(work, ignore_errors=True)
    return _CACHE["why"]


def have_pg(pgbin: str = PGBIN) -> bool:
    return os.path.exists(os.path.join(pgbin, "postgres"))


def live_ok(pgbin: str = PGBIN) -> bool:
    """True when live tests can run: an install, and a sandbox that runs (or REQUIRE)."""
    return have_pg(pgbin) and (REQUIRE or not sandbox_refusal())


def live_why(pgbin: str = PGBIN) -> str:
    if not have_pg(pgbin):
        return f"NOT RUN: no PostgreSQL install at {pgbin}"
    return f"NOT RUN: the sandbox refused to run here ({sandbox_refusal()})"
