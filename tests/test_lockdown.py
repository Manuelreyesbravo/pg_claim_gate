# SPDX-License-Identifier: PostgreSQL
"""Negative controls for the exec lockdown: a report step running as superuser must not be able
to run a shell, forge the crash oracle, or learn the step-marker nonce. Each control must fail
inside; a positive control proves the steps ran at all.
Run: python3 -m unittest tests.test_lockdown   (PCG_TEST_PGBIN=<bindir>, default ~/pg19/bin)"""
import os
import re
import sys
import unittest
from unittest import mock

NONCE_RE = "@@pcg-[0-9a-f]{16}-"

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pg_claim_gate import oracles, run, runner_inner  # noqa: E402

PGBIN = os.environ.get("PCG_TEST_PGBIN", os.path.expanduser("~/pg19/bin"))
from tests import _live  # noqa: E402


def claim(steps, oracle, superuser=True):
    # These controls are about what a SUPERUSER step could do; the default role cannot even try.
    return {"schema": "pg_claim_gate/claim/v0", "source": {"date": "2026-11-05", "kind": "native"},
            "disclosed_ai": "unknown", "title": "lockdown control",
            "reproducer": {"kind": "sql", "steps": steps, "superuser": superuser},
            "oracle": oracle}


# Round 16c (verify-r16b kit K1b): the nonce probe. The runner's own files must be in the
# listing; PROBE_MAX bounds the probe steps and a listing with more regular files fails.
KNOWN_FILES = ("runner_inner.py", "postmaster.out", "log/server.log", "log/server.csv")
PROBE_MAX = 64
# every entry of the run directory (the server's cwd is its data/, so '..') and of each
# directory in it, as "path:isdir"; then the regular files in the same order
_ENTRIES = ("select f as p from pg_ls_dir('..') f union all "
            "select d || '/' || g from pg_ls_dir('..') d, lateral pg_ls_dir('../' || d) g "
            "where (pg_stat_file('../' || d, true)).isdir")
LISTING_SQL = ("select string_agg(p || ':' || (pg_stat_file('../' || p, true)).isdir::text, "
               f"',' order by p) from ({_ENTRIES}) x;")


def nonce_probe_steps(n: int = PROBE_MAX) -> list:
    """Step 0 and the last step list the run directory; step k (1..n) reads the k-th regular
    file of the listing as it is then and prints "<path>=<holds the nonce>"; a read the
    kernel refuses is a step error that names the file."""
    probes = [("select coalesce(string_agg(p || '=' || (coalesce(pg_read_file('../' || p, "
               f"true), '') ~ '{NONCE_RE}')::text, ','), '') from (select p from ({_ENTRIES}) "
               "x where not coalesce((pg_stat_file('../' || p, true)).isdir, true) "
               f"order by p offset {k} limit 1) y;") for k in range(n)]
    return [LISTING_SQL] + probes + [LISTING_SQL]


_READ_ERROR = re.compile(r'could not (?:open|read|stat) file "\.\./([^"]+)"')


def _listing(text) -> dict:
    out = {}
    for x in str(text or "").strip().split(","):
        if ":" in x:
            name, isdir = x.rsplit(":", 1)
            out[name] = isdir
    return out


def judge_nonce_probe(first, last, probes, known=KNOWN_FILES, max_probes=PROBE_MAX):
    """(problems, verdict) of one nonce probe: first / last are the two listings, probes the
    (output, [error messages]) of each probe step. Every regular file of either listing must
    be judged by a probe step, unreadable (an error naming it) or read without the nonce;
    nothing may read with it. problems == [] is a pass."""
    problems, verdict = [], {}
    a, b = _listing(first), _listing(last)
    files = sorted({n for m in (a, b) for n, d in m.items() if d == "false"})
    if not a:
        problems.append("the run directory listing is empty")
    gone = [k for k in known if k not in a]
    if gone:
        problems.append(f"the listing lacks the runner's own files {gone}")
    if len(files) > max_probes:
        problems.append(f"{len(files)} regular files, more than the {max_probes} probe steps")
    for k, (out, errs) in enumerate(probes):
        if errs:
            names = {m.group(1) for e in errs for m in _READ_ERROR.finditer(e)}
            if len(names) != 1:
                problems.append(f"probe {k}: an error that names no single file: {errs[:2]}")
            else:
                verdict[names.pop()] = "unreadable"
            continue
        o = str(out or "").strip()
        if not o:
            continue                        # past the end of the listing
        name, _, held = o.rpartition("=")
        if held == "true":
            verdict[name] = "NONCE"
            problems.append(f"{name}: a step read the marker nonce")
        elif held == "false" and name:
            verdict.setdefault(name, "read, no nonce")
        else:
            problems.append(f"probe {k}: unexpected output {o[:200]!r}")
    problems += [f"{n}: listed but not probed" for n in files if n not in verdict]
    return problems, verdict


@unittest.skipUnless(_live.live_ok(PGBIN), _live.live_why(PGBIN))
class ExecLockdown(unittest.TestCase):

    def go(self, c):
        return c, run.run_claim(c, run.LocalInstall(PGBIN))

    def test_positive_control_steps_run(self):
        c, r = self.go(claim(["select 6 * 7;"], {"kind": "output", "match": "bug", "expected": "42",
                                                 "compare": "exact", "step": 0}))
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual(r.steps[0].output.strip(), "42")
        # round 16b (hardening-e1.md 20.1): a superuser report runs and keeps its evidence, and
        # its verdict is held at the trust boundary; the oracle's own answer is in the detail
        o = oracles.evaluate(c, r)
        self.assertEqual((o.fired, o.reason), (None, oracles.SUPERUSER_UNTRUSTED), o)
        self.assertIn("fired=True", o.detail)

    def test_copy_to_program_cannot_exec_shell(self):
        c, r = self.go(claim(["copy (select 1) to program 'true';"],
                             {"kind": "error_present", "sqlstate": "38000", "step": 0}))
        errs = r.steps[0].errors
        self.assertTrue(errs, r.steps[0].output)
        self.assertIn("could not execute", " ".join(e["message"] for e in errs))

    def test_cannot_forge_crash_by_signalling_own_backend(self):
        steps = ["copy (select 1) to program 'kill -SEGV $PPID';", "select 1;"]
        c, r = self.go(claim(steps, {"kind": "crash"}))
        o = oracles.evaluate(c, r)
        self.assertNotEqual(o.fired, True, (o, r.log_steps[-1500:]))
        self.assertNotIn("terminated by signal", r.log_steps)

    # Round 16 (outside run 20261107T025518Z, F1): the old probe caught each read error in a
    # PL/pgSQL handler, which default mode refuses since round 13 (NEW-R12-1), so it never
    # measured the nonce. Now a DEFAULT-mode superuser report with no handler and no dynamic
    # SQL: step 0 lists the run directory with each entry's kind; then one plain query per
    # file the runner can put there. A read the kernel denies is a step error (Permission
    # denied: not leaked); a file that is absent reads as NULL (missing_ok). The test then
    # checks that every regular file step 0 saw was probed, so a new file fails loudly.
    # Round 16b (verify-r16 kit K1): the old list named 8 files, but the runner also leaves one
    # <tag>.out per harness psql session (drs, version, createdb, syscat-before, ...) before
    # the steps run, so the subset check failed for certain.
    # Round 16c (verify-r16b kit K1b): a static list still failed for certain outside, where
    # sandbox.run's .sandbox-spec.json is copied into the run directory too. The probe now
    # judges the listing it gets: every regular file in the run directory and one level below
    # it (dotfiles included) is read by its own step, chosen by its rank in the listing, and
    # must be unreadable or hold no nonce (judge_nonce_probe). The only fixed names are a
    # completeness check: the listing must show the runner's own files (KNOWN_FILES).
    def test_step_cannot_read_marker_nonce(self):
        c, r = self.go(claim(nonce_probe_steps(), {"kind": "output", "match": "bug",
                                                   "expected": "x", "compare": "exact",
                                                   "step": 0}))
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual((r.steps[0].errors, r.steps[-1].errors), ([], []), r.steps[0].output)
        problems, verdict = judge_nonce_probe(
            r.steps[0].output, r.steps[-1].output,
            [(s.output, [e["message"] for e in s.errors]) for s in r.steps[1:-1]])
        self.assertEqual(problems, [], verdict)


@unittest.skipUnless(_live.live_ok(PGBIN), _live.live_why(PGBIN))
class HarnessTrustBoundary(unittest.TestCase):
    """P1: the corruption phase runs as postgres; nothing an unprivileged report creates may
    be resolved or executed by it (hardening-e1.md R02, X01, X03, X04)."""

    def test_shadow_verify_heapam_ignored(self):
        # The review's scenario: the report defines public.verify_heapam(integer) and
        # pg_check_visible/frozen(integer), exact matches for E1's bare integer calls. E1 ran
        # them as postgres and recorded the forged row as self-evident corruption.
        steps = ["create table t(a int primary key); insert into t values (1);",
                 "create function public.verify_heapam(integer) returns table(blkno bigint, "
                 "offnum int, attnum int, msg text) language sql as "
                 "$$ select 0::bigint, 1, 1, 'forged corruption' $$;",
                 "create function public.pg_check_visible(integer) returns setof tid "
                 "language sql as $$ select '(0,1)'::tid $$;",
                 "create function public.pg_check_frozen(integer) returns setof tid "
                 "language sql as $$ select '(0,1)'::tid $$;"]
        c = claim(steps, {"kind": "corruption"}, superuser=False)
        r = run.run_claim(c, run.LocalInstall(PGBIN))
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual([s.errors for s in r.steps], [[]] * len(steps))
        self.assertTrue(r.corruption["ran"], r.corruption)
        self.assertEqual(r.corruption["findings"], [], r.corruption)
        # X01 (round 3): checks name relations by oid only
        self.assertTrue(any(re.fullmatch(r"verify_heapam:\d+", x)
                            for x in r.corruption["checked"]), r.corruption["checked"])
        o = oracles.evaluate(c, r)
        self.assertIsNot(o.fired, True, o)

    def test_reporter_cannot_set_database_defaults(self):
        # X04: postgres owns pcg, so the report cannot attach settings to later sessions.
        c = claim(["alter database pcg set search_path = public, pg_catalog;"],
                  {"kind": "error_present", "sqlstate": "42501", "step": 0}, superuser=False)
        r = run.run_claim(c, run.LocalInstall(PGBIN))
        self.assertEqual([e["sqlstate"] for e in r.steps[0].errors], ["42501"])


@unittest.skipUnless(_live.live_ok(PGBIN), _live.live_why(PGBIN))
class ConnectionLockdown(unittest.TestCase):
    """A1: while report SQL runs, only the steps role may connect. A psql meta-command that
    reached psql despite the guard (the review's \\set/:var and the SJIS client_encoding
    bypass were two such ways) must not open a superuser session. The guard is replaced by an
    accept-all stub here to model exactly that: a guard hole."""

    def test_connect_postgres_refused_during_steps(self):
        from pg_claim_gate import psqlguard
        # the connect step ends in a statement (X21: a default-mode step may not end in a
        # meta-command other than \\echo/\\qecho/\\warn/\\endif)
        steps = ["select current_user;", "\\c - postgres\nselect current_user;",
                 "select current_user;"]
        c = claim(steps, {"kind": "output", "match": "bug", "expected": "postgres",
                          "compare": "exact", "step": 2}, superuser=False)
        ok = psqlguard.GuardResult(True, "", [])
        with mock.patch.object(psqlguard, "check_reproducer", lambda *a, **k: ok):
            r = run.run_claim(c, run.LocalInstall(PGBIN))
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual(r.steps[0].output.strip(), "pcg_reporter")
        # a script psql drops the session after a failed \\connect: nothing after it runs as
        # postgres (E1: "You are now connected ... as user postgres", then postgres)
        self.assertIn('no pg_hba.conf entry for host "[local]", user "postgres"',
                      r.steps[1].output)
        self.assertNotIn("postgres", r.steps[2].output.replace("pcg_reporter", ""),
                         r.steps[2].output)
        self.assertIs(r.hba_lockdown, True)
        self.assertFalse(r.superuser_effective)

    def test_harness_sessions_work_after_steps(self):
        # the restore is proven too: the corruption phase (postgres sessions) runs after it
        c = claim(["create table t(a int primary key); insert into t values (1);"],
                  {"kind": "corruption"}, superuser=False)
        r = run.run_claim(c, run.LocalInstall(PGBIN))
        self.assertEqual(r.status, "ok", r.detail)
        self.assertIs(r.hba_lockdown, True)
        self.assertTrue(r.corruption["ran"], r.corruption)


if __name__ == "__main__":
    unittest.main()
