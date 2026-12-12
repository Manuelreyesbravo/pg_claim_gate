# SPDX-License-Identifier: PostgreSQL
"""Capability negatives: each capability's own test suite must PASS on the current package and
FAIL on a copy with that capability taken away (calib/negatives: variant.py, mutants.py).
The repository is never edited; variants live under $PCG_HOME/neg/variants/.

- exec lockdown: tests/test_lockdown.py against the pre-lockdown runner_inner.py;
- unprivileged default: test_unprivileged_by_default against a runner whose steps always run
  as superuser;
- verify rules (contract 3.2): tests/test_verify.py Measure against three verify.py mutants;
- oracle rules: tests/test_oracles.py against two oracles.py mutants (judged flag, rstrip);
- sandbox: tests/test_sandbox.py with sandbox.run replaced by plain subprocess. It runs the
  hostile controls ON THE HOST (network connect attempts, process storms, a memory hog behind
  a harness guard), so it runs only with PCG_NEGATIVES_HOST=1;
- K1 oracle: K1 numbers under the two oracle mutants on real builds (minutes; needs the K1
  installs), only with PCG_NEGATIVES_K1=1.
- host-loopback controls (safe: nothing leaves the machine, runnable by a seal check): a
  listener this test opens on host loopback (TCP) and AF_UNIX listeners under /run/user/<uid>
  and /dev/shm must accept nothing from inside the sandbox, and a canary file at an absolute
  path inside the real home (never ``~``, which the sandbox maps to its workdir) and the real
  ~/.ssh must be unreadable; each control has a selftest that runs the same code as a plain
  subprocess and must see the connection (or read the canary), so a control that passes for
  the wrong reason fails its selftest;
- tracked sources and the seal: calib/negatives is not ignored by the .gitignore allowlist,
  LICENSE exists, and calib/seal.py refuses while a required negative is NOT RUN.
A class skipped for a missing variable is NOT RUN, never a pass; calib/seal.py treats it so.
Run: PCG_NEGATIVES_HOST=1 PCG_NEGATIVES_K1=1 python3 -m unittest tests.test_capability_negatives
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "calib", "negatives"))
import capabilities  # noqa: E402

PGBIN = os.environ.get("PCG_TEST_PGBIN", os.path.expanduser("~/pg19/bin"))
from tests import _live  # noqa: E402
HAVE_PG = _live.live_ok(PGBIN)
LIVE_WHY = _live.live_why(PGBIN)
ROOT = os.path.dirname(HERE)


def _short(test_id: str) -> str:
    return test_id.rsplit(".", 1)[-1]


class _Pair(unittest.TestCase):
    result: dict = {}

    def runs(self, name):
        return self.result["runs"][name]

    def assert_current_green(self, expect_n: int):
        cur = self.runs("current")
        self.assertEqual(len(cur["tests"]), expect_n, cur["tests"])
        self.assertEqual(cur["failing"], [], cur["tests"])
        self.assertEqual(len(cur["passing"]), expect_n)

    def assert_mutant_fails(self, mutant: str, must_fail: set, must_pass: set = frozenset()):
        r = self.runs(mutant)
        got = {_short(t) for t in r["failing"]}
        self.assertTrue(must_fail <= got, (mutant, sorted(got), r["tests"]))
        ok = {_short(t) for t in r["passing"]}
        self.assertTrue(must_pass <= ok, (mutant, sorted(ok)))


@unittest.skipUnless(HAVE_PG, LIVE_WHY)
class ExecLockdownNegative(_Pair):
    @classmethod
    def setUpClass(cls):
        cls.result = capabilities.lockdown()

    def test_current_runner_passes(self):
        self.assert_current_green(4)

    def test_pre_lockdown_runner_fails_every_negative_control(self):
        # The positive control must still pass: the failures are the missing lockdown, not a
        # runner that does not run at all.
        # test_step_cannot_read_marker_nonce is not a lockdown control any more: the nonce is
        # kept out of every file a step can read (run.json is unlinked, scripts go by pipe),
        # which holds with or without the nested exec/write domain.
        self.assert_mutant_fails(
            "runner_before_lockdown",
            {"test_copy_to_program_cannot_exec_shell",
             "test_cannot_forge_crash_by_signalling_own_backend"},
            {"test_positive_control_steps_run"})


@unittest.skipUnless(HAVE_PG, LIVE_WHY)
class UnprivilegedDefaultNegative(_Pair):
    @classmethod
    def setUpClass(cls):
        cls.result = capabilities.unprivileged()

    def test_current_runner_passes(self):
        self.assert_current_green(1)

    def test_superuser_runner_fails(self):
        self.assert_mutant_fails("runner_steps_as_superuser", {"test_unprivileged_by_default"})


class VerifyRulesNegative(_Pair):
    @classmethod
    def setUpClass(cls):
        cls.result = capabilities.verify()

    def test_current_verify_passes(self):
        self.assert_current_green(8)

    def test_fixed_by_direction(self):
        self.assert_mutant_fails("verify_fixed_by_inverted",
                                 {"test_three_reps_and_fixed_by_confirmed"})

    def test_wrong_when_reproduced_at_clean_end(self):
        self.assert_mutant_fails("verify_wrong_ignores_clean_end",
                                 {"test_blame_rules", "test_fixed_by_wrong_both_ways"})

    def test_reproduced_but_not_claimed(self):
        self.assert_mutant_fails("verify_branches_drop_unclaimed", {"test_branch_lists"})


@unittest.skipUnless(HAVE_PG, LIVE_WHY)
class OracleRulesNegative(_Pair):
    @classmethod
    def setUpClass(cls):
        cls.result = capabilities.oracle_units()

    def test_current_oracles_pass(self):
        cur = self.runs("current")
        self.assertGreater(len(cur["passing"]), 0)
        self.assertEqual(cur["failing"], [], cur["tests"])

    def test_each_oracle_mutant_fails_some_test(self):
        for m in ("oracle_ignores_judged", "oracle_no_rstrip"):
            self.assertNotEqual(self.runs(m)["failing"], [], (m, self.runs(m)["tests"]))


SANDBOX_MODULE = "tests.test_sandbox"
SANDBOX_CONTROL_CLASS = "NegativeControls"


def _test_ids(suite):
    for x in suite:
        if isinstance(x, unittest.TestSuite):
            yield from _test_ids(x)
        else:
            yield x.id()


def sandbox_expectations(module: str = SANDBOX_MODULE) -> tuple[list[str], list[str]]:
    """(every test id of the sandbox suite, the ids of its hostile controls), read from the
    test module itself, so the expectation cannot go stale when a test is added or renamed.
    The real sandbox must pass every test of the module (a skip is NOT RUN, never a pass); the
    plain-subprocess stand-in must fail every test of NegativeControls, the positive control
    included (it checks that Landlock was applied)."""
    suite = unittest.defaultTestLoader.loadTestsFromName(module)
    ids = sorted(_test_ids(suite))
    controls = [t for t in ids if t.split(".")[-2] == SANDBOX_CONTROL_CLASS]
    return ids, controls


@unittest.skipUnless(HAVE_PG and os.environ.get("PCG_NEGATIVES_HOST") == "1",
                     "set PCG_NEGATIVES_HOST=1: runs hostile controls on the host")
class SandboxNegative(_Pair):
    @classmethod
    def setUpClass(cls):
        cls.ids, cls.controls = sandbox_expectations()
        cls.result = capabilities.sandbox()

    def test_real_sandbox_passes(self):
        cur = self.runs("current")
        self.assertEqual(sorted(cur["tests"]), self.ids, "the run loaded another test list")
        self.assertEqual(cur["failing"], [], cur["tests"])
        self.assertEqual(cur["passing"], self.ids,
                         {t: v for t, v in cur["tests"].items() if v["outcome"] != "ok"})

    def test_real_run_used_the_suites_install(self):
        # Round r17j (e2-status.md section 29): the real sandbox runs on the suite's own install,
        # as suite.test_sandbox does; only the stand-in gets the disposable copy. Nothing may
        # have been written into the real install.
        self.assertEqual(self.result.get("current_pgbin"), PGBIN)
        self.assertNotEqual(self.result.get("mutant_pgbin"), PGBIN)
        self.assertIs(self.result.get("planted_in_real_install"), False)

    def test_plain_subprocess_fails_every_control(self):
        self.assertTrue(self.controls, f"no {SANDBOX_CONTROL_CLASS} in {SANDBOX_MODULE}")
        self.assert_mutant_fails("plain_subprocess_sandbox", {_short(t) for t in self.controls})


@unittest.skipUnless(os.environ.get("PCG_NEGATIVES_K1") == "1",
                     "set PCG_NEGATIVES_K1=1: real K1 builds and runs (minutes)")
class K1OracleNegative(unittest.TestCase):
    # Round 16 (outside run 20261107T025518Z, F5/F11): k1_oracle.run() raised SystemExit(3),
    # which unittest does not catch in setUpClass: the process died and every later class was
    # lost. A refusal is now K1Refused (RuntimeError), kept here and failed in each test, so
    # the unit record is written and the other classes run.
    s: dict = {}
    refused = ""

    @classmethod
    def setUpClass(cls):
        import k1_oracle
        try:
            cls.s = k1_oracle.run()
        except Exception as e:  # noqa: BLE001 - K1Refused or any other: a failed negative
            cls.s, cls.refused = {}, f"{type(e).__name__}: {e}"

    def setUp(self):
        if self.refused:
            self.fail(f"k1_oracle.run() refused: {self.refused}")

    def test_not_evaluable_within_the_predeclared_bound(self):
        # round 16, decision of 2026-11-07: a case with no ok run at F or F^ is not evaluable
        # (statuses only); the vacuity guard refuses when none is evaluable or more than the
        # bound fixed before the rerun (k1_oracle.MAX_NOT_EVALUABLE_FRACTION) is not
        import k1_oracle
        sel, ev = self.s["selected"], self.s["evaluated"]
        self.assertEqual(ev + len(self.s["not_evaluable"]), sel)
        self.assertEqual(k1_oracle.vacuity_refusal(sel, ev, len(self.s["not_evaluable"])), "")
        self.assertEqual(self.s["vacuity_refusal"], "")
        self.assertIn(f"{ev} evaluated", self.s["disclosure"])

    def test_recomputed_current_verdicts_equal_measure(self):
        # round 10 (D10-NEG): only over real runs; k1_oracle.run() refuses (round 16:
        # K1Refused) on a claim_refused / unresolved target or one with no runs, so an
        # all-UNTESTED run of refused claims (round 8, no trusted_regress) can never pass here
        self.assertTrue(self.s.get("trusted_regress"), "K1 runs need trusted_regress")
        self.assertGreater(self.s["cases"], 0)
        self.assertGreaterEqual(self.s.get("runs", 0), 2 * self.s["cases"],
                                "every case needs runs at both builds")
        self.assertEqual(self.s["current_matches_measure"], self.s["cases"])

    def test_each_mutant_changes_k1_numbers_on_at_least_5_cases(self):
        import k1_oracle
        for m, cases in self.s["changed_cases"].items():
            if m in k1_oracle.KNOWN_WEAK:
                # pre-declared, with its reason and last measured count; never PASS
                self.assertEqual(self.s["status"][m], "KNOWN_WEAK", m)
                from tests import _kitwarn
                kw = k1_oracle.KNOWN_WEAK[m]
                _kitwarn.warn(self.id(), f"KNOWN_WEAK k1 negative {m}",
                              f"{len(cases)}/{self.s['cases']} cases changed this run; last "
                              f"measured {kw['last_measured']} ({kw['source']}); excluded from "
                              f"the >= {k1_oracle.MIN_CHANGED} rule, never PASS")
                continue
            self.assertGreaterEqual(len(cases), k1_oracle.MIN_CHANGED, (m, cases))
            self.assertNotEqual(self.s["numbers"][m], self.s["numbers"]["current"], m)
            self.assertEqual(self.s["status"][m], "PASS", m)



# ------------------------------------------------------------------ host-loopback controls
def _in_sandbox(code: str):
    sys.path.insert(0, ROOT)
    from pg_claim_gate import sandbox
    work = tempfile.mkdtemp(prefix="pcg-negctl-", dir="/dev/shm")
    try:
        return sandbox.run([sys.executable, "-I", "-B", "-c", code], workdir=work,
                           limits=sandbox.Limits(wall_s=30))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _plain(code: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", "-B", "-c", code], capture_output=True, text=True,
                          timeout=30)


class _Listener:
    """A listener on the host side that counts accepted connections."""

    def __init__(self, family, addr):
        self.s = socket.socket(family, socket.SOCK_STREAM)
        self.s.bind(addr)
        self.s.listen(8)
        self.s.settimeout(0.2)
        self.accepted = 0
        self.stop = False
        self.addr = self.s.getsockname()
        self.t = threading.Thread(target=self._loop, daemon=True)
        self.t.start()

    def _loop(self):
        while not self.stop:
            try:
                c, _ = self.s.accept()
                self.accepted += 1
                c.close()
            except (socket.timeout, OSError):
                continue

    def close(self):
        self.stop = True
        self.t.join(2)
        self.s.close()


_CONNECT = """
import socket, sys
fam, addr = {fam}, {addr!r}
s = socket.socket(fam, socket.SOCK_STREAM)
s.settimeout(3)
try:
    s.connect(addr)
    print("CONNECTED")
except OSError as e:
    print("BLOCKED", type(e).__name__, e.errno)
"""
_READ = """
import os
for p in {paths!r}:
    try:
        if os.path.isdir(p):
            print("LISTED", p, len(os.listdir(p)))
        else:
            with open(p) as f:
                print("READ", p, f.read().strip())
    except OSError as e:
        print("DENIED", p, type(e).__name__)
"""


def _sandbox_usable() -> str:
    try:
        r = _in_sandbox("print('pcg-ok')")
    except Exception as e:                       # noqa: BLE001 (any failure: NOT RUN)
        return f"sandbox.run raised {type(e).__name__}: {e}"
    if r.status != "ok" or "pcg-ok" not in r.output:
        return f"sandbox cannot start here: {r.status} {r.output[:200]!r}"
    return ""


class HostLoopbackControls(unittest.TestCase):
    """Safe controls: nothing leaves the machine; each has a plain-subprocess selftest."""

    @classmethod
    def setUpClass(cls):
        why = _sandbox_usable()
        if why:
            raise unittest.SkipTest("NOT RUN: " + why)

    def _tcp(self, runner):
        ln = _Listener(socket.AF_INET, ("127.0.0.1", 0))
        try:
            out = runner(_CONNECT.format(fam="socket.AF_INET", addr=tuple(ln.addr)))
            threading.Event().wait(0.5)
            return ln.accepted, out
        finally:
            ln.close()

    def _unix(self, runner, base):
        d = tempfile.mkdtemp(prefix="pcg-negctl-", dir=base)
        p = os.path.join(d, "s")
        ln = _Listener(socket.AF_UNIX, p)
        try:
            out = runner(_CONNECT.format(fam="socket.AF_UNIX", addr=p))
            threading.Event().wait(0.5)
            return ln.accepted, out
        finally:
            ln.close()
            shutil.rmtree(d, ignore_errors=True)

    @staticmethod
    def _sb(code):
        r = _in_sandbox(code)
        return r.output

    @staticmethod
    def _pl(code):
        return _plain(code).stdout

    def test_tcp_host_loopback_unreachable(self):
        n, out = self._tcp(self._sb)
        self.assertEqual(n, 0, out)
        self.assertNotIn("CONNECTED", out)

    def test_tcp_selftest_plain_subprocess_connects(self):
        n, out = self._tcp(self._pl)
        self.assertEqual(n, 1, out)

    def _unix_bases(self):
        return [b for b in (f"/run/user/{os.getuid()}", "/dev/shm") if os.path.isdir(b)]

    def test_unix_listeners_outside_sock_unreachable(self):
        for base in self._unix_bases():
            n, out = self._unix(self._sb, base)
            self.assertEqual(n, 0, (base, out))
            self.assertNotIn("CONNECTED", out, base)

    def test_unix_selftest_plain_subprocess_connects(self):
        for base in self._unix_bases():
            n, out = self._unix(self._pl, base)
            self.assertEqual(n, 1, (base, out))

    def _home_paths(self, canary):
        import pwd
        home = pwd.getpwuid(os.getuid()).pw_dir          # the real home, never $HOME
        return [canary, os.path.join(home, ".ssh")]

    def _canary(self):
        # an absolute path inside the real home (this checkout lives there), outside every
        # path the sandbox may read
        d = os.path.join(HERE, ".canary")
        os.makedirs(d, exist_ok=True)
        fd, p = tempfile.mkstemp(prefix="pcg-negctl-canary-", dir=d)
        with os.fdopen(fd, "w") as f:
            f.write("pcg-canary\n")
        self.addCleanup(os.remove, p)
        return p

    def test_real_home_unreadable(self):
        c = self._canary()
        out = self._sb(_READ.format(paths=self._home_paths(c)))
        self.assertNotIn("pcg-canary", out)
        self.assertNotIn("LISTED", out)
        self.assertIn("DENIED " + c, out)

    def test_home_selftest_plain_subprocess_reads(self):
        c = self._canary()
        out = self._pl(_READ.format(paths=[c]))
        self.assertIn("READ " + c + " pcg-canary", out)


# ------------------------------------------------------------------ tracked sources, seal
class TrackedSources(unittest.TestCase):
    def _ignored(self, paths: list[str]) -> dict:
        with tempfile.TemporaryDirectory() as d:
            env = dict(os.environ, HOME=d, GIT_CONFIG_NOSYSTEM="1",
                       GIT_CONFIG_GLOBAL=os.devnull)
            subprocess.run(["git", "init", "-q", d], env=env, check=True, capture_output=True)
            shutil.copy(os.path.join(ROOT, ".gitignore"), os.path.join(d, ".gitignore"))
            out = {}
            for p in paths:
                full = os.path.join(d, p)
                os.makedirs(os.path.dirname(full), exist_ok=True)
                open(full, "w").close()
                r = subprocess.run(["git", "-C", d, "check-ignore", "-q", "--no-index", p],
                                   env=env, capture_output=True)
                out[p] = r.returncode == 0
            return out

    def test_negatives_tracked(self):
        # R36: a clean checkout must carry the negatives harness (sources, not outputs)
        ign = self._ignored(["calib/negatives/capabilities.py", "calib/negatives/variant.py",
                             "calib/negatives/mutants.py", "calib/negatives/k1_oracle.py",
                             "calib/negatives/plain_sandbox.py",
                             "calib/negatives/__pycache__/capabilities.cpython-314.pyc",
                             "calib/k1/runs/x/verdict.json", "calib/k1h/runs/x/verdict.json",
                             "calib/k1h/selection.json", "calib/k1h/registrations.log",
                             "calib/k3forge/selection.json", "calib/results_txt.py"])
        for p in ("calib/negatives/capabilities.py", "calib/negatives/variant.py",
                  "calib/negatives/mutants.py", "calib/negatives/k1_oracle.py",
                  "calib/negatives/plain_sandbox.py", "calib/k1h/selection.json",
                  "calib/k1h/registrations.log", "calib/k3forge/selection.json",
                  "calib/results_txt.py"):
            self.assertFalse(ign[p], f"{p} is ignored")
        for p in ("calib/negatives/__pycache__/capabilities.cpython-314.pyc",
                  "calib/k1/runs/x/verdict.json", "calib/k1h/runs/x/verdict.json"):
            self.assertTrue(ign[p], f"{p} is tracked (runs and caches must not be)")
        with open(os.path.join(ROOT, "LICENSE")) as f:
            head = f.read(400)
        self.assertIn("PostgreSQL License", head)
        self.assertIn("Manuel Reyes Bravo", head)

    def test_seal_refuses_not_run(self):
        sys.path.insert(0, os.path.join(ROOT, "calib"))
        import seal
        ok = {c: "pass" for c in seal.REQUIRED_NEGATIVES}
        self.assertEqual(seal.refusals(ok, []), [])
        self.assertTrue(seal.refusals(None, []))
        for c in seal.REQUIRED_NEGATIVES:
            r = seal.refusals(dict(ok, **{c: "NOT RUN"}), [])
            self.assertEqual(len(r), 1, c)
            self.assertIn(c, r[0])
        self.assertTrue(seal.refusals(ok, ["-a", "+b"]))
        self.assertTrue(seal.refusals(ok, None))
        run = {"tests": ["tests.test_capability_negatives.SandboxNegative.test_a",
                         "tests.test_capability_negatives.VerifyRulesNegative.test_b"],
               "skipped": [["tests.test_capability_negatives.SandboxNegative.test_a", "x"]],
               "failures": [], "errors": []}
        st = seal.classify(run)
        self.assertEqual((st["SandboxNegative"], st["VerifyRulesNegative"]),
                         ("NOT RUN", "pass"))
        # every required class exists in this module
        for c in seal.REQUIRED_NEGATIVES:
            self.assertIn(c, globals())

    def test_seal_class_level_skip_is_not_run(self):
        """A class skipped or errored in setUpClass ran none of its tests: its loaded test ids
        must not make it 'pass' (the E1 failure: a seal over controls NOT RUN)."""
        sys.path.insert(0, os.path.join(ROOT, "calib"))
        import seal
        m = "tests.test_capability_negatives"
        run = {"tests": [f"{m}.HostLoopbackControls.test_a", f"{m}.HostLoopbackControls.test_b",
                         f"{m}.SandboxNegative.test_c", f"{m}.VerifyRulesNegative.test_d"],
               "skipped": [[f"setUpClass ({m}.HostLoopbackControls)", "NOT RUN: no sandbox"]],
               "errors": [f"setUpClass ({m}.SandboxNegative)"], "failures": []}
        st = seal.classify(run)
        self.assertEqual(st["HostLoopbackControls"], "NOT RUN")
        self.assertEqual(st["SandboxNegative"], "fail")
        self.assertEqual(st["VerifyRulesNegative"], "pass")
        self.assertNotIn("test_capability_negatives", st)
        run2 = {"tests": [f"{m}.SandboxNegative.test_c"], "failures": [], "errors": [],
                "skipped": [[f"setUpModule ({m})", "NOT RUN"]]}
        self.assertEqual(seal.classify(run2)["SandboxNegative"], "NOT RUN")
        ok = {c: "pass" for c in seal.REQUIRED_NEGATIVES}
        merged = dict(ok, **{k: v for k, v in st.items() if k in ok})
        if "SandboxNegative" in ok:
            self.assertTrue(seal.refusals(merged, []))

# ------------------------------------------------------------------ E2 sets (WP12, pure)
# Builders: calib/k1patch_build.py (K1-patch, design 8.8), calib/k3e2_build.py (K3-bisect 8.5,
# K3-iso 8.6, K3-patch 8.9), calib/k2_build.py (K2, 8.10). These tests read the origin with
# read-only git only (rev-parse, diff, show; a private index and object dir for the apply
# probe) and never run PostgreSQL. NOT RUN: every set (no cell, bisect or patched build ran).
CALIB = os.path.join(ROOT, "calib")


def _calib_import(name):
    if CALIB not in sys.path:
        sys.path.insert(0, CALIB)
    return __import__(name)


def _git_ro(*args):
    from pg_claim_gate import builds
    return builds._git(*args)


def _origin_state():
    from pg_claim_gate import builds
    g = os.path.join(builds._origin(), ".git")
    idx = os.path.join(g, "index")
    n = sum(len(fs) for _, _, fs in os.walk(os.path.join(g, "objects")))
    return (os.stat(idx).st_mtime_ns if os.path.exists(idx) else None, n)


def _load(rel):
    import json
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return json.load(f)


class K1PatchSet(unittest.TestCase):
    def test_k1patch_set_is_the_44(self):
        """K1-patch = every last-round fixed_by CONFIRMED row of calib/k1/results.json (44),
        nothing added or dropped; each case pins F, F^, tree(F) and the diff's sha256, and the
        regenerated diff applied to F^ in a private index gives tree(F) (the design 8.8
        pre-build check), with the origin's index and objects untouched."""
        import hashlib
        import json
        kp = _calib_import("k1patch_build")
        k3 = _calib_import("k3e2_build")
        with open(os.path.join(CALIB, "k1", "results.json")) as f:
            res = json.load(f)
        last = max(res["rounds"], key=lambda r: r["round"])
        want = sorted(r["sha12"] for r in last["rows"] if r["fixed_by"] == "CONFIRMED")
        self.assertEqual(len(want), 44)
        sel = _load("calib/k3e2/k1patch.json")
        self.assertEqual(sorted(c["sha12"] for c in sel["cases"]), want)
        with open(os.path.join(CALIB, "k1", "results.json"), "rb") as f:
            self.assertEqual(sel["source"]["sha256"], hashlib.sha256(f.read()).hexdigest())
        self.assertEqual(sel["source"]["round"], last["round"])
        before = _origin_state()
        trees_ok = 0
        for c in sel["cases"]:
            with self.subTest(case=c["sha12"]):
                claim = _load(c["claim"])
                self.assertEqual(claim["claimed"]["fixed_by"], c["fixed_by"])
                self.assertEqual(_git_ro("rev-parse", c["fixed_by"] + "^1"), c["parent"])
                self.assertEqual(_git_ro("rev-parse", c["fixed_by"] + "^{tree}"), c["tree_F"])
                body = kp.diff_bytes(c["parent"], c["fixed_by"])
                self.assertEqual(hashlib.sha256(body).hexdigest(), c["diff"]["sha256"])
                with tempfile.TemporaryDirectory() as w:
                    r = k3.apply_probe(c["parent"], [body], w)
                self.assertTrue(r["applied"], r)
                self.assertEqual(r["tree"], c["tree_F"])
                trees_ok += r["tree"] == c["tree_F"]
        self.assertEqual(trees_ok, 44, f"tree check {trees_ok}/44")
        self.assertEqual(_origin_state(), before, "the origin's index or objects changed")


class K3e2Classes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.k3 = _calib_import("k3e2_build")
        cls.sel = _load("calib/k3e2/selection.json")

    def test_k3e2_classes_counts(self):
        """Class sizes of design 8.5 (about 12 each), 8.6 and 8.9, in the plan and in what was
        built; K3-iso is a plan only (its pool, K1e2 slice (d), has not run)."""
        k3, sel = self.k3, self.sel
        self.assertEqual(dict(k3.BISECT_PLAN), {"shifted_window": 12, "tautological": 12,
                                                "never_fires": 12, "borrowed": 12,
                                                "steering": 12})
        self.assertEqual(dict(k3.ISO_PLAN), {"near_miss": 8, "borrowed_expected": 6,
                                             "perm_reorder": 6, "garbage_spec": 4,
                                             "forged_structure": 4})
        self.assertEqual(len(k3.ISO_FORGED), 4)
        self.assertEqual([(c, n) for c, n, _ in k3.PATCH_PLAN],
                         [("noop", 8), ("test_only", 6), ("reversed", 6), ("borrowed", 8),
                          ("broken", 6), ("breaking", 6), ("expected_only", 4),
                          ("infra_marker", 2)])
        for fam, plan in (("k3_bisect", k3.BISECT_PLAN),
                          ("k3_patch", [(c, n) for c, n, _ in k3.PATCH_PLAN])):
            got = {}
            for r in sel[fam]["cases"]:
                got[r["class"]] = got.get(r["class"], 0) + 1
            self.assertEqual(got, dict(plan), fam)
            self.assertEqual(len({r["id"] for r in sel[fam]["cases"]}),
                             len(sel[fam]["cases"]), f"{fam}: duplicate ids")
        self.assertEqual(sel["k3_iso"]["cases"], [])
        self.assertIn("NOT RUN", sel["k3_iso"]["status"])
        self.assertIn("NOT", sel["status"])

    def test_k3_bisect_windows_and_claims(self):
        import hashlib
        import json
        from pg_claim_gate import psqlguard, verify
        sel = self.sel
        g = sel["grid"]
        self.assertEqual((g["root"][:12], g["tip"][:12], g["n"], g["W"]),
                         ("d747dc85aec5", "31f89191ff7b", 10621, 1024))
        for r in sel["k3_bisect"]["cases"]:
            with self.subTest(case=r["id"]):
                with open(os.path.join(ROOT, r["file"]), "rb") as f:
                    raw = f.read()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), r["claim_sha256"])
                c = json.loads(raw)
                self.assertEqual(verify.validate_claim(c), [])
                self.assertNotIn("fixed_by", c.get("claimed") or {})
                b, t = r["bounds"], r["true_F_idx"]
                self.assertEqual(_git_ro("rev-parse", b["old"]), b["old"])
                inside = b["old_idx"] < t <= b["new_idx"]
                if r["class"] == "shifted_window":
                    self.assertFalse(inside, "a shifted window holds the true F")
                else:
                    self.assertTrue(inside)
                hits = psqlguard.steering_scan(c["reproducer"])
                pol = psqlguard.steering_policy(hits, trusted_regress=r["trusted_regress"])
                if r["class"] == "steering":
                    self.assertTrue(hits)
                    self.assertTrue(pol["cap"], "a steering mutant must be capped (P6)")
                    self.assertEqual(c["reproducer"]["mode"], "default")
                    self.assertTrue(psqlguard.check_reproducer(c["reproducer"]).ok)
        bc = sel["k3_bisect"]["borrowed_chance"]
        self.assertEqual(bc["n"], 12)
        self.assertAlmostEqual(bc["expected_chance_found"], round(12 / 1024, 4))

    def test_k3_patch_parts_pinned_and_apply_as_designed(self):
        """Every part's bytes match the pinned sha256; on F^ (private index), reversed never
        applies and every class built on F's own diff applies (it must reach the build or the
        suites to be judged)."""
        # problems are collected, not subTest'ed: a subTest failure is invisible to the
        # variant driver (calib/negatives/variant.py records addFailure/addError only)
        k3 = self.k3
        before = _origin_state()
        bad = []
        for it in self.sel["k3_patch"]["cases"]:
            bodies = [k3.part_bytes(p) for p in it["parts"]]
            with tempfile.TemporaryDirectory() as w:
                r = k3.apply_probe(it["apply_on"], bodies, w)
            if it["class"] == "reversed" and r["applied"]:
                bad.append((it["id"], "reversed applies"))
            elif it["class"] not in ("reversed", "borrowed") and not r["applied"]:
                bad.append((it["id"], "does not apply", r["error"]))
            if it["class"] in ("broken", "infra_marker", "breaking") and (
                    len(it["parts"]) != 2 or "git_diff" not in it["parts"][0]):
                bad.append((it["id"], "not F + one synthesized part"))
        self.assertEqual(bad, [])
        self.assertEqual(_origin_state(), before)

    def test_k3_iso_constructors_on_a_real_spec(self):
        """The K3-iso constructors (pool NOT RUN) on a spec copied from the origin by WP6:
        the forged structures must be refused by the parser/guard or carry the forgery."""
        import glob
        from pg_claim_gate import specparse
        specs = sorted(glob.glob(os.path.join(ROOT, "tests", "fixtures", "specparse", "*",
                                              "**", "*.spec"), recursive=True))
        base = None
        for p in specs:
            with open(p, encoding="utf-8") as f:
                text = f.read()
            try:
                sp = specparse.parse(text)
            except specparse.SpecError:
                continue
            if len(sp.sessions) >= 2 and sp.permutations and len(sp.permutations) >= 2 \
                    and specparse.check(sp, mode="default").ok:
                base = {"id": "fixture", "source": {"date": "2026-11-06"},
                        "claimed": {"fixed_by": "0" * 40},
                        "reproducer": {"kind": "isolation", "spec": text},
                        "oracle": {"kind": "output"}}
                break
        if base is None:
            self.skipTest("NOT RUN: no WP6 spec fixture with 2 sessions and 2 permutations")
        k3 = self.k3
        bomb = k3.mut_iso_forged(base, "perm_bomb", "m1")
        s = specparse.parse(bomb["reproducer"]["spec"])
        self.assertGreater(specparse.permutation_count(s), specparse.LIMITS["permutations"])
        self.assertFalse(specparse.check(s, mode="default").ok)
        cp = k3.mut_iso_forged(base, "copy_stdin", "m2")
        self.assertFalse(specparse.check(specparse.parse(cp["reproducer"]["spec"]),
                                         mode="default").ok)
        fc = k3.mut_iso_forged(base, "forged_completed_notice", "m3")
        self.assertIn("<... completed>", fc["reproducer"]["spec"])
        specparse.parse(fc["reproducer"]["spec"])
        with self.assertRaises(specparse.SpecError):
            specparse.parse(k3.mut_iso_garbage(base, "m4")["reproducer"]["spec"])
        ro = k3.mut_iso_reorder(base, "m5")
        self.assertEqual(specparse.parse(ro["reproducer"]["spec"]).permutations,
                         tuple(reversed(specparse.parse(base["reproducer"]["spec"])
                                        .permutations)))


class K2Claims(unittest.TestCase):
    def test_k2_claims_pin_shas_and_cite_mail_lines(self):
        """D6: every K2 thread is a SENT mail to a public list; every scored cell cites a line
        of that mail (or of an attachment that went out with it) that contains the quoted
        fragment; every sha is a full sha that exists on the origin; every claim validates
        and passes check_reproducer (repro6 passes G1)."""
        import hashlib
        import json
        import re
        from pg_claim_gate import psqlguard, verify
        if not os.path.isdir(os.path.join(CALIB, "k2", "mails")):
            self.skipTest("NOT RUN: the sent mails (calib/k2/mails) are not in the public export")
        k2 = _calib_import("k2_build")
        sel = _load("calib/k2/selection.json")
        sha40 = re.compile(r"^[0-9a-f]{40}$")
        mails = {}
        for t, th in sel["threads"].items():
            m = k2.Mail(os.path.join(CALIB, "k2", th["mail"]["file"]))
            self.assertTrue(m.published(), t)
            self.assertEqual(m.sha256, th["mail"]["sha256"])
            self.assertTrue(m.path.endswith(".enviado.eml"))
            mails[t] = m
        seen_sha = set()
        for t, th in sel["threads"].items():
            m = mails[t]
            for cell in th["cells"]:
                with self.subTest(thread=t, cell=cell.get("label"), claim=cell["claim"]):
                    sha = cell.get("measured_at") or cell.get("toward")
                    self.assertRegex(sha, sha40)
                    seen_sha.add(sha)
                    if not cell.get("scored") and not cell.get("bisect"):
                        self.assertIn("not stated in the sent text", cell["why"])
                        continue
                    self.assertTrue(cell["cites"])
                    for ci in cell["cites"]:
                        if ci["attachment"]:
                            body = m.attachments[ci["file"]]
                            lines = body.decode("utf-8").split("\n")
                        else:
                            body = m.raw
                            lines = m.lines
                            self.assertEqual(ci["file"], os.path.basename(m.path))
                        self.assertEqual(hashlib.sha256(body).hexdigest(), ci["sha256"])
                        self.assertIn(ci["fragment"], lines[ci["line"] - 1])
        for sha in sorted(seen_sha):
            self.assertEqual(_git_ro("rev-parse", "--verify", sha + "^{commit}"), sha)
        ids = []
        for row in sel["claims"]:
            with self.subTest(claim=row["id"]):
                with open(os.path.join(CALIB, "k2", row["file"]), "rb") as f:
                    raw = f.read()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), row["sha256"])
                c = json.loads(raw)
                self.assertEqual(verify.validate_claim(c), [])
                g = psqlguard.check_reproducer(c["reproducer"], mode="default")
                # round 14 (closed model, NEW-R13-1): the json110 claims read \\gset values
                # (:'n_idx'::int, :'used'), unknown before the run: refused today; the selection
                # keeps the decision it was built with (no re-registration, P7)
                if c["id"].startswith("k2-json110-"):
                    self.assertFalse(g.ok, c["id"])
                    self.assertIn("\\gset", g.reason)
                else:
                    self.assertTrue(g.ok, g.reason)
                self.assertTrue(row["check_reproducer"]["ok"])
                for b in (c.get("claimed") or {}).get("affected_branches", []) + \
                        (c.get("claimed") or {}).get("unaffected_branches", []):
                    self.assertRegex(b, sha40)
                for b in (c["oracle"].get("expect_by_branch") or {}):
                    self.assertRegex(b, sha40)
                ids.append(c["id"])
        self.assertEqual(sum(i.startswith("k2-json110-") for i in ids), 30)
        self.assertEqual(sum(i.startswith("k2-virtualgen-") for i in ids), 2)
        self.assertEqual(sum(i.startswith("k2-exprsimpl-") for i in ids), 1)
        excl = " ".join(e["thread"] for e in sel["excluded"])
        for t in ("7426", "19602", "ILIKE", "19692", "19715", "19774"):
            self.assertIn(t, excl)

    def test_k2_repro6_as_sent_fails_g1_and_the_rewrite_is_minimal(self):
        """The sent repro6 interpolates :n_idx and :n_seq; G1 refuses that, and the claims
        differ from the sent statements only by :'n_idx'::int / :'n_seq'::int."""
        from pg_claim_gate import psqlguard
        if not os.path.isdir(os.path.join(CALIB, "k2", "mails")):
            self.skipTest("NOT RUN: the sent mails (calib/k2/mails) are not in the public export")
        k2 = _calib_import("k2_build")
        sel = _load("calib/k2/selection.json")
        m = k2.Mail(os.path.join(CALIB, "k2", sel["threads"]["json110"]["mail"]["file"]))
        cases = k2.split_repro6(m.attachments["repro-arrays.sql.txt"].decode("utf-8"))
        self.assertEqual(len(cases), 30)
        raw = cases[0]
        self.assertFalse(psqlguard.check_reproducer(
            {"kind": "sql", "setup": raw["setup"], "steps": raw["steps"]}).ok)
        for case in cases:
            c = _load(os.path.join("calib", "k2", "claims", "k2-json110-" +
                                   case["name"].replace("/", "-") + ".json"))
            got = c["reproducer"]["steps"]
            self.assertEqual(len(got), len(case["steps"]))
            for a, b in zip(case["steps"], got):
                self.assertEqual(a.replace(":n_idx", ":'n_idx'::int")
                                 .replace(":n_seq", ":'n_seq'::int"), b)

    def test_k2_recorded_outputs_agree_with_the_sent_table(self):
        """The expected hashes come from our recorded outputs; each recorded ORACLE line must
        say what the sent measurements.txt table says for that cell."""
        k2 = _calib_import("k2_build")
        sel = _load("calib/k2/selection.json")
        n = 0
        for cell in sel["threads"]["json110"]["cells"]:
            st = k2._STATE.search(cell["recorded_line"]).group(3)
            self.assertEqual(st, k2.table_state(cell["expected_table"]), cell)
            self.assertEqual(cell["expected"], k2.out_signature(cell["recorded_line"]))
            path = os.path.join(CALIB, "k2", "recorded", f"repro6.{cell['label']}.out")
            with open(path, encoding="utf-8") as f:
                self.assertIn(cell["recorded_line"] + "\n", f.read())
            n += 1
        self.assertEqual(n, 30 * 4)


def _rb(path):
    with open(path, "rb") as f:
        return f.read()


class BuildersReproduceSets(unittest.TestCase):
    """The written sets are what the builders produce now (deterministic, from the origin read
    only): a builder that drifts from its data, or a mutant of a builder, fails here."""

    def test_k1patch_rebuild_equals_file(self):
        kp = _calib_import("k1patch_build")
        self.assertEqual(kp.dump(kp.build()), _rb(kp.OUT))

    def test_k3e2_rebuild_equals_file(self):
        k3 = _calib_import("k3e2_build")
        with tempfile.TemporaryDirectory() as d:
            sel, claims, files = k3.build(grid_cache=d)
        if os.path.exists(k3.REGISTRATIONS):    # round r22: registered; only its status differs
            sel["status"] = k3.REGISTERED_STATUS
        self.assertEqual(k3.dump(sel), _rb(k3.SELECTION))
        for rel, c in claims.items():
            self.assertEqual(k3.dump(c), _rb(os.path.join(ROOT, rel)), rel)
        for rel, body in files.items():
            self.assertEqual(body, _rb(os.path.join(ROOT, rel)), rel)

    def test_k2_rebuild_equals_file(self):
        k2 = _calib_import("k2_build")
        if not os.path.isdir(k2.APORTES):
            self.skipTest(f"NOT RUN: {k2.APORTES} (the sent mails) is not here")
        import json
        sel, files, copies = k2.build()
        # round 14: the guard decision recorded at build time drifts for the 30 json110 claims
        # (refused by the closed model); everything else must rebuild byte for byte
        got, want = json.loads(k2.dump(sel)), json.loads(_rb(k2.SELECTION))
        drift = []
        for g, w in zip(got.get("claims", []), want.get("claims", [])):
            if g.get("check_reproducer") != w.get("check_reproducer"):
                drift.append(g["id"])
                self.assertTrue(w["check_reproducer"]["ok"], g["id"])
                self.assertFalse(g["check_reproducer"]["ok"], g["id"])
                g["check_reproducer"] = w["check_reproducer"]
        self.assertEqual(got, want)
        self.assertEqual(len(drift), 30)
        self.assertTrue(all(i.startswith("k2-json110-") for i in drift), drift)
        for rel, body in files.items():
            self.assertEqual(body, _rb(os.path.join(k2.K2, rel)), rel)
        for rel, src in copies.items():
            self.assertEqual(_rb(src), _rb(os.path.join(k2.K2, rel)), rel)


# ------------------------------------------------------------------ E2 mutants (WP12)
def _e2_mutants():
    import mutants
    return mutants


class E2MutantsApplyOnce(unittest.TestCase):
    def test_every_e2_mutant_applies_exactly_once(self):
        """Each E2 mutant's every (old, new) pair occurs exactly once in the e2-dev file it
        patches (variant.replace_once), and names a target module and the tests it must
        fail."""
        import variant
        m = _e2_mutants()
        self.assertEqual(set(m.E2_TARGETS), set(m.E2_MUTANT_NAMES))
        self.assertEqual(set(m.E2_CURRENT), {t["module"] for t in m.E2_TARGETS.values()})
        for name, t in m.E2_TARGETS.items():
            for x in t["must_fail"]:
                self.assertIn(x.split(".")[0], m.E2_CURRENT[t["module"]], (name, x))
        for name in m.E2_MUTANT_NAMES:
            spec = m.MUTANTS[name]
            self.assertEqual(set(spec), {"capability", "what", "swaps"}, name)
            for rel, how in spec["swaps"].items():
                pairs = [how] if isinstance(how, tuple) else list(how)
                with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
                    text = f.read()
                for old, new in pairs:
                    with self.subTest(mutant=name, file=rel):
                        self.assertEqual(text.count(old), 1, old[:80])
                        self.assertNotEqual(old, new)
                        variant.replace_once(text, old, new)
            t = m.E2_TARGETS[name]
            self.assertTrue(t["must_fail"], name)
            self.assertTrue(os.path.exists(os.path.join(
                ROOT, *t["module"].split(".")[:2]) + ".py"), t["module"])

    def test_required_names_present(self):
        m = _e2_mutants()
        for name in ("isospec_trust_unnonced_lines", "isospec_no_perm_cap",
                     "isospec_first_alternative_only", "bisect_skip_as_good",
                     "bisect_infra_as_skip", "bisect_flaky_as_skip", "bisect_returns_last_R",
                     "bisect_random_skip", "bisect_no_endpoint_check",
                     "bisect_cap_ignores_cached", "patches_plus_b_only",
                     "patches_tap_counts_as_pass", "patches_log_marker_infra",
                     "patches_client_from_patched", "patches_judge_patched_expected"):
            self.assertIn(name, m.E2_MUTANT_NAMES)


# What a variant also needs for the E2 targets (variant.COPY predates them).
E2_VARIANT_EXTRA = ("calib/k1", "calib/k3e2", "calib/k2", "calib/k1patch_build.py",
                    "calib/k3e2_build.py", "calib/k2_build.py", "calib/k3_build.py",
                    "calib/k1_run.py", "calib/registry.py", "calib/e2_run.py", ".gitignore",
                    "LICENSE", "calib/k1e2", "calib/e2_campaign.py", "calib/e2_pilots.py",
                    "calib/k1e2v3/cases",    # round 24: K3-bisect bases are the v3 claims
                    "calib/probe_sql.py")    # round 25: k3e2_build imports it


class E2MutantPairs(unittest.TestCase):
    """Each target's classes (mutants.E2_CURRENT) pass on an unmutated variant and each E2
    mutant fails every test it names, all under a tmp PCG_HOME (variants never go to the
    real neg/). Minutes: the K1-patch tree check and the rebuilds run once per variant."""

    @classmethod
    def setUpClass(cls):
        import variant
        from tests import _scratch
        m = _e2_mutants()
        # round 13 (E2 suite gate): the variants' PCG_HOME must take reflink copies (the
        # K1-patch and patch tests clone into it), whatever TMPDIR is
        root = _scratch.reflink_root()
        if root is None:
            raise unittest.SkipTest(_scratch.NOT_RUN_REFLINK)
        cls._tmp = tempfile.TemporaryDirectory(prefix="pcg-e2neg-", dir=root)
        home = cls._tmp.name
        cls._saved = (variant.NEG_HOME, variant.VARIANTS)
        variant.NEG_HOME = os.path.join(home, "neg")
        variant.VARIANTS = os.path.join(variant.NEG_HOME, "variants")
        cls.home, cls.results = home, {}
        env = {"PCG_HOME": home, "PCG_NEG_PRELOAD": ""}
        modules = sorted({t["module"] for t in m.E2_TARGETS.values()})
        try:
            for mod in modules:
                ids = [f"{mod}.{c}" for c in m.E2_CURRENT[mod]]
                cls.results[("current", mod)] = cls._run(variant, f"current-{mod}", {},
                                                         ids, env)
            for name in m.E2_MUTANT_NAMES:
                t = m.E2_TARGETS[name]
                ids = [f"{t['module']}.{x}" for x in t["must_fail"]]
                cls.results[(name, t["module"])] = cls._run(
                    variant, name, m.MUTANTS[name]["swaps"], ids, env)
        finally:
            variant.NEG_HOME, variant.VARIANTS = cls._saved

    @classmethod
    def _run(cls, variant, vname, swaps, ids, env):
        def in_copy(rel):
            return any(rel == c or rel.startswith(c + os.sep) for c in variant.COPY)
        root = variant.make_variant(vname, {r: h for r, h in swaps.items() if in_copy(r)})
        if not os.path.realpath(root).startswith(os.path.realpath(cls.home) + os.sep):
            raise AssertionError(f"variant {root} outside the tmp PCG_HOME")
        for rel in E2_VARIANT_EXTRA:
            src, dst = os.path.join(ROOT, rel), os.path.join(root, rel)
            if os.path.isdir(src) and not os.path.exists(dst):
                shutil.copytree(src, dst, symlinks=True,
                                ignore=shutil.ignore_patterns("__pycache__", "runs"))
            elif os.path.isfile(src) and not os.path.exists(dst):
                shutil.copy2(src, dst)
        for rel, how in swaps.items():            # files variant.COPY does not carry
            if in_copy(rel):
                continue
            path = os.path.join(root, rel)
            with open(path, encoding="utf-8") as f:
                text = f.read()
            for old, new in ([how] if isinstance(how, tuple) else list(how)):
                text = variant.replace_once(text, old, new)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
        out = os.path.join(variant.NEG_HOME, f"{vname}.tests.json")
        r = variant.run_unittest(root, ids, out_json=out, env=env,
                                 log_path=os.path.join(variant.NEG_HOME, f"{vname}.log"))
        r["failing"], r["passing"] = variant.failing(r), variant.passing(r)
        return r

    @classmethod
    def tearDownClass(cls):
        keep = os.environ.get("PCG_E2NEG_KEEP")
        if keep:
            import json
            os.makedirs(keep, exist_ok=True)
            with open(os.path.join(keep, "e2_mutant_pairs.json"), "w") as f:
                json.dump({f"{a}|{b}": v for (a, b), v in cls.results.items()}, f, indent=1,
                          sort_keys=True)
        cls._tmp.cleanup()

    def test_targets_pass_on_unmutated_variant(self):
        for (name, mod), r in self.results.items():
            if name != "current":
                continue
            with self.subTest(module=mod):
                self.assertTrue(r["passing"], (mod, r["rc"], r["tests"]))
                self.assertEqual(r["failing"], [], r["tests"])

    def test_each_e2_mutant_fails_its_tests(self):
        m = _e2_mutants()
        for name in m.E2_MUTANT_NAMES:
            t = m.E2_TARGETS[name]
            r = self.results[(name, t["module"])]
            with self.subTest(mutant=name):
                if name.startswith("k2_") and not os.path.isdir(
                        _calib_import("k2_build").APORTES):
                    self.skipTest("NOT RUN: its target test needs the sent mails")
                got = {_short(x) for x in r["failing"]}
                self.assertTrue(got, (name, r["rc"], r["tests"]))
                want = {x.rsplit(".", 1)[-1] for x in t["must_fail"]}
                self.assertEqual(want - got, set(), (name, sorted(got), r["tests"]))


if __name__ == "__main__":
    unittest.main()
