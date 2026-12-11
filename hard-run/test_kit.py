#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Tests of the out-of-jail kit itself (afuera.sh, kit.py). Runs anywhere, jail included; it
never runs a test of the gate or a claim:

    python3 hard-run/test_kit.py

Fixtures (hard-run/fixtures/jail-units/*.json) are real kit.py unit records captured in the
agent jail on 2026-11-06, and fixtures/proc-nice/ holds real /proc files of that host (see
fixtures/README). The E1 results.json files read by the summary test are the real E1
re-reports under ~/lab-pg/report-gate/hard/calib (skipped when absent).

Only Manifest.test_current_tree_is_the_manifest judges the live tree against tree.sha256. The
machinery tests run the kit from a copy of the tree with its own fresh manifest, so a drifted
tree fails that one test and not every test that starts the kit.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SH = os.path.join(HERE, "afuera.sh")
FIX = os.path.join(HERE, "fixtures", "jail-units")
PROC_FIX = os.path.join(HERE, "fixtures", "proc-nice")
R8_OUT = os.path.join(ROOT, "tests", "fixtures", "r8", "outside")   # Manu's runs, 2026-11-06
sys.path.insert(0, HERE)
import kit  # noqa: E402

LAB = os.path.expanduser("~/lab-pg/report-gate")
PRE_R3 = os.path.join(LAB, "hard", "pre-r3")
FREEZE = os.path.join(LAB, "e1-freeze")
E1_K1 = os.path.join(LAB, "hard", "calib", "k1e1", "results.json")
E1_K3 = os.path.join(LAB, "hard", "calib", "k3e1", "results.json")


def in_jail() -> bool:
    r = subprocess.run(["unshare", "--user", "--map-root-user", "true"], capture_output=True,
                       timeout=30)
    return r.returncode != 0


def sh(*args, env=None, timeout=300, script=SH) -> subprocess.CompletedProcess:
    e = dict(os.environ)
    e.update(env or {})
    return subprocess.run([script, *args], capture_output=True, text=True, env=e,
                          timeout=timeout)


def copy_tree(dst: str) -> None:
    """Copy every manifest-scope file of the live tree to DST and record DST's own manifest."""
    for rel in kit.tree_files(ROOT):
        os.makedirs(os.path.dirname(os.path.join(dst, rel)), exist_ok=True)
        shutil.copy2(os.path.join(ROOT, rel), os.path.join(dst, rel), follow_symlinks=False)
    kit.manifest_write(dst, os.path.join(dst, "hard-run", "tree.sha256"))


_COPY: tempfile.TemporaryDirectory | None = None


def kit_copy() -> str:
    """afuera.sh of a shared copy of the tree (made once per run, removed at module end)."""
    global _COPY
    if _COPY is None:
        _COPY = tempfile.TemporaryDirectory(prefix="pcg-kit-copy-")
        copy_tree(os.path.join(_COPY.name, "tree"))
    return os.path.join(_COPY.name, "tree", "hard-run", "afuera.sh")


def tearDownModule():
    if _COPY is not None:
        _COPY.cleanup()


class Static(unittest.TestCase):
    @unittest.skipUnless(shutil.which("shellcheck"), "NOT RUN: no shellcheck")
    def test_shellcheck_clean(self):
        r = subprocess.run(["shellcheck", "-x", SH], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_lines_and_language(self):
        for f in ("afuera.sh", "kit.py", "README.md", "test_kit.py", "MANU.md"):
            with open(os.path.join(HERE, f)) as fh:
                for i, ln in enumerate(fh, 1):
                    self.assertLessEqual(len(ln.rstrip("\n")), 100, f"{f}:{i}")
                    for w in ("MI" + "MIR", "y" + "gg", "NO" + "RN"):
                        self.assertNotIn(w, ln, f"{f}:{i}")

    def test_no_podman_invocation_without_opt_in(self):
        with open(SH) as f:
            src = f.read()
        # podman is only looked up (command -v) under --podman, never executed by the kit
        calls = [ln for ln in src.splitlines() if "podman " in ln and "command -v podman" not in ln
                 and not ln.lstrip().startswith(("#", "echo", "pf ", "printf"))]
        for ln in calls:
            self.assertNotRegex(ln.strip(), r"^(x |xo |)podman ", ln)


class DryRun(unittest.TestCase):
    def test_dry_run_lists_every_step_and_runs_nothing(self):
        with tempfile.TemporaryDirectory() as t:
            r = sh("dry-run", env={"PCG_AFUERA_RUNS": t, "PCG_VERDICT_KEY": t + "/k"})
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(os.listdir(t), [], "dry-run wrote into the runs base")
        out = r.stdout
        steps = ["negatives", "expect.blocked", "calib.k1.all", "calib.k1h.all", "calib.k3.all",
                 "calib.k1.matrix", "late.test_builds", "calib.k1.report", "calib.k3forge.all",
                 "calib.k3steer.all", "calib.kcrash.all", "calib.kerror.all",
                 "reports.recal-k1k3", "reports.recal-new", "reports.results-txt",
                 "reports.seal-check"]
        for m in sorted(os.listdir(os.path.join(ROOT, "tests"))):
            if m.startswith("test_") and m.endswith(".py") and m != "test_capability_negatives.py":
                steps.append("suite." + m[:-3])
        for s in steps:
            self.assertRegex(out, rf"\n\s*\d+ {s} \(timeout \d+s\)", s)
        self.assertIn("PCG_REQUIRE_SANDBOX=1", out)
        self.assertNotIn("PCG_TEST_PODMAN", out)
        self.assertNotIn("CANNOT LOAD", out)
        # 8 since round 8 (test_exec_guard_probe_in_sandbox)
        self.assertIn("tests.test_r3_sandbox.FullSandbox: 8 tests", out)
        self.assertNotIn("PodmanLive", out)
        for cmd in ("k1_run.py all --round 1", "k1_run.py matrix", "k3_run.py all",
                    "kset_run.py k1h all", "recal_report.py check", "results_txt.py check",
                    "seal.py check"):
            self.assertIn(cmd, out)

    def test_k3_sets_run_under_the_explicit_flag(self):
        # round 5: every K3 claim (k3, k3forge, k3steer) has absent or partial provenance,
        # which every calibration runner refuses without --calib-unsourced-ok; the truth sets
        # and K1 must never get it (kset_run refuses it for a truth set)
        with tempfile.TemporaryDirectory() as t:
            r = sh("dry-run", env={"PCG_AFUERA_RUNS": t, "PCG_VERDICT_KEY": t + "/k"})
        self.assertEqual(r.returncode, 0, r.stderr)
        cmds = {}
        step = None
        for ln in r.stdout.splitlines():
            m = re.match(r"\s*\d+ (\S+) \(timeout \d+s\)", ln)
            if m:
                step = m.group(1)
            elif step and ln.strip():
                cmds.setdefault(step, []).append(ln.strip())
        for s in ("k3", "k3forge", "k3steer"):
            for c in ("all", "report"):
                got = cmds.get(f"calib.{s}.{c}") or []
                self.assertTrue(got, f"calib.{s}.{c} lists no command")
                self.assertTrue(all(x.endswith(" --calib-unsourced-ok") for x in got),
                                f"calib.{s}.{c}: {got}")
        for st, got in cmds.items():
            if st.startswith(("calib.k1", "calib.kcrash", "calib.kerror")):
                self.assertFalse([x for x in got if "--calib-unsourced-ok" in x], st)

    def test_podman_is_opt_in(self):
        with tempfile.TemporaryDirectory() as t:
            r = sh("dry-run", "--podman", env={"PCG_AFUERA_RUNS": t})
            self.assertNotEqual(r.returncode, 0, "--podman without PCG_IMAGE must refuse")
            self.assertIn("PCG_IMAGE", r.stderr)
            r = sh("dry-run", "--podman", env={"PCG_AFUERA_RUNS": t, "PCG_IMAGE": "img:none"})
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("PCG_TEST_PODMAN=1", r.stdout)
            self.assertIn("tests.test_r3_sandbox.PodmanLive", r.stdout)


@unittest.skipUnless(in_jail(), "host can map a user ns: the preflight is exercised by a real "
                                "run there, not by this jail test")
class PreflightInJail(unittest.TestCase):
    def test_preflight_fails_and_says_why(self):
        with tempfile.TemporaryDirectory() as t:
            r = sh("preflight", env={"PCG_AFUERA_RUNS": t, "PCG_VERDICT_KEY": t + "/k"},
                   script=kit_copy())
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertIn("PREFLIGHT FAILED", r.stdout)
        # step 0 is the host nice state, before the kernel line
        items = [ln.split()[1] for ln in r.stdout.splitlines()
                 if ln.split()[:1] in (["PASS"], ["FAIL"], ["INFO"])]
        self.assertEqual(items[:2], ["host_nice", "kernel"], r.stdout)
        if "FAIL    host_nice" in r.stdout:     # the jail runs at nice 19 (R3-F10)
            self.assertIn("sudo renice -n 0 -u", r.stdout)
            self.assertIn("this shell runs at nice 19; user", r.stdout)
        for item in ("userns_uid_map", "mount_ns", "sandbox_selfrun", "exec_guard"):
            self.assertRegex(r.stdout, rf"FAIL\s+{item}\s", item)
        self.assertIn("/proc/self/uid_map: Permission denied", r.stdout)
        self.assertIn("setup_error", r.stdout)
        # round 8: the sysctl is read (INFO), never written, never a FAIL
        self.assertRegex(r.stdout, r"INFO\s+memfd_noexec\s+host ")
        self.assertNotIn("memfd_noexec_pidns", r.stdout)

    def test_preflight_items_and_selfrun_detail(self):
        # the item list of Manu's outside run (round 7, tests/fixtures/r8/outside) with
        # memfd_noexec_pidns replaced by exec_guard + INFO memfd_noexec; the selfrun detail
        # file names the limit line even when nothing fired
        with tempfile.TemporaryDirectory() as t:
            r = sh("preflight", env={"PCG_AFUERA_RUNS": t, "PCG_VERDICT_KEY": t + "/k"},
                   script=kit_copy())
            pfs = [x for x in os.listdir(t) if x.startswith("preflight-")]
            self.assertEqual(len(pfs), 1, os.listdir(t))
            d = os.path.join(t, pfs[0])
            with open(os.path.join(d, "preflight.tsv")) as f:
                rows = [ln.split("\t") for ln in f.read().splitlines()]
            with open(os.path.join(d, "pf", "sandbox_selfrun.txt")) as f:
                detail = f.read()
            with open(os.path.join(d, "pf", "sandbox_selfrun.json")) as f:
                rec = json.load(f)
            self.assertTrue(os.path.exists(os.path.join(d, "pf", "exec_guard.json")))
        with open(os.path.join(R8_OUT, "e1-start-20261106T160745Z", "preflight.tsv")) as f:
            old = [ln.split("\t")[1] for ln in f.read().splitlines()]
        items = [x[1] for x in rows if x[1] != "sandbox_notes"]     # INFO only on a PASS
        want = [x for x in old if x not in ("memfd_noexec_pidns", "sandbox_notes")]
        i = want.index("sandbox_selfrun")
        want[i + 1:i + 1] = ["exec_guard", "memfd_noexec"]
        self.assertEqual(items, want, r.stdout)
        self.assertRegex(detail, r"(?m)^LIMIT ")
        self.assertRegex(detail, r"(?m)^ELAPSED_S ")
        self.assertIn("limit", rec["result"])
        sr = [x for x in rows if x[1] == "sandbox_selfrun"][0]
        if sr[0] == "FAIL":
            self.assertIn(" LIMIT ", sr[2])

    def test_memfd_override_is_gone(self):
        with tempfile.TemporaryDirectory() as t:
            r = sh("preflight", "--allow-memfd-noexec-unset", env={"PCG_AFUERA_RUNS": t},
                   script=kit_copy())
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("removed in round 8", r.stderr)

    def test_run_stops_before_any_step(self):
        with tempfile.TemporaryDirectory() as t:
            r = sh("run", "--stamp", "j1", env={"PCG_AFUERA_RUNS": t, "PCG_VERDICT_KEY": t + "/k"},
                   script=kit_copy())
            self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
            st = os.path.join(t, "j1", "state")
            self.assertEqual(os.listdir(st), [], "a step ran although the preflight failed")
            self.assertEqual(os.listdir(os.path.join(t, "j1", "tests")), [])
            self.assertFalse(os.path.exists(os.path.join(t, "j1", "plan.tsv")))


class Manifest(unittest.TestCase):
    def test_current_tree_is_the_manifest(self):
        self.assertEqual(kit.manifest_diff(ROOT, os.path.join(HERE, "tree.sha256")), [])

    @unittest.skipUnless(os.path.isdir(PRE_R3), "NOT RUN: no hard/pre-r3")
    def test_pre_r3_and_freeze_trees_are_refused(self):
        for old in (PRE_R3, FREEZE):
            if not os.path.isdir(old):
                continue
            d = kit.manifest_diff(old, os.path.join(HERE, "tree.sha256"))
            self.assertTrue(any(x.startswith("changed  pg_claim_gate/sandbox.py") for x in d),
                            old)

    def test_copy_changed_new_and_append_only(self):
        with tempfile.TemporaryDirectory() as t:
            tree = os.path.join(t, "tree")
            copy_tree(tree)
            ash = os.path.join(tree, "hard-run", "afuera.sh")
            man = os.path.join(tree, "hard-run", "tree.sha256")
            env = dict(os.environ, PCG_AFUERA_RUNS=os.path.join(t, "runs"))
            ok = subprocess.run([ash, "check-manifest"], capture_output=True, text=True, env=env)
            self.assertEqual(ok.returncode, 0, ok.stdout)
            # a set run appends to runs-started.log (calib/registry.py note_run): allowed
            log = os.path.join(tree, "calib", "k1h", "runs-started.log")
            with open(log, "a") as f:
                f.write("2026-11-06T00:00:00Z\tabc\t/x\n")
            self.assertEqual(kit.manifest_diff(tree, man), [])
            kit.manifest_write(tree, man)
            with open(log, "a") as f:
                f.write("2026-11-06T00:00:01Z\tabc\t/y\n")
            self.assertEqual(kit.manifest_diff(tree, man), [])
            with open(log, "w") as f:
                f.write("rewritten\n")
            self.assertTrue(any("append-only" in x for x in kit.manifest_diff(tree, man)))
            kit.manifest_write(tree, man)
            # a changed file and a new file refuse the run, with the refresh hint
            with open(os.path.join(tree, "pg_claim_gate", "oracles.py"), "a") as f:
                f.write("# edit\n")
            with open(os.path.join(tree, "tests", "test_new.py"), "w") as f:
                f.write("\n")
            r = subprocess.run([ash, "run", "--stamp", "m1"], capture_output=True, text=True,
                               env=env)
            self.assertEqual(r.returncode, 4, r.stdout + r.stderr)
            self.assertIn("changed  pg_claim_gate/oracles.py", r.stderr)
            self.assertIn("new      tests/test_new.py", r.stderr)
            self.assertIn("refresh-manifest", r.stderr)
            self.assertFalse(os.path.exists(os.path.join(t, "runs", "m1")))
            # round 14 (NEW-A13-1): bytecode is an extra file, and no manifest records it
            kit.manifest_write(tree, man)
            os.makedirs(os.path.join(tree, "tests", "__pycache__"), exist_ok=True)
            with open(os.path.join(tree, "tests", "__pycache__", "x.pyc"), "w") as f:
                f.write("x")
            self.assertEqual(kit.manifest_diff(tree, man), ["new      tests/__pycache__/x.pyc"])
            self.assertEqual(kit.manifest_write(tree, man), 1)


class Machinery(unittest.TestCase):
    """The step loop on the selftest plan (no test, no claim): rc, timeout, resume, stop."""

    def test_resume_skips_finished_and_retries_the_rest(self):
        with tempfile.TemporaryDirectory() as t:
            env = {"PCG_AFUERA_RUNS": t}
            ash = kit_copy()
            r = sh("selftest", "--stamp", "s1", env=env, timeout=120, script=ash)
            self.assertEqual(r.returncode, 0, r.stderr)
            st = os.path.join(t, "s1", "state")
            rc = {}
            for f in os.listdir(st):
                if f.endswith(".rc"):
                    with open(os.path.join(st, f)) as fh:
                        rc[f[:-3]] = fh.read().strip()
            self.assertEqual(rc, {"selftest.ok": "0", "selftest.fail": "7",
                                  "selftest.slow": "124", "selftest.flaky": "1",
                                  "selftest.hang": "0"})
            self.assertFalse(os.path.exists(os.path.join(t, "s1", "FINISHED")))
            r = sh("selftest", "--stamp", "s1", env=env, timeout=120, script=ash)
            self.assertIn("skip selftest.ok (finished)", r.stdout)
            self.assertIn("skip selftest.hang (finished)", r.stdout)
            self.assertIn("step selftest.flaky rc=0", r.stdout)
            self.assertIn("step selftest.fail rc=7", r.stdout)
            with open(os.path.join(t, "s1", "summary.txt")) as f:
                summ = f.read()
            self.assertIn("FAIL     step selftest.fail  rc 7", summ)
            self.assertIn("PASS     step selftest.flaky  rc 0", summ)
            self.assertIn("NOT RUN  calib k1  no results.json", summ)
            self.assertIn("== tree sha256 manifest", summ)
            # a real step id is refused in selftest mode, and selftest ids in a real run
            r = subprocess.run([ash, "_step", os.path.join(t, "s1"), "calib.k1.all"],
                               capture_output=True, text=True,
                               env=dict(os.environ, AFUERA_SELFTEST="1"))
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("not allowed", r.stderr)
            r = subprocess.run([ash, "_step", os.path.join(t, "s1"), "selftest.ok"],
                               capture_output=True, text=True,
                               env={k: v for k, v in os.environ.items()
                                    if k != "AFUERA_SELFTEST"})
            self.assertNotEqual(r.returncode, 0)

    def test_stop_kills_only_its_own_step_group(self):
        with tempfile.TemporaryDirectory() as t:
            env = dict(os.environ, PCG_AFUERA_RUNS=t, AFUERA_SELFTEST_HANG="1")
            ash = kit_copy()
            bystander = subprocess.Popen(["sleep", "60"])
            try:
                with open(os.path.join(t, "kit.log"), "w") as log:
                    kitp = subprocess.Popen(["setsid", ash, "selftest", "--stamp", "s2"],
                                            stdout=log, stderr=subprocess.STDOUT, env=env,
                                            stdin=subprocess.DEVNULL)
                child_f = os.path.join(t, "s2", "hang.child")
                for _ in range(120):
                    if os.path.exists(child_f) and os.path.getsize(child_f):
                        break
                    time.sleep(0.25)
                with open(child_f) as f:
                    child = int(f.read())
                os.kill(child, 0)
                r = sh("stop", "s2", env={"PCG_AFUERA_RUNS": t}, script=ash)
                self.assertEqual(r.returncode, 0, r.stderr)
                kitp.wait(timeout=90)
                time.sleep(0.5)
                with self.assertRaises(ProcessLookupError):
                    os.kill(child, 0)
                self.assertIsNone(bystander.poll(), "stop killed a process that is not its own")
                self.assertFalse(os.path.exists(os.path.join(t, "s2", "kit.pid")))
                self.assertFalse(os.path.exists(os.path.join(t, "s2", "state",
                                                             "selftest.hang.rc")))
                # a stale kit.pid that names a foreign process is refused, nothing killed
                with open(os.path.join(t, "s2", "kit.pid"), "w") as f:
                    f.write(f"{bystander.pid} s2\n")
                r = sh("stop", "s2", env={"PCG_AFUERA_RUNS": t}, script=ash)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("not this kit", r.stderr)
                self.assertIsNone(bystander.poll())
            finally:
                bystander.kill()
                bystander.wait()


class HostNice(unittest.TestCase):
    """Step 0 (R3-F10): the nice state is read, never changed, and the renice hint is shown."""

    def test_incident_fails_with_the_renice_hint(self):
        st, lines = kit.host_nice(os.path.join(PROC_FIX, "incident"), uid=1000, own=0)
        self.assertEqual(st, "FAIL", lines)
        self.assertIn("4 at nice >= 10 (nice 0: 2, nice 19: 4)", lines[1])
        self.assertTrue(any("sudo renice -n 0 -u manu" in ln for ln in lines), lines)
        self.assertTrue(any("log out and back in" in ln for ln in lines), lines)

    def test_own_nice_fails_even_when_most_are_at_zero(self):
        d = os.path.join(PROC_FIX, "mostly-0")
        st, lines = kit.host_nice(d, uid=1000, own=0)
        self.assertEqual(st, "PASS", lines)
        self.assertFalse(any("renice" in ln for ln in lines), lines)
        st, lines = kit.host_nice(d, uid=1000, own=19)
        self.assertEqual(st, "FAIL", lines)
        self.assertIn("this shell runs at nice 19", lines[0])

    def test_other_users_are_not_counted(self):
        st, lines = kit.host_nice(os.path.join(PROC_FIX, "incident"), uid=4242, own=0)
        self.assertEqual(st, "PASS", lines)
        self.assertIn("0 processes", lines[1])

    def test_nice_never_changes_a_priority(self):
        with open(os.path.join(HERE, "kit.py")) as f:
            src = f.read()
        body = src[src.index("# ---------------------------------------------------------"
                             "--------- host nice"):src.index("def main(")]
        self.assertIn("os.getpriority(", body)           # read only
        for call in ("setpriority", "os.nice(", "subprocess", "os.system", "os.kill"):
            self.assertNotIn(call, body)

    def test_dry_run_and_command_show_step_0(self):
        with tempfile.TemporaryDirectory() as t:
            r = sh("--dry-run", env={"PCG_AFUERA_RUNS": t, "PCG_VERDICT_KEY": t + "/k"})
        self.assertEqual(r.returncode, 0, r.stderr)
        heads = [ln for ln in r.stdout.splitlines() if ln.startswith("== ")]
        self.assertTrue(heads[0].startswith("== step 0: host nice"), heads)
        self.assertIn("host_nice: kit.py nice", r.stdout)
        r = sh("nice")
        self.assertIn(r.returncode, (0, 1), r.stderr)
        self.assertIn("host nice: this shell runs at nice", r.stdout)
        self.assertEqual("renice" in r.stdout, r.returncode == 1, r.stdout)

    def test_leading_dashes_name_the_same_command(self):
        a, b = sh("check-manifest"), sh("--check-manifest")
        self.assertEqual((a.returncode, a.stdout), (b.returncode, b.stdout))
        self.assertNotIn("unknown", b.stderr)


class Records(unittest.TestCase):
    """Outcome rules on real records captured in the jail."""

    def load(self, name):
        with open(os.path.join(FIX, name)) as f:
            return json.load(f)["tests"]

    def test_jail_skip_is_fail_and_opt_in_skip_is_not_run(self):
        recs = {r["id"]: r for r in self.load("suite.mixed.json")}
        fs = [r for i, r in recs.items() if ".FullSandboxR4." in i]
        self.assertTrue(fs)
        for r in fs:
            self.assertEqual(r["outcome"], "skip")
            self.assertEqual(kit.verdict_of(r)[0], "FAIL", r)
        pod = [r for i, r in recs.items() if ".PodmanLive." in i]
        self.assertTrue(pod)
        for r in pod:
            self.assertEqual(kit.verdict_of(r)[0], "NOT RUN", r)
        pg = [r for i, r in recs.items() if ".test_psqlguard." in i]
        self.assertTrue(pg and all(kit.verdict_of(r)[0] == "PASS" for r in pg))

    def test_require_sandbox_turns_refusal_into_failure(self):
        recs = self.load("suite.require.json")
        self.assertTrue(recs)
        self.assertTrue(all(r["outcome"] == "fail" for r in recs), recs)
        self.assertTrue(all("PCG_REQUIRE_SANDBOX=1" in r["detail"] for r in recs))

    def test_expect_list(self):
        with tempfile.TemporaryDirectory() as t:
            d = os.path.join(t, "tests")
            os.makedirs(d)
            for f in ("suite.mixed.json", "negatives.json"):
                shutil.copy(os.path.join(FIX, f), d)
            out = os.path.join(t, "expect.json")
            kit.expect(out, d, ["tests.test_r4_integ.FullSandboxR4", "tests.test_psqlguard",
                                "tests.test_capability_negatives.SandboxNegative",
                                "tests.test_capability_negatives.HostLoopbackControls",
                                "tests.test_lockdown"])
            with open(out) as f:
                rows = {r["id"]: r for r in json.load(f)["rows"]}
        self.assertEqual(rows["tests.test_r4_integ.FullSandboxR4"]["status"], "FAIL")
        self.assertEqual(rows["tests.test_psqlguard"]["status"], "PASS")
        # opt-in skip (PCG_NEGATIVES_HOST unset) is not a pass either
        self.assertEqual(rows["tests.test_capability_negatives.SandboxNegative"]["status"],
                         "FAIL")
        # a class whose setUpClass skipped for the jail
        self.assertEqual(rows["tests.test_capability_negatives.HostLoopbackControls"]["status"],
                         "FAIL")
        self.assertIn("not collected", rows["tests.test_lockdown"]["why"])

    def test_unit2seal_uses_seal_classify(self):
        with tempfile.TemporaryDirectory() as t:
            out = os.path.join(t, "n.json")
            kit.unit2seal(os.path.join(FIX, "negatives.json"), out, ROOT)
            with open(out) as f:
                st = json.load(f)["status"]
        self.assertEqual(st["TrackedSources"], "pass")
        self.assertEqual(st["VerifyRulesNegative"], "pass")
        for c in ("SandboxNegative", "K1OracleNegative", "HostLoopbackControls",
                  "ExecLockdownNegative", "UnprivilegedDefaultNegative", "OracleRulesNegative"):
            self.assertEqual(st[c], "NOT RUN", c)

    def test_live_driver_records_every_test(self):
        with tempfile.TemporaryDirectory() as t:
            out = os.path.join(t, "u.json")
            r = subprocess.run([sys.executable, os.path.join(HERE, "kit.py"), "unit", out,
                                "tests.test_psqlguard", "tests.no_such_module"],
                               cwd=ROOT, capture_output=True, text=True, timeout=300)
            self.assertEqual(r.returncode, 0, r.stderr[-2000:])
            with open(out) as f:
                recs = json.load(f)["tests"]
        # unittest loads a missing module as a failing placeholder test: an error, so FAIL
        bad = [x for x in recs if "no_such_module" in x["id"]]
        self.assertEqual(len(bad), 1)
        self.assertEqual(kit.verdict_of(bad[0])[0], "FAIL")
        self.assertGreater(sum(x["outcome"] == "pass" for x in recs), 10)


R9_OUT = os.path.join(ROOT, "tests", "fixtures", "r9", "outside-20261106T172218Z")


class Status(unittest.TestCase):
    """Round 9: 'status' shows each test step's counts from its unit record (rc 0 of a suite
    step only says it ran) and says 'starting' between 'start' and kit.pid."""

    def stamp_copy(self, t: str) -> str:
        s = os.path.join(t, "outside")
        shutil.copytree(R9_OUT, s)
        return s

    def test_counts_from_the_outside_records(self):
        with tempfile.TemporaryDirectory() as t:
            self.stamp_copy(t)
            r = sh("status", "outside", env={"PCG_AFUERA_RUNS": t}, script=kit_copy())
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout
        self.assertIn("not running", out)
        self.assertRegex(out, r"suite\.test_r3_sandbox +rc 0; 23 tests: 14 pass, 8 fail, "
                              r"0 error, 1 skip  FAILURES")
        self.assertRegex(out, r"suite\.test_builds +rc 0; 34 tests: 32 pass, 0 fail, 0 error, "
                              r"2 skip  ok")
        self.assertRegex(out, r"suite\.test_k1_build +rc 0; 37 tests: 36 pass, 1 fail")
        self.assertRegex(out, r"negatives +started 2026-11-06T17:38:55Z")
        self.assertRegex(out, r"calib\.k1\.all +pending")

    def test_missing_record_and_refused_skip(self):
        with tempfile.TemporaryDirectory() as t:
            s = self.stamp_copy(t)
            os.remove(os.path.join(s, "tests", "suite.test_verify.json"))
            with open(os.path.join(s, "tests", "suite.test_lockdown.json")) as f:
                rec = json.load(f)
            rec["tests"][0].update(outcome="skip", detail="BLOCKED_OUTSIDE_JAIL (NOT RUN): x")
            with open(os.path.join(s, "tests", "suite.test_lockdown.json"), "w") as f:
                json.dump(rec, f)
            lines = kit.status_lines(s)
        verify = [x for x in lines if "suite.test_verify " in x][0]
        self.assertIn("rc 0; no test record", verify)
        lock = [x for x in lines if "suite.test_lockdown " in x][0]
        self.assertIn("(1 skip counted FAIL: sandbox refused)  FAILURES", lock)

    def test_starting_until_kit_pid_is_written(self):
        with tempfile.TemporaryDirectory() as t:
            s = os.path.join(t, "s9")
            os.makedirs(s)
            with open(os.path.join(s, "plan.tsv"), "w") as f:
                f.write("suite.test_builds\t60\n")
            # a launched kit as 'start' leaves it: setsid nohup afuera.sh run --stamp s9
            launched = subprocess.Popen(["bash", "-c", "sleep 30; :",
                                         "afuera.sh run --stamp s9"])
            other = subprocess.Popen(["sleep", "30"])
            try:
                with open(os.path.join(s, "launch.pid"), "w") as f:
                    f.write(f"{launched.pid} s9\n")
                r = sh("status", "s9", env={"PCG_AFUERA_RUNS": t}, script=kit_copy())
                self.assertIn(f"starting: pid {launched.pid}", r.stdout)
                self.assertNotIn("not running", r.stdout)
                # a launch.pid naming a process that is not this stamp's kit: not running
                with open(os.path.join(s, "launch.pid"), "w") as f:
                    f.write(f"{other.pid} s9\n")
                r = sh("status", "s9", env={"PCG_AFUERA_RUNS": t}, script=kit_copy())
                self.assertIn("not running", r.stdout)
                # kit.pid wins once written
                with open(os.path.join(s, "kit.pid"), "w") as f:
                    f.write(f"{launched.pid} s9\n")
                r = sh("status", "s9", env={"PCG_AFUERA_RUNS": t}, script=kit_copy())
                self.assertIn(f"running: pid {launched.pid}", r.stdout)
            finally:
                for p in (launched, other):
                    p.kill()
                    p.wait()

    def test_start_records_the_launched_pid(self):
        with open(SH) as f:
            src = f.read()
        i = src.index('setsid nohup "$SELF" "${args[@]}"')
        self.assertIn('"$!" "$STAMP" > "$RUNS_BASE/$STAMP/launch.pid"', src[i:i + 400])


@unittest.skipUnless(os.path.exists(E1_K1) and os.path.exists(E1_K3),
                     "NOT RUN: E1 baseline results.json absent")
class Summary(unittest.TestCase):
    def test_figures_are_copied_with_all_and_decided(self):
        with tempfile.TemporaryDirectory() as t:
            for n, src in (("k1", E1_K1), ("k3", E1_K3)):
                os.makedirs(os.path.join(t, "runs", n))
                shutil.copy(src, os.path.join(t, "runs", n, "results.json"))
            shutil.copytree(FIX, os.path.join(t, "tests"))
            with open(os.path.join(t, "plan.tsv"), "w") as f:
                f.write("calib.k1.all\t1\n")
            kit.summary(t)
            with open(os.path.join(t, "summary.txt")) as f:
                s = f.read()
        self.assertIn("PASS     calib k1  report generated; cases 56, checked 56", s)
        self.assertIn("precision_all_wilson95: [0.8284, 0.9781]", s)
        self.assertIn("recall_decided: 0.9167", s)
        self.assertIn("NOT RUN  calib kerror  no results.json", s)
        self.assertIn("NOT RUN  step calib.k1.all", s)
        self.assertRegex(s, r"FAIL     tests\.test_r4_integ\.FullSandboxR4\.\w+  skipped because")
        self.assertIn("NOT RUN  seal check", s)


# ------------------------------------------------------------------ round 11
R11 = os.path.join(HERE, "fixtures", "r11")
INGEST = os.path.join(LAB, "hard", "side", "ingest")
LOG_FAIL_ID = ("tests.test_capability_negatives.K1OracleNegative."
               "test_each_mutant_changes_k1_numbers_on_at_least_5_cases")


def _jload(p):
    with open(p) as f:
        return json.load(f)


def _jdump(p, obj):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
        f.write("\n")


class SealR11(unittest.TestCase):
    """Round 11: kit.py summary counts a failure only an interrupted step's log holds, decides
    SEALABLE with the rules of hard/side/ingest/ingest.py (one source of truth), blocks on a
    NOT RUN skip outside the known list (D11-SKIP) and prints SCOPE REVIEW without blocking.
    Stamps are built in a scratch dir from the real files of fixtures/r11 (see its README)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pcg-kit-r11-", dir="/dev/shm")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.s = os.path.join(self.tmp, "stamp")
        shutil.copytree(os.path.join(R11, "stamp"), self.s)
        # the stamp's tree check names the live tree: point it at this tree (kerror selection)
        p = os.path.join(self.s, "tree-check.txt")
        with open(p) as f:
            line = f.read()
        with open(p, "w") as f:
            f.write(re.sub(r"^TREE OK: \S+ ", f"TREE OK: {ROOT} ", line))

    def summary(self) -> str:
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(kit.summary(self.s), 0)
        with open(os.path.join(self.s, "summary.txt")) as f:
            return f.read().split("\n== tree sha256 manifest", 1)[0]

    def complete(self) -> None:
        """Every plan step rc 0 (the real rc file's bytes), every unit record cut to its passing
        tests plus the known NOT RUN skips of its step, the real negatives record, the generated
        expect / negatives / reports, a passing seal check and the HYBRID results.json."""
        s = self.s
        with open(os.path.join(s, "state", "suite.test_builds.rc")) as f:
            rc0 = f.read()
        with open(os.path.join(s, "plan.tsv")) as f:
            sids = [ln.split("\t", 1)[0] for ln in f if ln.strip()]
        for sid in sids:
            with open(os.path.join(s, "state", sid + ".rc"), "w") as f:
                f.write(rc0)
        shutil.copyfile(os.path.join(FIX, "negatives.json"),
                        os.path.join(s, "tests", "negatives.json"))
        # round 12 (F5): the stopped run's negatives.log was cut before unittest's 'Ran N
        # tests' line; a complete run leaves no such log next to an rc-0 step (none here)
        if os.path.exists(os.path.join(s, "state", "negatives.log")):
            os.remove(os.path.join(s, "state", "negatives.log"))
        for sid in sids:
            p = os.path.join(s, "tests", sid + ".json")
            if sid.startswith("late.") and not os.path.exists(p):
                shutil.copyfile(os.path.join(s, "tests", "suite." + sid[len("late."):] + ".json"),
                                p)
        for f in os.listdir(os.path.join(s, "tests")):
            p = os.path.join(s, "tests", f)
            d = _jload(p)
            d["tests"] = [t for t in d["tests"] if t["outcome"] == "pass"
                          or (f[:-5], t["id"]) in kit.KNOWN_NOT_RUN]
            _jdump(p, d)
        ex = _jload(os.path.join(R11, "gen", "expect.json"))
        for r in ex["rows"]:
            r["status"] = "PASS"
        _jdump(os.path.join(s, "expect.json"), ex)
        ns = _jload(os.path.join(R11, "gen", "negatives.seal.json"))
        ns["status"] = {c: "pass" for c in ns["status"]}
        _jdump(os.path.join(s, "neg", "negatives.seal.json"), ns)
        src = {"k1": os.path.join(ROOT, "calib", "k1", "results.json"),
               "k3": os.path.join(ROOT, "calib", "k3", "results.json"),
               "kerror": os.path.join(ROOT, "tests", "fixtures", "r4_calib",
                                      "kerror_hybrid_r3_results.json")}
        for n in kit.CALIB_SETS:
            dst = os.path.join(s, "runs", n, "results.json")
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copyfile(src.get(n) or os.path.join(R11, "results", n, "results.json"), dst)
        os.makedirs(os.path.join(s, "reports"), exist_ok=True)
        for f in ("report-k1k3.md", "report-new.md", "results.txt"):
            for x in (f, f + ".check"):
                shutil.copyfile(os.path.join(R11, "gen", x), os.path.join(s, "reports", x))
        # seal.py check prints exactly this last line when nothing is refused
        with open(os.path.join(s, "reports", "seal-check.txt"), "w") as f:
            f.write("SEALABLE\n")

    # -- the stopped stamp
    def test_failure_only_in_an_interrupted_steps_log_is_counted(self):
        txt = self.summary()
        self.assertIn("FAIL 19 ", txt.replace("  ", " "))
        self.assertRegex(txt, r"TOTAL  PASS \d+  FAIL 19  NOT RUN \d+")
        self.assertIn(f"FAIL     {LOG_FAIL_ID}  FAIL  [from the step log", txt)
        self.assertIn("SEALABLE: no", txt)
        self.assertIn("  - 19 failing tests (1 from an interrupted step's log)", txt)

    def test_known_not_run_skips_are_named_and_do_not_block(self):
        txt = self.summary()
        known = [ln for ln in txt.splitlines() if "(known NOT RUN: " in ln]
        self.assertEqual(len(known), 4, known)
        self.assertNotIn("outside the known list (D11-SKIP", txt)

    # -- built complete stamps
    def test_complete_stamp_is_sealable_with_the_known_skips(self):
        self.complete()
        txt = self.summary()
        self.assertIn("\nSEALABLE: yes\n", txt)
        self.assertRegex(txt, r"TOTAL  PASS \d+  FAIL 0  NOT RUN 4\n")
        self.assertIn("vs HYBRID: kerror recall_oos_all: 4/19 vs HYBRID 4/19: same", txt)
        self.assertIn("vs HYBRID: k3 accepted: 0/116 vs HYBRID 0/116: same", txt)
        # the copied K1 results.json is the E1 one: 44/56 against HYBRID 43/56 (better)
        self.assertIn("vs HYBRID: k1 recall_all: 44/56 vs HYBRID 43/56: up (better)", txt)
        self.assertNotIn("SCOPE REVIEW", txt)

    def test_unknown_not_run_skip_blocks_sealable(self):
        self.complete()
        p = os.path.join(self.s, "tests", "suite.test_r10.json")
        _jdump(p, {"tests": [{"id": "tests.test_r10.CapHit.test_x", "outcome": "skip",
                              "detail": "NOT RUN: something absent", "wall_s": 0.0}]})
        txt = self.summary()
        self.assertIn("SEALABLE: no", txt)
        self.assertIn("  - 1 NOT RUN skip(s) outside the known list (D11-SKIP; first: "
                      "tests.test_r10.CapHit.test_x)", txt)
        # a known id in another step is not known there (late.test_builds must run it)
        self.complete()
        p = os.path.join(self.s, "tests", "late.test_builds.json")
        d = _jload(p)
        d["tests"].append({"id": "tests.test_builds.CachedInstall.test_ref_is_resolved",
                           "outcome": "skip", "detail": "no complete install of master's tip",
                           "wall_s": 0.0})
        _jdump(p, d)
        self.assertIn("outside the known list (D11-SKIP", self.summary())

    def test_rc0_test_step_without_a_usable_record_blocks(self):
        for how in ("missing", "corrupt", "empty"):
            with self.subTest(how=how):
                shutil.rmtree(self.s)
                self.setUp()
                self.complete()
                v = os.path.join(self.s, "tests", "suite.test_builds.json")
                if how == "missing":
                    os.remove(v)
                elif how == "corrupt":
                    with open(v, "w") as f:
                        f.write("{not json")
                else:
                    _jdump(v, {"tests": []})
                txt = self.summary()
                self.assertIn("SEALABLE: no", txt)
                self.assertIn("test step(s) with rc 0 but no readable test record or 0 tests "
                              "(first: suite.test_builds", txt)

    def test_scope_review_is_a_headline_and_never_blocks(self):
        self.complete()
        p = os.path.join(self.s, "runs", "k3", "results.json")
        r = _jload(p)
        cls = next(c for c, v in r["classes"].items() if isinstance(v, dict))
        r["classes"][cls]["accepted"] = 1
        _jdump(p, r)
        p = os.path.join(self.s, "runs", "kerror", "results.json")
        r = _jload(p)
        next(x for x in r["rows"] if x.get("F^") == "REPRODUCED")["F^"] = "NOT_REPRODUCED"
        _jdump(p, r)
        txt = self.summary()
        head = txt.splitlines()[3:8]
        self.assertIn("SCOPE REVIEW: k3 accepted: 1/116 vs HYBRID 0/116: up (WORSE)", head)
        self.assertIn("SCOPE REVIEW: kerror recall_all: 8/30 vs HYBRID 9/30: down (WORSE)", head)
        self.assertIn("\nSEALABLE: yes\n", txt)

    def test_ingest_cross_check_agrees_on_the_stopped_stamp(self):
        # hard/side/ingest/ingest.py stays as an independent cross-check (round 11)
        if not os.path.exists(os.path.join(INGEST, "ingest.py")):
            self.skipTest("NOT RUN: hard/side/ingest absent")
        spec = __import__("importlib.util").util.spec_from_file_location(
            "ingest_r11", os.path.join(INGEST, "ingest.py"))
        ing = __import__("importlib.util").util.module_from_spec(spec)
        spec.loader.exec_module(ing)
        rv = ing.review(self.s, ROOT)
        txt = self.summary()
        self.assertEqual(len(rv["tests_failing"]), 19)
        self.assertIn(f"  - {len(rv['tests_failing'])} failing tests", txt)
        self.assertFalse(rv["sealable"])
        self.assertIn("SEALABLE: no", txt)


# ------------------------------------------------------------------ round 12
R12 = os.path.join(HERE, "fixtures", "r12")
F5_REASON = "test record(s) with fewer tests than the step log ran (F5"


class SealR12(unittest.TestCase):
    """Round 12: F4, a unit record that is valid JSON but not a usable object never crashes
    the summary and blocks SEALABLE; F5, a record that covers fewer tests than its step log
    ran ('Ran N tests') blocks SEALABLE. Stamps as SealR11 builds them (fixtures/r11), plus
    the real lockdown step log of the same outside stamp (fixtures/r12/README)."""
    setUp = SealR11.setUp
    summary = SealR11.summary
    complete = SealR11.complete

    def with_lockdown_log(self, text: str | None = None) -> str:
        p = os.path.join(self.s, "state", "suite.test_lockdown.log")
        if text is None:
            shutil.copyfile(os.path.join(R12, "suite.test_lockdown.log"), p)
        else:
            with open(p, "w") as f:
                f.write(text)
        return p

    def test_non_object_record_blocks_and_never_crashes(self):
        # fails before (r11: AttributeError in load_warnings, no summary.txt)
        for body in ("[1]", '{"tests": [1]}', '{"tests": [{"id": "x"}]}', '"x"',
                     '{"tests": {}}', '{"tests": [], "warnings": [1]}'):
            with self.subTest(body=body):
                shutil.rmtree(self.s)
                self.setUp()
                self.complete()
                v = os.path.join(self.s, "tests", "suite.test_builds.json")
                with open(v, "w") as f:
                    f.write(body)
                txt = self.summary()
                self.assertIn("SEALABLE: no", txt)
                self.assertIn("no readable test record or 0 tests (first: suite.test_builds: "
                              "unreadable (", txt)
                self.assertIn("unreadable test record (", "\n".join(kit.status_lines(self.s)))
                self.assertEqual(kit.expect(os.path.join(self.tmp, "x.json"),
                                            os.path.join(self.s, "tests"), ["tests"]), 0)

    def test_complete_record_and_step_log_agree(self):
        # control: the real record (8 tests) and its real step log ('Ran 8 tests')
        self.complete()
        self.with_lockdown_log()
        txt = self.summary()
        self.assertNotIn(F5_REASON, txt)
        self.assertIn("\nSEALABLE: yes\n", txt)

    def test_record_with_fewer_tests_than_its_step_log_blocks(self):
        # fails before (r11: SEALABLE yes). verify-r11-e1 F5 (m_drop_one_test)
        self.complete()
        self.with_lockdown_log()
        p = os.path.join(self.s, "tests", "suite.test_lockdown.json")
        d = _jload(p)
        d["tests"] = d["tests"][1:]
        _jdump(p, d)
        txt = self.summary()
        self.assertIn("SEALABLE: no", txt)
        self.assertIn(f"1 {F5_REASON}; first: suite.test_lockdown: record 7 tests, step log "
                      "ran 8)", txt)

    def test_rc0_step_log_without_ran_line_blocks(self):
        # fails before (r11: SEALABLE yes): the log of an rc-0 step that never said what ran
        self.complete()
        with open(os.path.join(R12, "suite.test_lockdown.log")) as f:
            text = f.read()
        self.with_lockdown_log(text.replace("Ran 8 tests in 56.594s", ""))
        txt = self.summary()
        self.assertIn("suite.test_lockdown: step log has no 'Ran N tests' line", txt)
        self.assertIn("SEALABLE: no", txt)

    def test_subtests_count_as_their_parent(self):
        # fails before (no record_test_count)
        tests = [{"id": "a.B.test_x", "outcome": "pass"},
                 {"id": "a.B.test_y (k=1)", "outcome": "fail"},
                 {"id": "a.B.test_y (k=2)", "outcome": "fail"}]
        self.assertEqual(kit.record_test_count(tests), 2)
        self.assertEqual(kit.log_ran("x\nRan 1 test in 0.001s\n\nRan 12 tests in 3.4s\n"), 12)


# ------------------------------------------------------------------ round 16
class KitR16(unittest.TestCase):
    """Round 16 (hard/r16/fix-r16.md, outside run 20261107T025518Z): F6, F9, B6."""

    def src(self) -> str:
        with open(SH) as f:
            return f.read()

    def test_results_txt_renders_under_isolated_mode(self):
        # F6: the kit runs every step with python3 -I; _set imported k1_run with no path
        with tempfile.TemporaryDirectory() as t:
            r = subprocess.run([sys.executable, "-I", "-B", "calib/results_txt.py", "render",
                                "--k1", "calib/k1/results.json", "--k3", "calib/k3/results.json",
                                "--set", "k1h=calib/k1/results.json",   # any rows: _set runs
                                "--out", os.path.join(t, "results.txt")], cwd=ROOT,
                               capture_output=True, text=True, timeout=300,
                               env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
            self.assertEqual(r.returncode, 0, r.stderr[-800:])
            self.assertTrue(os.path.exists(os.path.join(t, "results.txt")))

    def test_hybrid_live_listed_test_by_test(self):
        # F9: the class name made a skipped HYBRID-only method a FAIL outside
        body = self.src().split("blocked_ids() {", 1)[1].split("<<'IDS'\n", 1)[1]
        body = body.split("\nIDS\n", 1)[0]
        ids = body.splitlines()
        self.assertNotIn("tests.test_r3_runner.HybridLive", ids)
        live = [i for i in ids if i.startswith("tests.test_r3_runner.HybridLive.")]
        self.assertEqual(sorted(i.rsplit(".", 1)[1][:8] for i in live),
                         ["test_x01", "test_x02", "test_x04", "test_x06", "test_x07",
                          "test_x14", "test_x21"])
        self.assertIn(("suite.test_r3_runner", "tests.test_r3_runner.HybridLive."
                       "test_x20_native_code_positive_control_hybrid"), kit.KNOWN_NOT_RUN)
        import unittest as ut
        sys.path.insert(0, ROOT)
        for i in live:
            self.assertEqual(ut.TestLoader().loadTestsFromName(i).countTestCases(), 1, i)

    def test_seal_check_is_not_hidden(self):
        s = self.src()
        body = s.split("reports.seal-check)", 1)[1].split(";;", 1)[0]
        self.assertNotIn("|| true", body)
        self.assertIn("--k1-oracle", body)

    def test_negatives_write_inside_the_stamp(self):
        body = self.src().split("        negatives)", 1)[1].split(";;", 1)[0]
        self.assertIn('PCG_NEG_HOME="$S/neg"', body)

    def test_no_host_name_in_step_lines(self):
        self.assertNotIn("$(hostname)", self.src())

    def test_ended_run_says_why_and_drops_launch_pid(self):
        with tempfile.TemporaryDirectory() as t:
            ash = kit_copy()
            st = os.path.join(t, "s9")
            os.makedirs(st)
            with open(os.path.join(st, "launch.pid"), "w") as f:
                f.write("1 s9\n")
            r = sh("selftest", "--stamp", "s9", env={"PCG_AFUERA_RUNS": t}, timeout=120,
                   script=ash)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse(os.path.exists(os.path.join(st, "FINISHED")))
            self.assertFalse(os.path.exists(os.path.join(st, "launch.pid")))
            with open(os.path.join(st, "ended.txt")) as f:
                why = f.read()
            self.assertIn("steps without rc 0: selftest.fail", why)
            r = sh("status", "s9", env={"PCG_AFUERA_RUNS": t}, timeout=60, script=ash)
            self.assertIn("ended: steps without rc 0", r.stdout)
            # the simulated stamp, judged by the independent ingest.py (hard/side/ingest)
            if os.path.exists(os.path.join(INGEST, "ingest.py")):
                spec = __import__("importlib.util").util.spec_from_file_location(
                    "ingest_r16", os.path.join(INGEST, "ingest.py"))
                ing = __import__("importlib.util").util.module_from_spec(spec)
                spec.loader.exec_module(ing)
                rv = ing.review(st, ROOT)
                self.assertFalse(rv["sealable"])
                self.assertIn("ended.txt:", "\n".join(rv["reasons"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
