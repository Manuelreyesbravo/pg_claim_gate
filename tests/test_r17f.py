# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round r17f (e2-status.md section 25): what closed gate.suite on night A 20261109T162403Z.

  KnownList     the two test_builds master-tip skips are known NOT RUN (the E1 kit's reason),
                the round-7 /dev/shm replay is NOT (it must run), and the stamp's recorded
                tests, re-judged by the kit's own testgate, show exactly that difference.
  Replay        the dry simulation: the recorded stamp with the one record the replay would have
                written on a host that holds enough in /dev/shm (the real record of the sealed E1
                stamp) opens G1; as recorded it stays closed on that one line.
  ShmCheck      the number: the replay test runs only when /dev/shm HOLDS more than
                Limits().mem_bytes - 16 MiB (the test's own comparison); the kit sizes a ballast
                for it and the preflight refuses when /dev/shm has no room for it.
  Ballast       noche-a.sh holds that ballast only during suite.test_r8_preflight and always
                removes it (end, failure, TERM), logging it.
  KitScript     noche-a.sh: late.test_builds after the pilots (as the E1 kit), the dev_shm item,
                gate-why (the lines that closed the gate land in kit.log).

Fixtures are real: tests/fixtures/r17f/stamp-20261109T162403Z is that stamp's plan, rc files,
test records and gate.suite.log, copied unedited. Tests marked "fails before" fail on freeze-e2k
(hard/r17f/logs/before-test_r17f.log)."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
KIT = os.path.join(ROOT, "hard-run-e2", "kit_e2.py")
SH = os.path.join(ROOT, "hard-run-e2", "noche-a.sh")
FIX = os.path.join(ROOT, "tests", "fixtures", "r17f")
STAMP = os.path.join(FIX, "stamp-20261109T162403Z")
SHM_TEST = "tests.test_r8_preflight.D2Watchdog.test_round7_replay_on_this_host"
BUILDS = ("tests.test_builds.CachedInstall.test_ref_is_resolved",
          "tests.test_builds.CachedInstall.test_second_call_is_cached_and_fast")
MEM = 2 << 30                                   # Limits().mem_bytes
_spec = importlib.util.spec_from_file_location("kit_e2_r17f", KIT)
KE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(KE)


def _quiet(fn, *a):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = fn(*a)
    return rc, out.getvalue()


def _copy_stamp() -> tempfile.TemporaryDirectory:
    d = tempfile.TemporaryDirectory()
    shutil.copytree(STAMP, os.path.join(d.name, "s"))
    return d


def _bash(*args, env=None):
    e = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", **(env or {}))
    return subprocess.run(["bash", SH, *args], capture_output=True, text=True, timeout=120,
                          env=e, stdin=subprocess.DEVNULL)


class KnownList(unittest.TestCase):

    def test_master_tip_skips_are_known_with_the_e1_reason(self):      # fails before
        e1 = KE.e1_known_not_run()
        for tid in BUILDS:
            rec = {"id": tid, "outcome": "skip", "detail": "no complete install of master's tip"}
            self.assertEqual(KE.known_not_run("suite.test_builds", rec), e1[tid], tid)

    def test_declaration_is_exact(self):
        rec = {"id": BUILDS[0], "outcome": "skip",
               "detail": "no complete install of master's tip"}
        self.assertIsNone(KE.known_not_run("suite.test_grid", rec))               # other step
        self.assertIsNone(KE.known_not_run("suite.test_builds", dict(rec, detail=
                          "no complete install of master's tip; sandbox refused")))   # text goes on
        self.assertIsNone(KE.known_not_run("suite.test_builds", dict(rec, outcome="fail")))
        self.assertIsNone(KE.known_not_run("suite.test_builds", dict(rec, id=BUILDS[0] + "x")))

    def test_round7_replay_is_not_known(self):
        rec = {"id": SHM_TEST, "outcome": "skip",
               "detail": "NOT RUN (round-7 replay): host /dev/shm holds only 748232704 bytes"}
        for step in ("suite.test_r8_preflight", "late.test_builds", "negatives"):
            self.assertIsNone(KE.known_not_run(step, rec))

    def test_recorded_stamp_is_closed_by_exactly_the_replay_line(self):  # fails before (3 lines)
        g = KE.g1_check(STAMP)
        self.assertEqual([i for _s, i, _w in g["unknown"]], [SHM_TEST])
        self.assertEqual(len(g["known"]), 4)      # podman, HYBRID, 2 master tip
        self.assertEqual(g["fails"], [])
        self.assertEqual(g["norec"], [])
        rc, out = _quiet(KE.testgate, STAMP)
        self.assertEqual(rc, 1)
        self.assertIn("1 outside the known list", out)
        self.assertIn(SHM_TEST, out)
        self.assertNotIn("CachedInstall", out)


class Replay(unittest.TestCase):
    """The dry simulation of night A's gate.suite on the stamp's recorded results."""

    def setUp(self):
        self.d = _copy_stamp()
        self.s = os.path.join(self.d.name, "s")

    def tearDown(self):
        self.d.cleanup()

    def _with_replay_record(self):
        """The recorded stamp, with the replay's skip replaced by the real record the sealed E1
        stamp holds for it: what the suite writes when /dev/shm holds enough."""
        with open(os.path.join(FIX, "round7-pass-e1-stamp.json")) as f:
            ok = json.load(f)
        self.assertEqual((ok["id"], ok["outcome"]), (SHM_TEST, "pass"))
        p = os.path.join(self.s, "tests", "suite.test_r8_preflight.json")
        with open(p) as f:
            rec = json.load(f)
        rec["tests"] = [ok if t["id"] == SHM_TEST else t for t in rec["tests"]]
        with open(p, "w") as f:
            json.dump(rec, f)

    def test_gate_opens_with_the_replay_run(self):                     # fails before
        self._with_replay_record()
        rc, out = _quiet(KE.testgate, self.s)
        self.assertEqual(rc, 0, out)
        self.assertIn("NOT RUN 4 (0 outside the known list)", out)   # podman, HYBRID, 2 master tip

    def test_gate_stays_closed_when_the_replay_skips(self):
        rc, out = _quiet(KE.testgate, self.s)
        self.assertEqual(rc, 1)

    def test_a_late_record_does_not_change_the_gate(self):
        self._with_replay_record()
        late = {"tests": [{"id": BUILDS[0], "outcome": "pass", "detail": "", "wall_s": 0.0},
                          {"id": BUILDS[1], "outcome": "pass", "detail": "", "wall_s": 0.1}]}
        with open(os.path.join(self.s, "tests", "late.test_builds.json"), "w") as f:
            json.dump(late, f)
        self.assertEqual(_quiet(KE.testgate, self.s)[0], 0)
        rc, _ = _quiet(KE.summary, self.s)
        self.assertEqual(rc, 0)

    def test_a_skipped_late_run_is_visible_and_labelled(self):
        self._with_replay_record()
        skip = {"id": BUILDS[0], "outcome": "skip", "detail": "no complete install of master's tip",
                "wall_s": 0.0}
        with open(os.path.join(self.s, "tests", "late.test_builds.json"), "w") as f:
            json.dump({"tests": [skip]}, f)
        _quiet(KE.summary, self.s)
        with open(os.path.join(self.s, "summary.txt")) as f:
            txt = f.read()
        self.assertRegex(txt, r"(?m)^NOT RUN  tests\.test_builds\.CachedInstall\.test_ref_is_"
                              r"resolved  .*\(late step, runs after G1")


class ShmCheck(unittest.TestCase):

    def test_need_is_the_tests_own_threshold(self):                    # fails before
        # the test skips when used + 16 MiB <= mem_bytes, so it runs from mem_bytes - 16 MiB + 1
        need = KE.shm_need(MEM)
        self.assertEqual(need, MEM - (16 << 20) + 1)
        self.assertGreater(need + (16 << 20), MEM)
        self.assertLessEqual(need - 1 + (16 << 20), MEM)

    def test_ballast_size_reaches_the_threshold_with_margin(self):     # fails before
        edge = KE.shm_need(MEM) + KE.SHM_MARGIN
        for used in (0, 748232704, 1 << 30, edge - 1, edge - (1 << 20) - 1):
            n = KE.shm_add_mib(used, MEM)
            self.assertGreaterEqual(used + (n << 20), edge, used)
            self.assertLess(used + ((n - 1) << 20), edge, used)
        self.assertEqual(KE.shm_add_mib(edge, MEM), 0)
        self.assertEqual(KE.shm_add_mib(edge + 12345, MEM), 0)
        self.assertEqual(KE.shm_add_mib(8 << 30, MEM), 0)

    def test_verdict_room_for_the_ballast(self):                       # fails before
        # the stamp's real number: 748232704 bytes held, 15 GiB free
        ok, msg = KE.shm_verdict(748232704, 15 << 30, MEM)
        self.assertTrue(ok, msg)
        self.assertIn("holds 748232704 bytes", msg)
        self.assertIn("ballast during suite.test_r8_preflight", msg)
        add = KE.shm_add_mib(748232704, MEM)
        room = (add << 20) + KE.SHM_FREE_MARGIN
        self.assertTrue(KE.shm_verdict(748232704, room, MEM)[0])
        ok, msg = KE.shm_verdict(748232704, room - 1, MEM)
        self.assertFalse(ok)
        self.assertIn(f"has only {room - 1} bytes free", msg)
        self.assertIn(SHM_TEST, msg)
        self.assertIn("blocks G1", msg)
        self.assertNotIn("dd if=", msg)

    def test_verdict_no_ballast_when_it_holds_enough(self):
        edge = KE.shm_need(MEM) + KE.SHM_MARGIN
        ok, msg = KE.shm_verdict(edge, 0, MEM)        # nothing free, nothing to add
        self.assertTrue(ok, msg)
        self.assertIn("no ballast needed", msg)

    def test_mem_bytes_is_read_from_this_trees_sandbox(self):
        self.assertEqual(KE.shm_mem_bytes(os.path.abspath(ROOT)), MEM)

    def test_commands_agree_with_the_functions_on_this_host(self):     # fails before
        # round r17i: no skip. /dev/shm near the threshold (other users move it) used to be a
        # NOT RUN skip outside the known list, i.e. a G1 closer that depended on the host's
        # /dev/shm at that minute. Now, when /dev/shm is near the threshold before or after the
        # commands, the same check runs on the file system holding this tree (far from it),
        # passed explicitly as the commands' PATH argument.
        def held(path):
            st = os.statvfs(path)
            return (st.f_blocks - st.f_bfree) * st.f_frsize, st.f_bavail * st.f_frsize

        def near(path):
            return abs(held(path)[0] - (KE.shm_need(MEM) + KE.SHM_MARGIN)) < (128 << 20)

        def run(path, *a):
            return subprocess.run([sys.executable, "-I", "-B", KIT, *a, os.path.abspath(ROOT),
                                   path], capture_output=True, text=True, timeout=60)
        for path in ("/dev/shm", os.path.abspath(ROOT)):
            if near(path):
                continue
            used, free = held(path)
            want, _msg = KE.shm_verdict(used, free, MEM)
            p, b = run(path, "shm"), run(path, "shm-ballast")
            if not near(path):
                break
        else:
            self.fail("both /dev/shm and the tree's file system sit at the threshold")
        self.assertEqual(p.returncode, 0 if want else 1, p.stdout + p.stderr)
        self.assertTrue(p.stdout.strip())
        self.assertEqual(b.returncode, 0 if want else 1, b.stdout + b.stderr)
        if want:
            n = int(b.stdout)
            self.assertLessEqual(abs(n - KE.shm_add_mib(used, MEM)), 128)

    def test_command_on_a_scratch_directory_reports_its_file_system(self):   # fails before
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run([sys.executable, "-I", "-B", KIT, "shm", os.path.abspath(ROOT), d],
                               capture_output=True, text=True, timeout=60)
        self.assertIn(p.returncode, (0, 1))
        self.assertRegex(p.stdout, r"holds \d+ bytes")


FAKE_KIT = """import os, sys, time
a = sys.argv[1]
if a == "shm-ballast":
    print(os.environ.get("FAKE_MIB", "1"))
elif a == "shm":
    print("fake shm ok")
elif a == "unit":
    m = os.environ.get("FAKE_UNIT", "ok")
    if m == "sleep":
        print("READY", flush=True)
        time.sleep(60)
    sys.exit(3 if m == "fail" else 0)
"""


class Ballast(unittest.TestCase):
    """shm_ballast_step of noche-a.sh, taken out of the script and run with a fake kit."""

    @classmethod
    def setUpClass(cls):
        with open(SH) as f:
            src = f.read()
        a = src.index('SHM_BALLAST=""')
        b = src.index("\nstep_body() {")
        cls.fn = src[a:b]
        cls.tmp = tempfile.TemporaryDirectory()
        cls.kit = os.path.join(cls.tmp.name, "kit.py")
        with open(cls.kit, "w") as f:
            f.write(FAKE_KIT)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _harness(self):
        return ('set -euo pipefail\nPY=(python3 -I -B)\nKIT=%s\nROOT=%s\nDRY=0\n'
                'say() { echo "SAY $*"; }\nq() { printf "%%q " "$@"; }\n'
                'x() { (cd "$ROOT" && "$@"); }\n%s\n'
                'shm_ballast_step out.json tests.mod\n') % (self.kit, self.tmp.name, self.fn)

    def _left(self):
        return [n for n in os.listdir("/dev/shm") if n.startswith("pcg-r17f-ballast-")]

    def _run(self, **env):
        before = set(self._left())
        p = subprocess.run(["bash", "-c", self._harness()], capture_output=True, text=True,
                           timeout=60, env=dict(os.environ, **env))
        self.assertEqual(set(self._left()), before, "a ballast file was left behind")
        return p

    def test_ballast_is_made_logged_and_removed(self):                 # fails before
        p = self._run(FAKE_MIB="1")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertRegex(p.stdout, r"SAY ballast /dev/shm/pcg-r17f-ballast-\d+: 1 MiB")
        self.assertRegex(p.stdout, r"SAY ballast /dev/shm/pcg-r17f-ballast-\d+ removed")

    def test_no_ballast_when_none_is_needed(self):                     # fails before
        p = self._run(FAKE_MIB="0")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("SAY no ballast: /dev/shm already holds enough", p.stdout)
        self.assertNotIn("removed", p.stdout)

    def test_failed_unit_keeps_its_rc_and_removes_the_ballast(self):   # fails before
        p = self._run(FAKE_MIB="1", FAKE_UNIT="fail")
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertIn("removed", p.stdout)

    def test_term_removes_the_ballast(self):                           # fails before
        before = set(self._left())
        p = subprocess.Popen(["bash", "-c", self._harness()], stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, start_new_session=True,
                             env=dict(os.environ, FAKE_MIB="1", FAKE_UNIT="sleep"))
        try:
            seen = ""
            while "READY" not in seen:
                ln = p.stdout.readline()
                if not ln:
                    self.fail("the fake unit never started: " + p.stderr.read())
                seen += ln
            mine = set(self._left()) - before
            self.assertEqual(len(mine), 1, mine)
            os.killpg(p.pid, signal.SIGTERM)       # what stop_groups / timeout do
            p.wait(timeout=30)
        finally:
            if p.poll() is None:
                os.killpg(p.pid, signal.SIGKILL)
                p.wait()
            p.stdout.close()
            p.stderr.close()
        self.assertEqual(p.returncode, 143)
        self.assertEqual(set(self._left()), before)

    def test_no_room_refuses_the_step_and_writes_nothing(self):        # fails before
        bad = os.path.join(self.tmp.name, "kit-noroom.py")
        with open(bad, "w") as f:
            f.write("import sys\nsys.exit(1)\n")
        h = self._harness().replace(self.kit, bad)
        before = set(self._left())
        p = subprocess.run(["bash", "-c", h], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 1)
        self.assertIn("no room for the /dev/shm ballast", p.stderr)
        self.assertEqual(set(self._left()), before)


class KitScript(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with open(SH) as f:
            cls.src = f.read()

    def test_plan_has_late_test_builds_after_the_pilots_in_slot_1(self):     # fails before
        m = re.search(r"(?s)\nplan\(\) \{\n(.*?)\n\}\n", self.src)
        plan = re.findall(r"printf '([^\\]+)\\t(\d+)\\t(\d)\\n'", m.group(1))
        ids = [p[0] for p in plan]
        self.assertIn("late.test_builds", ids)
        i = ids.index("late.test_builds")
        self.assertEqual(plan[i][1:], ("3600", "1"))
        self.assertGreater(i, ids.index("camp.k1e2-twopoint.run"))
        self.assertEqual(ids[i + 1:], ["pilot.reflink", "s2.patched-build", "s2.base-suite",
                                       "k2.base"])
        self.assertLess(ids.index("gate.suite"), i)
        self.assertEqual(len(ids), len(set(ids)))

    def test_late_step_runs_the_e1_kits_unit(self):                          # fails before
        self.assertRegex(self.src, r'(?s)late\.test_builds\)\n.*?x "\$\{PY\[@\]\}" "\$KIT" unit '
                                   r'"\$T/late\.test_builds\.json" tests\.test_builds\.'
                                   r'CachedInstall ;;')

    def test_preflight_has_dev_shm_before_disk_free(self):                   # fails before
        pf = self.src[self.src.index("preflight() {"):]
        self.assertIn('pf FAIL dev_shm', pf)
        self.assertLess(pf.index("dev_shm"), pf.index("disk_free"))
        self.assertIn('"$KIT" shm "$ROOT"', pf)

    def test_dry_run_lists_the_late_step_and_runs_nothing(self):             # fails before
        with tempfile.TemporaryDirectory() as d:
            p = _bash("dry-run", "--only", "late.*", env={"PCG_E2_RUNS": d})
            self.assertEqual(os.listdir(d), [])
        self.assertEqual(p.returncode, 0, p.stderr[-500:])
        self.assertRegex(p.stdout, r"(?m)^\s*1 late\.test_builds \(timeout 3600s, slot 1\)$")
        self.assertIn("tests.test_builds.CachedInstall", p.stdout)
        self.assertIn("dev_shm", p.stdout)

    def test_dry_run_shows_the_ballast_only_on_the_replay_suite_step(self):   # fails before
        with tempfile.TemporaryDirectory() as d:
            p = _bash("dry-run", "--only", "suite.test_r8_preflight", env={"PCG_E2_RUNS": d})
            q = _bash("dry-run", "--only", "suite.test_grid", env={"PCG_E2_RUNS": d})
        self.assertEqual(p.returncode, 0, p.stderr[-500:])
        self.assertIn("a ballast file in /dev/shm sized by", p.stdout)
        self.assertNotIn("a ballast file in /dev/shm", q.stdout)

    def test_kit_log_gets_the_ballast_lines(self):                           # fails before
        self.assertRegex(self.src, r'\[\[ \$id != suite\.test_r8_preflight \]\] \|\| ballast_log')

    def test_gate_why_names_the_lines_that_closed_the_gate(self):            # fails before
        with tempfile.TemporaryDirectory() as d:
            os.symlink(os.path.abspath(STAMP), os.path.join(d, "20261109T162403Z"))
            p = _bash("gate-why", "20261109T162403Z", env={"PCG_E2_RUNS": d})
        self.assertEqual(p.returncode, 0, p.stderr[-500:])
        out = p.stdout
        self.assertRegex(out, r"(?m)^\[noche-a \d\d:\d\d:\d\dZ\] gate\.suite CLOSED G1")
        self.assertIn("NOT RUN outside the known list tests.test_builds.CachedInstall."
                      "test_ref_is_resolved", out)
        self.assertIn(SHM_TEST, out)
        self.assertIn("closed: 3 NOT RUN skip(s) outside the known list", out)

    def test_run_step_reports_a_closed_gate_after_its_rc(self):
        i = self.src.index("run_step() {")
        body = self.src[i:self.src.index("\n}\n", i)]
        self.assertLess(body.index("rc=$rc$("), body.index("gate_why"))
        self.assertIn("gate.suite", body[body.index("gate_why") - 80:body.index("gate_why")])

    def test_only_the_named_ballast_writes_to_dev_shm(self):
        for name in ("noche-a.sh", "kit_e2.py"):
            with open(os.path.join(ROOT, "hard-run-e2", name)) as f:
                src = f.read()
            for ln in src.splitlines():
                if "/dev/shm" in ln and not ln.lstrip().startswith("#"):
                    self.assertNotRegex(ln, r"(>|tee|mkdir|touch|cp|mv)\s*/dev/shm", ln)
        writes = [ln.strip() for ln in self.src.splitlines()
                  if re.search(r"\b(dd|touch|mkdir|fallocate|truncate)\b.*(/dev/shm|BALLAST)", ln)]
        self.assertEqual(len(writes), 1, writes)
        self.assertIn('of="$SHM_BALLAST"', writes[0])
        self.assertIn("SHM_BALLAST=/dev/shm/pcg-r17f-ballast-$$", self.src)


if __name__ == "__main__":
    unittest.main()
