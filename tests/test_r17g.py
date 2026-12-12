# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round r17g (e2-status.md section 26): why every build of night A 20261110T044639Z failed.

Root cause chain: builds.py sources revlib.sh from PCG_REVLIB, else from aportes/_revkit three
directories above builds.py. That is right in the project checkout and wrong for the E2 tree kept
at lab-pg/report-gate/e2-dev, where the path does not exist: every build died at 'stage tree'
('No such file or directory', 0 s), the preflight did not look, and the kit let 72 campaign jobs,
33 K2 checks and every pilot run through the same failure (rc 0 for most). Fixed here:

  Revlib        builds.revlib_problem, and _build refuses a missing revlib.sh before any stage,
                naming PCG_REVLIB; the stage's last log line is the cause in BuildInfraError.reason
  KitInfra      kit_e2.infra_scan / rc 7: the real records of that night are judged INFRA
  RevlibResolve noche-a.sh records an absolute PCG_REVLIB for every step
  FrontItems    preflight items revlib, build_dirs, src_repo, stage_tree (a real rev_arbol)
  Watcher       a build step that only meets build_infra is stopped, ends rc 7, and the other
                build steps are skipped (rc 7), never PASS

Fixtures are real: tests/fixtures/r17g/stamp-20261110T044639Z is that stamp's logs and pilot
records, copied unedited. Tests marked "fails before" fail on freeze-e2l."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
KIT = os.path.join(ROOT, "hard-run-e2", "kit_e2.py")
SH = os.path.join(ROOT, "hard-run-e2", "noche-a.sh")
FIX = os.path.join(ROOT, "tests", "fixtures", "r17g", "stamp-20261110T044639Z")
sys.path.insert(0, ROOT)
from pg_claim_gate import builds  # noqa: E402

_spec = importlib.util.spec_from_file_location("kit_e2_r17g", KIT)
KE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(KE)


def _scan_rc(stamp: str, sid: str) -> int:
    with contextlib.redirect_stdout(io.StringIO()):
        return KE.infra_scan_main(stamp, sid)


def _func(src: str, name: str) -> str:
    """The text of the top-level shell function `name` of noche-a.sh."""
    a = src.index(f"\n{name}() {{") + 1
    return src[a:src.index("\n}\n", a) + 3]


class Revlib(unittest.TestCase):

    def test_missing_file_is_named_with_the_remedy(self):                # fails before
        with tempfile.TemporaryDirectory() as d:
            msg = builds.revlib_problem(os.path.join(d, "nope", "revlib.sh"))
            self.assertIn("revlib.sh not found at", msg)
            self.assertIn("PCG_REVLIB", msg)

    def test_a_readable_file_is_fine_and_a_directory_is_not(self):       # fails before
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "revlib.sh")
            with open(f, "w") as h:
                h.write("true\n")
            self.assertEqual(builds.revlib_problem(f), "")
            self.assertIn("not found", builds.revlib_problem(d))

    def test_explicit_env_is_made_absolute_and_wins(self):
        with mock.patch.dict(os.environ, {"PCG_REVLIB": "/x/y/../revlib.sh"}):
            self.assertEqual(builds._revlib(), "/x/revlib.sh")

    def test_default_next_to_a_tree_kept_elsewhere_does_not_exist(self):  # the root cause
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "report-gate", "e2-dev", "pg_claim_gate", "builds.py")
            env = {k: v for k, v in os.environ.items() if k != "PCG_REVLIB"}
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(builds, "__file__", fake):
                self.assertEqual(builds._revlib(),
                                 os.path.join(d, "report-gate", "aportes", "_revkit", "revlib.sh"))
                self.assertIn("not found", builds.revlib_problem())

    def _build_with(self, revlib: str, log: str):
        env = dict(os.environ, PCG_REVLIB=revlib)
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(builds, "_run_logged", side_effect=AssertionError("ran a stage")):
            return builds._build("a" * 40, "cassert", ["--prefix=x"], "rule", "digest", "key",
                                 "/nonexistent/inst", "master", "tree", log, [], False, {},
                                 time.monotonic() + 60, time.monotonic(), {})

    def test_build_refuses_a_missing_revlib_before_any_stage(self):       # fails before
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "b.log")
            with open(log, "w") as f:
                f.write("== pg_claim_gate build\n")
            with self.assertRaises(builds.BuildInfraError) as cm:
                self._build_with(os.path.join(d, "nope.sh"), log)
            self.assertEqual(cm.exception.stage, "tree")
            self.assertIn("revlib.sh not found", cm.exception.reason)
            with open(log) as f:
                self.assertIn("revlib.sh not found", f.read())

    def test_stage_cause_line_reaches_the_reason(self):                  # fails before
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "s.log")
            with open(log, "w") as f:
                f.write("== pg_claim_gate build\n")
            with self.assertRaises(builds.BuildInfraError) as cm:
                builds._run_logged(
                    ["bash", "-c", "echo 'rev: no such thing at all' >&2; exit 1"], log,
                    time.monotonic() + 60, dict(os.environ), "tree", "b" * 40, infra=True)
            self.assertIn("stage cannot fail because of the sha", cm.exception.reason)
            self.assertIn("rev: no such thing at all", cm.exception.reason)

    def test_a_sha_failure_is_still_a_build_error(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "s.log")
            with open(log, "w") as f:
                f.write("== pg_claim_gate build\n")
            with self.assertRaises(builds.BuildError):
                builds._run_logged(["bash", "-c", "echo 'error: x' >&2; exit 2"], log,
                                   time.monotonic() + 60, dict(os.environ), "make", "c" * 40)

    def test_kit_log_line_carries_the_cause(self):                       # fails before
        with open(os.path.join(ROOT, "pg_claim_gate", "verify.py")) as f:
            src = f.read()
        self.assertRegex(src, r'say\(f"build \{tag\}: \{err\[0\]\} \(\{bs:\.0f\}s\)" \+ '
                              r'\(f" -- \{cause\}" if cause else ""\)\)')


class KitInfra(unittest.TestCase):
    """kit_e2.infra_scan on the real records of night A 20261110T044639Z."""

    def test_the_campaign_log_is_infra(self):                            # fails before
        n, ok, causes = KE.infra_scan(FIX, "camp.k1e2-twopoint.run")
        self.assertEqual((n >= 72, ok), (True, 0))
        self.assertEqual(_scan_rc(FIX, "camp.k1e2-twopoint.run"), 7)

    def test_k2_log_is_infra(self):                                      # fails before
        n, ok, _c = KE.infra_scan(FIX, "k2.base")
        self.assertEqual((n, ok), (10, 0))
        self.assertEqual(_scan_rc(FIX, "k2.base"), 7)

    def test_pilot_records_name_the_cause(self):                         # fails before
        n, ok, causes = KE.infra_scan(FIX, "pilot.tree-b")
        self.assertEqual((n, ok), (3, 0))
        self.assertIn("BuildInfraError: infrastructure failure at tree", causes[0])
        self.assertEqual(_scan_rc(FIX, "pilot.tree-b"), 7)

    def test_one_event_is_not_a_repeat(self):                            # fails before
        n, ok, _c = KE.infra_scan(FIX, "pilot.rebuild-digest")
        self.assertEqual((n, ok), (1, 0))
        self.assertEqual(_scan_rc(FIX, "pilot.rebuild-digest"), 0)

    def test_steps_that_do_not_build_are_never_judged(self):             # fails before
        for sid in ("pilot.reflink", "s2.base-suite", "gate.suite", "suite.test_verify",
                    "late.test_builds", "camp.k1e2-twopoint.write"):
            self.assertEqual(KE.infra_scan(FIX, sid), (0, 0, []))

    def test_the_probe_log_has_the_cause_line(self):                     # fails before
        c = KE._log_cause(os.path.join(
            FIX, "probe-rg-master-cassert-bd65cb3cd48a-fea428f9.log"))
        self.assertIn("No such file or directory", c)
        self.assertIn("aportes/_revkit/revlib.sh", c)

    def _stamp(self, text: str) -> tempfile.TemporaryDirectory:
        d = tempfile.TemporaryDirectory()
        os.makedirs(os.path.join(d.name, "state"))
        with open(os.path.join(d.name, "state", "k2.base.log"), "w") as f:
            f.write(text)
        return d

    def test_a_build_ok_means_no_stop(self):                             # fails before
        inf = "[03:13:03] build b73d13c32c83 x: build_infra (0s)\n" * 5
        ok = "[03:13:00] build 724edf9bde9d y: ok (41s)\n"
        for text in (ok + inf, inf + ok):
            with self._stamp(text) as d:
                self.assertEqual(_scan_rc(d, "k2.base"), 0)
        with self._stamp(inf) as d:
            self.assertEqual(_scan_rc(d, "k2.base"), 7)

    def test_two_events_do_not_stop_three_do(self):                      # fails before
        line = "[03:13:03] build b73d13c32c83 x: build_infra (0s)\n"
        with self._stamp(line * 2) as d:
            self.assertEqual(_scan_rc(d, "k2.base"), 0)
        with self._stamp(line * 3) as d:
            self.assertEqual(_scan_rc(d, "k2.base"), 7)

    def test_new_format_cause_is_taken_from_the_line(self):              # fails before
        line = ("[03:13:03] build b73d13c32c83 x: build_infra (0s) -- tree: stage cannot fail "
                "because of the sha: _: line 1: /x/revlib.sh: No such file or directory\n")
        with self._stamp(line * 3) as d:
            n, ok, causes = KE.infra_scan(d, "k2.base")
            self.assertEqual(len(causes), 1)
            self.assertIn("No such file or directory", causes[0])

    def test_summary_names_rc_7_as_infra(self):                          # fails before
        with tempfile.TemporaryDirectory() as d:
            s = os.path.join(d, "s")
            shutil.copytree(FIX, s)
            for f in os.listdir(os.path.join(s, "state")):
                if f.endswith(".log"):
                    os.rename(os.path.join(s, "state", f), os.path.join(s, "state", f))
            with open(os.path.join(s, "state", "k2.base.rc"), "w") as f:
                f.write("7\n")
            with open(os.path.join(s, "state", "k2.base.infra"), "w") as f:
                f.write("10 build_infra, 0 built ok in k2.base\n  cause: boom\n")
            p = subprocess.run([sys.executable, "-I", "-B", KIT, "summary", s],
                               capture_output=True, text=True, timeout=120)
            with open(os.path.join(s, "summary.txt")) as f:
                txt = f.read()
        self.assertRegex(txt, r"(?m)^FAIL\s+step k2\.base\s+rc 7 INFRA: only machine failures, "
                              r"nothing measured; 10 build_infra")
        self.assertNotRegex(txt, r"(?m)^PASS\s+step k2\.base")


class RevlibResolve(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with open(SH) as f:
            cls.src = f.read()
        cls.fn = _func(cls.src, "revlib_resolve")

    def _run(self, root, e1, home, **env):
        script = f"ROOT={root}\nE1_ROOT={e1}\n{self.fn}\nrevlib_resolve; echo rc=$?\n"
        e = {k: v for k, v in os.environ.items() if k not in ("PCG_REVLIB", "HOME")}
        e.update(HOME=home, **env)
        p = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60,
                           env=e)
        return p.stdout.strip().splitlines()

    def _mk(self, d, *parts):
        p = os.path.join(d, *parts, "aportes", "_revkit")
        os.makedirs(p)
        with open(os.path.join(p, "revlib.sh"), "w") as f:
            f.write("true\n")
        return os.path.join(p, "revlib.sh")

    def test_candidates_in_order(self):                                  # fails before
        with tempfile.TemporaryDirectory() as d:
            root = os.path.join(d, "lab", "e2-dev")
            e1 = os.path.join(d, "proj", "report-gate")
            os.makedirs(root)
            os.makedirs(e1)
            home = os.path.join(d, "home")
            os.makedirs(home)
            self.assertEqual(self._run(root, e1, home)[-1], "rc=1")      # nothing anywhere
            h = self._mk(d, "home", "Proyectos", "other")
            self.assertEqual(self._run(root, e1, home), [h, "rc=0"])
            p = self._mk(d, "proj")
            self.assertEqual(self._run(root, e1, home), [p, "rc=0"])
            n = self._mk(d, "lab")
            self.assertEqual(self._run(root, e1, home), [n, "rc=0"])

    def test_an_explicit_value_is_never_replaced_by_a_guess(self):       # fails before
        with tempfile.TemporaryDirectory() as d:
            root = os.path.join(d, "lab", "e2-dev")
            os.makedirs(root)
            good = self._mk(d, "lab")
            out = self._run(root, root, d, PCG_REVLIB=os.path.join(d, "gone", "revlib.sh"))
            self.assertEqual(out, [os.path.join(d, "gone", "revlib.sh"), "rc=0"])
            self.assertNotIn(good, out)

    def test_setup_env_exports_it_for_every_step(self):                  # fails before
        body = _func(self.src, "setup_env")
        self.assertRegex(body, r"PCG_REVLIB=\$\(revlib_resolve\) \|\| true\n\s+export PCG_REVLIB")

    def test_dry_run_shows_the_path_and_the_new_items(self):             # fails before
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run([SH, "dry-run", "--only", "late.*"], capture_output=True,
                               text=True, timeout=120, env=dict(os.environ, PCG_E2_RUNS=d))
        self.assertEqual(p.returncode, 0, p.stderr[-500:])
        self.assertRegex(p.stdout, r"(?m)^    PCG_REVLIB=/\S+/revlib\.sh$|^    PCG_REVLIB=$")
        for item in ("revlib (PCG_REVLIB", "build_dirs", "src_repo", "stage_tree"):
            self.assertIn(item, p.stdout)


FAKE_REVLIB = r'''
rev_arboles() { echo "$REV_ARBOLES"; }
rev_configurar() { :; }
rev_arbol() {
    local src=$1 nombre=$2 ref=$3 sha
    sha=$(git -C "$src" rev-parse --verify --quiet "$ref^{commit}") || return 1
    git clone --quiet --shared --no-checkout "$src" "$REV_ARBOLES/$nombre" &&
        git -C "$REV_ARBOLES/$nombre" checkout --quiet --detach "$sha" &&
        echo "$REV_ARBOLES/$nombre"
}
'''
BROKEN_REVLIB = FAKE_REVLIB.replace(
    'sha=$(git', 'echo "line 1: gone: No such file or directory" >&2; return 1\n    sha=$(git')


class FrontItems(unittest.TestCase):
    """build_front_items of noche-a.sh on a tiny project: a git src, a warm tree, a fake revlib."""

    @classmethod
    def setUpClass(cls):
        with open(SH) as f:
            src = f.read()
        cls.fns = "\n".join(_func(src, n) for n in ("pf", "one_line", "build_front_items"))
        cls.tmp = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _world(self):
        w = tempfile.mkdtemp(dir=self.tmp.name)
        home = os.path.join(w, "home")
        tree = os.path.join(w, "tree")
        os.makedirs(os.path.join(tree, "calib", "k1e2"))
        os.makedirs(os.path.join(tree, "calib", "k2", "claims"))

        genv = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t",
                    GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")

        def git(*a, cwd=None):
            return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True,
                                  text=True, env=genv).stdout.strip()
        src = os.path.join(home, "src")
        os.makedirs(src)
        git("init", "-q", cwd=src)
        os.makedirs(os.path.join(src, "src"))
        for n in ("configure", os.path.join("src", "x.c")):
            with open(os.path.join(src, n), "w") as f:
                f.write("x\n")
        git("add", "-A", cwd=src)
        git("commit", "-q", "-m", "one", cwd=src)
        head = git("rev-parse", "HEAD", cwd=src)
        os.makedirs(os.path.join(home, "arboles"))
        git("clone", "-q", src, os.path.join(home, "arboles", "rg-master-cassert"))
        with open(os.path.join(tree, "calib", "k1e2", "selection.json"), "w") as f:
            f.write('{"sha": "%s"}\n' % head)
        with open(os.path.join(tree, "calib", "k2", "claims", "c.json"), "w") as f:
            f.write("{}\n")
        with open(os.path.join(tree, "calib", "e2_pilots.py"), "w") as f:
            f.write('print("{\\"tree_a\\": \\"rg-master-cassert\\"}")\n')
        rl = os.path.join(w, "revlib.sh")
        with open(rl, "w") as f:
            f.write(FAKE_REVLIB)
        return dict(w=w, home=home, tree=tree, head=head, revlib=rl, src=src)

    def _run(self, wd, revlib=None, extra_sha=""):
        pf = os.path.join(wd["w"], "pfdir")
        os.makedirs(os.path.join(pf, "pf"), exist_ok=True)
        script = (f'set -euo pipefail\nPY=(python3 -I -B)\nKIT={KIT}\nROOT={wd["tree"]}\n'
                  f'E1_ROOT=/nonexistent/report-gate\nPCG_HOME={wd["home"]}\n'
                  f'PCG_REVLIB={revlib or wd["revlib"]}\nK2_V={wd["head"]}{extra_sha}\n'
                  f'K2_EXPR={wd["head"]}\nK2_JSON={wd["head"]}\nPF_FAIL=()\n{self.fns}\n'
                  f'build_front_items {pf}\n')
        p = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=120,
                           env=dict(os.environ, PCG_HOME=wd["home"]))
        items = {}
        for ln in p.stdout.splitlines():
            parts = ln.split(None, 2)
            if len(parts) >= 2:
                items[parts[1]] = (parts[0], parts[2] if len(parts) > 2 else "")
        return p, items, pf

    def test_all_four_items_pass_and_nothing_is_left(self):             # fails before
        wd = self._world()
        before = set(os.listdir(os.path.join(wd["src"], ".git")))
        p, items, pf = self._run(wd)
        self.assertEqual(p.returncode, 0, p.stderr)
        for k in ("revlib", "build_dirs", "src_repo", "stage_tree"):
            self.assertEqual(items[k][0], "PASS", (k, items.get(k), p.stderr))
        self.assertIn(wd["head"][:12], items["stage_tree"][1])
        self.assertFalse(os.path.exists(os.path.join(pf, "pf", "stage")))
        self.assertEqual(set(os.listdir(os.path.join(wd["src"], ".git"))), before)
        self.assertNotIn("worktrees", os.listdir(os.path.join(wd["src"], ".git")))
        self.assertEqual(os.listdir(os.path.join(wd["home"], "arboles")), ["rg-master-cassert"])

    def test_missing_revlib_fails_and_the_stage_is_not_tried(self):      # fails before
        wd = self._world()
        p, items, pf = self._run(wd, revlib=os.path.join(wd["w"], "gone", "revlib.sh"))
        self.assertEqual(items["revlib"][0], "FAIL")
        self.assertIn("set PCG_REVLIB", items["revlib"][1])
        self.assertEqual(items["stage_tree"], ("FAIL", "not tried: revlib or src_repo failed"))

    def test_revlib_without_the_functions_fails(self):                   # fails before
        wd = self._world()
        with open(wd["revlib"], "w") as f:
            f.write("true\n")
        p, items, _pf = self._run(wd)
        self.assertEqual(items["revlib"][0], "FAIL")
        self.assertIn("no function rev_arbol", items["revlib"][1])

    def test_src_without_a_plan_sha_fails(self):                         # fails before
        wd = self._world()
        p, items, _pf = self._run(wd, extra_sha="\nK2_V=" + "1" * 40)
        self.assertEqual(items["src_repo"][0], "FAIL")
        self.assertIn("lacks 1 of 2 plan shas", items["src_repo"][1])

    def test_src_that_is_not_a_repo_fails(self):                         # fails before
        wd = self._world()
        shutil.rmtree(os.path.join(wd["src"], ".git"))
        p, items, _pf = self._run(wd)
        self.assertEqual(items["src_repo"][0], "FAIL")
        self.assertIn("not a git repository", items["src_repo"][1])

    def test_a_rev_arbol_that_fails_is_a_stage_tree_fail_with_its_words(self):  # fails before
        wd = self._world()
        with open(wd["revlib"], "w") as f:
            f.write(BROKEN_REVLIB)
        p, items, pf = self._run(wd)
        self.assertEqual(items["revlib"][0], "PASS")
        self.assertEqual(items["stage_tree"][0], "FAIL")
        self.assertIn("gone: No such file or directory", items["stage_tree"][1])
        self.assertFalse(os.path.exists(os.path.join(pf, "pf", "stage")))

    def test_items_are_wired_into_the_preflight_before_reflink(self):    # fails before
        with open(SH) as f:
            src = f.read()
        body = _func(src, "preflight")
        self.assertLess(body.index("tree_a"), body.index("build_front_items"))
        self.assertLess(body.index("build_front_items"), body.index("pf PASS reflink"))


class Watcher(unittest.TestCase):
    """infra_watch / infra_final / run_step of noche-a.sh with a fake step command."""

    @classmethod
    def setUpClass(cls):
        with open(SH) as f:
            src = f.read()
        a = src.index("infra_latch_set() {")
        b = src.index("\nrun_slot() {")
        cls.fns = src[a:b]
        cls.src = src

    FAKE = r'''#!/bin/bash
# fake noche-a.sh: only "_step STAMP ID"
echo started >> "$FAKE_MARK/$3"
case "$FAKE_MODE" in
  infra) for i in 1 2 3 4; do
           echo "[03:13:0$i] build aa$i k2: build_infra (0s) -- tree: boom $i"; done
         sleep 100 ;;
  infra_ok) echo "[03:13:00] build aa0 k2: ok (3s)"
         for i in 1 2 3 4; do echo "[03:13:0$i] build aa$i k2: build_infra (0s)"; done; exit 0 ;;
  quick_infra) for i in 1 2 3; do
           echo "[03:13:0$i] build aa$i k2: build_infra (0s) -- tree: boom"; done
         exit 0 ;;
  *) echo fine ;;
esac
'''

    def _harness(self, d, mode, ids):
        fake = os.path.join(d, "fake.sh")
        with open(fake, "w") as f:
            f.write(self.FAKE)
        os.chmod(fake, 0o755)
        os.makedirs(os.path.join(d, "S", "state"), exist_ok=True)
        os.makedirs(os.path.join(d, "mark"), exist_ok=True)
        calls = "\n".join(f"run_step 1 {i} 120" for i in ids)
        script = (f'set -uo pipefail\nPY=(python3 -I -B)\nKIT={KIT}\nS={d}/S\nSTAMP=t\nREDO=""\n'
                  f'SELF={fake}\nsay() {{ echo "SAY $*"; }}\ngate_why() {{ :; }}\n'
                  f'ballast_log() {{ :; }}\ngmatch() {{ return 1; }}\n{self.fns}\n{calls}\n')
        env = dict(os.environ, FAKE_MODE=mode, FAKE_MARK=os.path.join(d, "mark"))
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=120,
                              env=env)

    def _rc(self, d, i):
        with open(os.path.join(d, "S", "state", i + ".rc")) as f:
            return f.read().strip()

    def test_a_step_that_only_meets_build_infra_is_stopped_early(self):  # fails before
        with tempfile.TemporaryDirectory() as d:
            t0 = time.monotonic()
            p = self._harness(d, "infra", ["k2.base"])
            self.assertLess(time.monotonic() - t0, 60, "the sleeping step was not stopped")
            self.assertEqual(self._rc(d, "k2.base"), "7", p.stdout + p.stderr)
            self.assertIn("only build_infra so far, stopping it", p.stdout)
            self.assertIn("INFRA (own rc", p.stdout + p.stderr)
            self.assertIn("cause: tree: boom 1", p.stdout + p.stderr)
            with open(os.path.join(d, "S", "state", "k2.base.infra")) as f:
                self.assertIn("boom", f.read())
            self.assertTrue(os.path.exists(os.path.join(d, "S", "state", "INFRA")))
            self.assertIn("(INFRA: only machine failures; never a PASS)", p.stdout)

    def test_a_step_that_ends_rc_0_on_build_infra_is_not_a_pass(self):   # fails before
        with tempfile.TemporaryDirectory() as d:
            p = self._harness(d, "quick_infra", ["camp.k1e2-twopoint.run"])
            self.assertEqual(self._rc(d, "camp.k1e2-twopoint.run"), "7", p.stdout + p.stderr)

    def test_later_build_steps_are_skipped_the_others_still_run(self):   # fails before
        with tempfile.TemporaryDirectory() as d:
            p = self._harness(d, "quick_infra", ["k2.base", "pilot.tree-b", "pilot.reflink"])
            self.assertEqual(self._rc(d, "k2.base"), "7")
            self.assertEqual(self._rc(d, "pilot.tree-b"), "7")
            self.assertIn("step pilot.tree-b NOT RUN", p.stdout)
            self.assertFalse(os.path.exists(os.path.join(d, "mark", "pilot.tree-b")))
            self.assertEqual(self._rc(d, "pilot.reflink"), "0")
            self.assertTrue(os.path.exists(os.path.join(d, "mark", "pilot.reflink")))

    def test_one_build_ok_keeps_the_rc(self):                            # fails before
        with tempfile.TemporaryDirectory() as d:
            p = self._harness(d, "infra_ok", ["k2.base"])
            self.assertEqual(self._rc(d, "k2.base"), "0", p.stdout + p.stderr)
            self.assertFalse(os.path.exists(os.path.join(d, "S", "state", "INFRA")))

    def test_a_clean_step_is_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            self._harness(d, "fine", ["k2.base", "suite.test_x"])
            self.assertEqual(self._rc(d, "k2.base"), "0")
            self.assertEqual(self._rc(d, "suite.test_x"), "0")

    def test_resume_clears_the_latch_and_rc_7_is_unfinished(self):       # fails before
        body = _func(self.src, "run_kit")
        self.assertIn('rm -f "$S/state/INFRA"', body)
        self.assertRegex(body, r"=~ \^\(0\|5\)\$")        # rc 7 stays in 'steps without rc 0/5'

    def test_nothing_that_is_not_a_build_step_is_scanned(self):          # fails before
        self.assertEqual(sorted(KE.INFRA_STEPS), sorted([
            "pilot.rebuild-digest", "pilot.tree-b", "pilot.inverse-bisect", "pilot.isolation",
            "camp.k1e2-twopoint.run", "s2.patched-build", "k2.base",
            "camp.k1e2-inverse.run",                       # round r19: night B
            "camp.k3e2-bisect.run", "camp.k3e2-steering.run",  # round r22: night C
            "camp.k1e2-sensitivity.run", "camp.k1e2-blame.run",
            # round r26: night D's two campaigns (missing since r25) and night E's build steps
            "camp.flipcheck.run", "camp.k3e2s-steering.run", "camp.flipcheck-blame.run",
            "k2v2.base", "r1.k1.all", "r1.k3.all", "r1.k3steer2.all", "r1.k3probe.all",
        "iso.k1e2iso.all", "r1.k1.matrix",
        "r1.k3forge.all", "r1.kcrash.all",                  # round r29a: night H
        "camp.rerun-fp-inv.run", "camp.rerun-fp-blame.run",  # round r29b: night I
        "camp.rerun-rs-inv.run", "camp.k1e2b-twopoint.run",
        "iso.k3iso.all", "iso.kcrashiso.all",               # round r29c: night J
        "camp.k3direct-trusted.run", "camp.k3direct-steering.run",
        "camp.k3direct-flipcheck.run", "camp.k3trust.run", "camp.isoinv.run",
        # round r29d: night K's
        "iso.kcrashiso-uo.all",
        # round r29e: night L's
        "patch.k1patch2.all", "patch.k3patch2.all", "forge87.run",
        # round r29g: night M's
        "camp.k1e2b-inverse.run"]))


if __name__ == "__main__":
    unittest.main()
