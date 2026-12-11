# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round r21 (e2-status.md section 39): a failure of the reused tree is not the sha's failure.

Night 20261121T051805Z (night B) lost 12 builds, 2024-11-29..2024-12-03 (grid 4731..4742), to
the warm tree, not to PostgreSQL: the tree came back across 962da900ac8, which changed
configure; revlib's stamp (prefix + flags) matched, so configure was skipped, config.status
--recheck did not write pg_config_ext.h, and make stopped. Each became a BuildError, the
negative cache recorded all 12, and one case ended BUDGET on 12 skips. Round r18c was the same
kind of failure (make's .deps race) with another signature. The rule here covers both:

  Drift      _configure_drift: a configured tree whose recorded configure is absent or not
             HEAD's is reconfigured and cleaned (real git; the real configure blobs of
             2f696453d2b3 and 962da900ac8 differ)
  Tags       _build tags a BuildError with clean (this attempt linked no earlier object) and
             tree_dir
  Retry      _ensure_miss confirms a warm-tree BuildError once from a clean configure and
             `make clean`; only a clean failure reaches the negative cache, and at most one
             retry runs
  NegCache   _neg_store records only clean failures, with clean: true; _neg_lookup answers only
             such records: the real night B record of 2f696453d2b3 (tests/fixtures/r21) is no
             longer served

Tests marked "fails before" fail on freeze-e2y."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from pg_claim_gate import builds  # noqa: E402

FIX = os.path.join(ROOT, "tests", "fixtures", "r21")
TREE = "rg-master-cassert"


def _scratch(tc: unittest.TestCase) -> str:
    d = tempfile.mkdtemp(prefix="pcg-r21-")
    tc.addCleanup(shutil.rmtree, d, True)
    return d


def _git(repo: str, *args: str) -> str:
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@t", GIT_CONFIG_NOSYSTEM="1", HOME=repo)
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True,
                          env=env, text=True).stdout.strip()


def _err(stage="build", clean=None, tree_dir=""):
    e = builds.BuildError(stage, "tail", "", "a" * 40)
    e.clean, e.tree_dir = clean, tree_dir
    return e


class Drift(unittest.TestCase):
    def setUp(self):
        self.d = _scratch(self)
        self.tree = os.path.join(self.d, TREE)
        os.makedirs(self.tree)
        _git(self.tree, "init", "-q")
        for text in ("v1\n", "v2\n"):
            with open(os.path.join(self.tree, "configure"), "w") as f:
                f.write(text)
            _git(self.tree, "add", "configure")
            _git(self.tree, "commit", "-q", "-m", text.strip())
        self.b1 = _git(self.tree, "rev-parse", "HEAD~1:configure")
        self.b2 = _git(self.tree, "rev-parse", "HEAD:configure")

    def test_unconfigured_tree_has_no_drift(self):                              # fails before
        self.assertEqual(builds._configure_drift(self.tree), (self.b2, ""))

    def test_configured_without_record_is_stale(self):                         # fails before
        open(os.path.join(self.tree, "config.status"), "w").close()
        blob, why = builds._configure_drift(self.tree)
        self.assertEqual(blob, self.b2)
        self.assertIn("no record", why)

    def test_recorded_configure_and_a_change(self):                           # fails before
        open(os.path.join(self.tree, "config.status"), "w").close()
        builds._configure_record(self.tree, self.b2)
        self.assertEqual(builds._configure_drift(self.tree), (self.b2, ""))
        self.assertFalse(os.path.exists(os.path.join(self.tree, ".pcg-configure-blob")))
        _git(self.tree, "checkout", "-q", "HEAD~1")
        blob, why = builds._configure_drift(self.tree)
        self.assertEqual(blob, self.b1)
        self.assertEqual(why, f"configure {self.b2[:12]} -> {self.b1[:12]}")

    def test_the_real_crossing_changes_configure(self):
        origin = os.environ.get("PCG_PG_ORIGIN") or os.path.expanduser("~/Proyectos/postgresql")
        try:
            before = _git(origin, "rev-parse", "2f696453d2b39fea800d5f7d8e5d3e1a2266de24:configure")
            after = _git(origin, "rev-parse", "962da900ac8:configure")
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("the PostgreSQL origin is not readable here")
        self.assertNotEqual(before, after)
        with open(os.path.join(FIX, "log-2f696453d2b3-excerpt.txt")) as f:
            log = f.read()
        self.assertIn("misma huella, no se repite", log)        # configure was skipped
        self.assertIn("pg_config_ext.h: No such file or directory", log)


class Tags(unittest.TestCase):
    def test_build_error_carries_clean_and_tree(self):                         # fails before
        def once(*a, st, **k):
            st["tree"], st["clean"] = "/t/rg", False
            raise builds.BuildError("build", "x", "", "a" * 40)
        with mock.patch.object(builds, "_build_once", side_effect=once):
            with self.assertRaises(builds.BuildError) as cm:
                builds._build(*([None] * 16))
        self.assertIs(cm.exception.clean, False)
        self.assertEqual(cm.exception.tree_dir, "/t/rg")
        self.assertIsNone(builds.BuildError("build", "x").clean)


class Retry(unittest.TestCase):
    def setUp(self):
        self.home = _scratch(self)
        for d in ("locks", "logs", "inst", "arboles"):
            os.makedirs(os.path.join(self.home, d))
        self.tree = os.path.join(self.home, "arboles", TREE)
        os.makedirs(self.tree)
        open(os.path.join(self.tree, ".rev-configure"), "w").close()
        patches = [mock.patch.dict(os.environ, {"PCG_HOME": self.home}),
                   mock.patch.object(builds, "_env", return_value={}),
                   mock.patch.object(builds, "_ensure_state"),
                   mock.patch.object(builds, "lane_of", return_value="master"),
                   mock.patch.object(builds, "_tree_for", return_value=TREE),
                   mock.patch.object(builds, "_ccache_stats", return_value={})]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.sha = "a" * 40
        self.digest = "fea428f9" + "0" * 56
        self.key = builds.install_key(self.sha, self.digest)

    def run_miss(self, effects):
        calls = []

        def fake(*a, **k):
            calls.append(1)
            e = effects[len(calls) - 1]
            if isinstance(e, Exception):
                raise e
            return e
        with mock.patch.object(builds, "_build", side_effect=fake):
            try:
                out = builds._ensure_miss(self.sha, "cassert", [], "r", self.digest, self.key,
                                          os.path.join(self.home, "inst", self.key), [], True,
                                          None, 0.0, tc8="cec058c2")
            except builds.BuildError as e:
                out = e
        return out, len(calls)

    def neg(self):
        return os.path.join(self.home, "logs", "neg", f"{self.key}-cec058c2.json")

    def log(self):
        with open(os.path.join(self.home, "logs", self.key + ".log")) as f:
            return f.read()

    def test_warm_failure_then_clean_success(self):                            # fails before
        out, n = self.run_miss([_err(clean=False, tree_dir=self.tree), "INSTALL"])
        self.assertEqual((out, n), ("INSTALL", 2))
        self.assertFalse(os.path.exists(os.path.join(self.tree, ".rev-configure")))
        self.assertIn("failed in a warm tree: retry once from a clean configure", self.log())
        self.assertFalse(os.path.exists(self.neg()))

    def test_warm_then_clean_failure_is_recorded(self):                        # fails before
        out, n = self.run_miss([_err(clean=False, tree_dir=self.tree),
                                _err(clean=True, tree_dir=self.tree)])
        self.assertIsInstance(out, builds.BuildError)
        self.assertEqual(n, 2)
        with open(self.neg()) as f:
            self.assertIs(json.load(f)["clean"], True)

    def test_a_clean_failure_runs_once(self):
        out, n = self.run_miss([_err(clean=True, tree_dir=self.tree)])
        self.assertIsInstance(out, builds.BuildError)
        self.assertEqual(n, 1)
        self.assertTrue(os.path.exists(self.neg()))

    def test_at_most_one_retry_and_no_warm_record(self):                       # fails before
        out, n = self.run_miss([_err(clean=False, tree_dir=self.tree),
                                _err(clean=False, tree_dir=self.tree)])
        self.assertIsInstance(out, builds.BuildError)
        self.assertEqual(n, 2)
        self.assertFalse(os.path.exists(self.neg()))


class NegCache(unittest.TestCase):
    def setUp(self):
        self.home = _scratch(self)
        os.makedirs(os.path.join(self.home, "logs", "neg"))
        p = mock.patch.dict(os.environ, {"PCG_HOME": self.home})
        p.start()
        self.addCleanup(p.stop)
        with open(os.path.join(FIX, "neg-2f696453d2b3.json")) as f:
            self.rec = json.load(f)

    def write(self, rec):
        path = builds.neg_path(rec["sha"], rec["flags_digest"], rec["toolchain"])
        with open(path, "w") as f:
            json.dump(rec, f)

    def lookup(self):
        r = self.rec
        return builds._neg_lookup(r["sha"], r["flags_digest"], r["toolchain"], r["contrib"],
                                  r["regress_assets"])

    def test_the_real_night_b_record_is_not_served(self):                      # fails before
        self.write(self.rec)
        self.assertIsNone(self.lookup())

    def test_a_clean_record_is_served(self):
        self.write(dict(self.rec, clean=True))
        self.assertEqual(self.lookup()["sha"], self.rec["sha"])

    def test_only_clean_failures_are_stored(self):                             # fails before
        log = os.path.join(self.home, "logs", "x.log")
        with open(log, "w") as f:
            f.write("@@stage make\n")
        r = self.rec
        for clean, stored in ((False, False), (None, False), (True, True)):
            e = _err(clean=clean)
            builds._neg_store(e, r["sha"], r["flags_digest"], r["key"], r["toolchain"],
                              r["contrib"], True, log)
            p = builds.neg_path(r["sha"], r["flags_digest"], r["toolchain"])
            self.assertEqual(os.path.exists(p), stored, clean)
        with open(p) as f:
            self.assertIs(json.load(f)["clean"], True)


if __name__ == "__main__":
    unittest.main()
