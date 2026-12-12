# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Tests for pg_claim_gate.grid (WP7). The rev-list test reads the real PostgreSQL origin
(PCG_PG_ORIGIN) with read-only git commands; the cache goes to a tmp PCG_HOME."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pg_claim_gate import builds, grid  # noqa: E402

ORIGIN = os.path.expanduser(os.environ.get("PCG_PG_ORIGIN", "~/Proyectos/postgresql"))
HAVE_ORIGIN = os.path.isdir(os.path.join(ORIGIN, ".git")) or os.path.isfile(
    os.path.join(ORIGIN, "HEAD"))
ROOT12, TIP12, N_K1 = "d747dc85aec5", "31f89191ff7b", 10621   # e2-status 3.4, this pass


def synth(n: int) -> grid.Grid:
    shas = tuple(hashlib.sha1(f"synthetic-grid-{i}".encode()).hexdigest() for i in range(n))
    return grid.Grid(shas[0], shas[-1], shas)


@unittest.skipUnless(HAVE_ORIGIN, "no PostgreSQL origin repository")
class RevList(unittest.TestCase):

    def test_grid_from_rev_list(self):
        with tempfile.TemporaryDirectory() as home, \
                mock.patch.dict(os.environ, {"PCG_HOME": home}):
            g = grid.load_grid(ROOT12, TIP12)
            self.assertTrue(g.root.startswith(ROOT12))
            self.assertTrue(g.tip.startswith(TIP12))
            self.assertEqual(g.n, N_K1)
            self.assertEqual(g.idx(g.tip), N_K1 - 1)
            self.assertEqual(g.at(0), g.root)
            g2, merges = grid.rev_list_grid(ROOT12, TIP12)
            self.assertEqual(merges, 0)
            self.assertEqual(g2.shas, g.shas)
            # registration: the root is the first first-parent commit with committer date
            # >= 2023-01-01 UTC (its first parent is older)
            ct = int(builds._git("log", "-1", "--format=%ct", g.root))
            ctp = int(builds._git("log", "-1", "--format=%ct", g.root + "^"))
            self.assertGreaterEqual(ct, 1672531200)
            self.assertLess(ctp, 1672531200)
            # cached with its sha256; a cache hit gives the same grid
            path = os.path.join(home, "grid", f"{ROOT12}-{TIP12}.json")
            with open(path, "rb") as f:
                raw = f.read()
            with open(path + ".sha256") as f:
                self.assertEqual(f.read().split()[0], hashlib.sha256(raw).hexdigest())
            self.assertEqual(json.loads(raw)["sha256"], g.sha256)
            self.assertEqual(grid.load_grid(ROOT12, TIP12).shas, g.shas)
            # a tampered cache (sha list edited, sha256 file not) is not used
            d = json.loads(raw)
            d["shas"][5], d["shas"][6] = d["shas"][6], d["shas"][5]
            with open(path, "w") as f:
                json.dump(d, f)
            self.assertEqual(grid.load_grid(ROOT12, TIP12).shas, g.shas)

    def test_grid_refuses_reversed_and_names(self):
        with tempfile.TemporaryDirectory() as home, \
                mock.patch.dict(os.environ, {"PCG_HOME": home}):
            with self.assertRaises(ValueError):
                grid.rev_list_grid(TIP12, ROOT12)        # root not an ancestor of tip
            for bad in ("master", "HEAD", "origin/master", ROOT12 + "~1"):
                with self.assertRaises(ValueError):
                    grid.load_grid(bad, TIP12)


class Pure(unittest.TestCase):

    def test_grid_shape_checks(self):
        g = synth(10)
        self.assertEqual(g.idx(g.at(7)), 7)
        with self.assertRaises(KeyError):
            g.idx("0" * 40)
        with self.assertRaises(IndexError):
            g.at(10)
        with self.assertRaises(ValueError):
            grid.Grid(g.root, g.tip, g.shas[1:])
        with self.assertRaises(ValueError):
            grid.Grid(g.root, g.tip, g.shas[:5] + g.shas[4:])
        self.assertEqual(g.describe(), {"root": g.root, "tip": g.tip, "n": 10,
                                        "sha256": grid.shas_sha256(g.shas)})

    def test_block_window_contains_transition(self):
        for n in (2, 3, 65, 1024, 1025, 1026, 1089, 2048, 2049, 2112, 2113, 5000):
            for t in range(1, n):
                lo, hi = grid.block_window(t, n=n)
                self.assertLessEqual(lo, t - 1, (n, t))
                self.assertGreaterEqual(hi, t, (n, t))
                self.assertEqual(lo % 1024, 0)
                self.assertLessEqual(hi, n - 1)
                self.assertLessEqual(hi - lo, 1024 + 63)

    def test_partial_last_block_merge(self):
        n = 2048 + 1 + 10                        # last = 2058: last block [2048, 2058] is 10
        self.assertEqual(grid.block_window(2049, n=n), (1024, 2058))
        self.assertEqual(grid.block_window(2058, n=n), (1024, 2058))
        self.assertEqual(grid.block_window(1025, n=n), (1024, 2058))   # previous block too
        self.assertEqual(grid.block_window(1024, n=n), (0, 1024))
        n = 2048 + 1 + 64                        # exactly 64: not merged
        self.assertEqual(grid.block_window(2049, n=n), (2048, 2112))
        self.assertEqual(grid.block_window(2048, n=n), (1024, 2048))
        self.assertEqual(grid.block_window(10, n=40), (0, 39))  # one short block: no previous

    def test_block_window_D5(self):
        g = synth(N_K1)                          # the registered K1 grid size, last = 10620
        self.assertEqual(g.block_window(1), (0, 1024))
        self.assertEqual(g.block_window(1024), (0, 1024))
        self.assertEqual(g.block_window(1025), (1024, 2048))
        self.assertEqual(g.block_window(10240), (9216, 10240))
        self.assertEqual(g.block_window(10241), (10240, 10620))   # 380 >= 64: own block
        lo, hi = g.block_window(5000)
        self.assertEqual((lo, hi), (4096, 5120))
        self.assertEqual((lo + hi) // 2 - lo, 512)                # dyadic midpoint
        # short last block merged below 64 on a K1-like grid
        self.assertEqual(grid.block_window(10241, n=10240 + 1 + 63), (9216, 10303))
        self.assertEqual(grid.block_window(10241, n=10240 + 1 + 64), (10240, 10304))
        windows = {g.block_window(t) for t in range(1, N_K1)}
        self.assertEqual(len(windows), 11)
        self.assertTrue(all(lo % 1024 == 0 for lo, _ in windows))

    def test_block_window_refuses_off_grid(self):
        for t in (0, -1, 10621, 20000):
            with self.assertRaises(ValueError):
                grid.block_window(t, n=N_K1)
        with self.assertRaises(ValueError):
            grid.block_window(True, n=N_K1)


if __name__ == "__main__":
    unittest.main()
