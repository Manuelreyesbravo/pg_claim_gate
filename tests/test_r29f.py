# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round r29f: the two harness defects night L showed (hard/r29f/progreso-r29f.md).

S1: the patched build puts the spi modules (autoinc, refint) into lib/pcg-regress beside
regress.so, as the base install's regress dir has them; an untrusted install of the earlier
layout is never reused. Night L: every base whose triggers.sql loads them from PG_LIBDIR (6 of
77 core-regress rows) failed `triggers` on the patched side only.
C1: a patch that changes client code (src/bin, src/interfaces, src/fe_utils) is NOT RUN on its
tests (client_changed_by_patch) and INCONCLUSIVE(tests_not_run), whatever the base client's
reproducer says (Manu 10-12). The item files and reproducer verdicts are night L's
k1patch2-2e1d4fdb10e6 (psql describe.c), captured from its verdict.json.
R1: patch_run compares a rerun on the judged facts, not on execution facts."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from pg_claim_gate import buildbox as B
from pg_claim_gate import patches as P
from pg_claim_gate import verify as V
from tests import test_r29e as T
from tests.test_buildbox import _base

# night L, runs/r29e/k1patch2/k1patch2-2e1d4fdb10e6/verdict.json (patches.items[0])
PSQL_FILES = {"touched": ["doc/src/sgml/logical-replication.sgml", "src/bin/psql/describe.c",
                          "src/test/regress/expected/alter_table.out",
                          "src/test/regress/expected/publication.out",
                          "src/test/regress/sql/publication.sql"],
              "added": [], "deleted": [], "renamed": []}
PSQL_REPRO = {"base_verdict": "REPRODUCED", "patched_verdict": "REPRODUCED", "client": "base"}
PSQL_NEW_FAILURES = ["alter_table", "publication"]


class S1SpiInRegressLib(unittest.TestCase):

    def _spec(self, with_spi: bool) -> dict:
        root = tempfile.mkdtemp(prefix="pcg-s1-")
        self.addCleanup(shutil.rmtree, root, True)
        ptree = os.path.join(root, "ptree")
        os.makedirs(os.path.join(ptree, "contrib", "spi") if with_spi else ptree)
        if with_spi:            # round r30a: a module is installed only if its source is there
            for m in B.SPI_REGRESS:
                open(os.path.join(ptree, "contrib", "spi", f"{m}.c"), "w").close()
        base = _base()
        with mock.patch.dict(os.environ, {"PCG_HOME": root}):
            tmp = P.untrusted_dir("p" + "a" * 11) + ".tmp"
            return B.build_spec(base, ptree, tmp, base.flags, scratch=os.path.join(root, "s"))

    def test_spi_modules_are_built_and_installed_beside_regress_so(self):
        spec = self._spec(True)
        steps = [" ".join(s) for s in spec["steps"]]
        self.assertTrue(any(s.startswith("make -j8 -C ") and s.split()[3].endswith(
            "/contrib/spi") for s in steps), steps)
        for m in ("autoinc", "refint"):
            want = os.path.join(spec["prefix"], B.REGRESS_LIB, f"{m}.so")
            self.assertTrue(any(s.startswith("install -D -m 755 ") and s.endswith(want)
                                for s in steps), (m, steps))
        i_regress = next(i for i, s in enumerate(steps) if s.endswith("regress.so") and
                         s.startswith("install"))
        i_spi = next(i for i, s in enumerate(steps) if "/contrib/spi" in s)
        self.assertGreater(i_spi, i_regress)

    def test_tree_without_contrib_spi_has_no_spi_step(self):
        steps = [" ".join(s) for s in self._spec(False)["steps"]]
        self.assertFalse(any("contrib/spi" in s for s in steps), steps)


class S1Reuse(unittest.TestCase):
    """The earlier layout (no regress_layout in the recorded build section) is rebuilt."""
    setUp = T.W3PatchedBuild.setUp
    snap = T.W3PatchedBuild.snap
    run_ok = T.W3PatchedBuild.run_ok
    _pb = T.W3PatchedBuild._pb

    def test_section_records_the_layout_and_same_layout_is_reused(self):
        out = self._pb()
        self.assertEqual(out["install"].meta["build_section"]["regress_layout"],
                         B.REGRESS_LAYOUT)
        self.assertTrue(self._pb()["reused"])
        self.assertEqual(self.runs, 1)

    def test_install_of_the_earlier_layout_is_rebuilt(self):
        self._pb()
        d = P.untrusted_dir(self.key)
        mp = os.path.join(d, ".pcg-install.json")
        with open(mp) as f:
            meta = json.load(f)
        del meta["build_section"]["regress_layout"]          # as night L's installs
        with open(mp, "w") as f:
            json.dump(meta, f)
        out = self._pb()
        self.assertFalse(out["reused"])
        self.assertEqual(self.runs, 2)
        self.assertEqual(P.load_untrusted(self.key).meta["build_section"]["regress_layout"],
                         B.REGRESS_LAYOUT)


class C1ClientChanged(unittest.TestCase):

    def item(self, files, repro, tests):
        return {"apply": {"ok": True}, "build": {"class": "ok", "base_built": True},
                "trust": "upstream", "files": files, "reproducer": dict(repro), "tests": tests}

    def test_client_paths(self):
        self.assertEqual(P.client_paths(PSQL_FILES), ["src/bin/psql/describe.c"])
        self.assertEqual(P.client_paths({"touched": ["src/backend/x.c"], "added": [],
                                         "deleted": [], "renamed": []}), [])
        for k, v in (("added", ["src/interfaces/libpq/x.c"]),
                     ("deleted", ["src/fe_utils/y.c"]),
                     ("renamed", [["src/bin/a.c", "src/backend/a.c"]])):
            f = {"touched": [], "added": [], "deleted": [], "renamed": []}
            f[k] = v
            self.assertEqual(len(P.client_paths(f)), 1, f)
        self.assertEqual(P.client_paths(None), [])
        self.assertEqual(P.client_paths({"touched": ["src/binary.c"]}), [])

    def test_night_l_psql_row_is_tests_not_run_not_does_not_fix(self):
        nr = V.suites_not_run({"selection": [{"dir": "src/test/regress", "kind": "regress"}]},
                              P.CLIENT_NOT_RUN)
        self.assertEqual(nr["not_run"][0]["why"], "client_changed_by_patch")
        self.assertEqual(P.patch_verdict(self.item(PSQL_FILES, PSQL_REPRO, nr)),
                         "INCONCLUSIVE(tests_not_run)")
        # without the rule the same facts were DOES_NOT_FIX (and BREAKS with the tests run)
        server = dict(PSQL_FILES, touched=["src/backend/x.c"])
        self.assertEqual(P.patch_verdict(self.item(server, PSQL_REPRO, nr)), "DOES_NOT_FIX")

    def test_earlier_rows_still_win(self):
        nr = V.suites_not_run({"selection": []}, P.CLIENT_NOT_RUN)
        it = self.item(PSQL_FILES, PSQL_REPRO, nr)
        self.assertEqual(P.patch_verdict(dict(it, apply={"ok": False})), "DOES_NOT_APPLY")
        self.assertEqual(P.patch_verdict(dict(it, build={"class": "build_failed",
                                                         "base_built": True})),
                         "DOES_NOT_BUILD")
        self.assertEqual(P.patch_verdict(dict(it, reproducer=dict(
            PSQL_REPRO, base_verdict="NOT_REPRODUCED"))), "UNTESTED(base_not_reproduced)")

    def test_never_fixes(self):
        nr = V.suites_not_run({"selection": []}, P.CLIENT_NOT_RUN)
        it = self.item(PSQL_FILES, dict(PSQL_REPRO, patched_verdict="NOT_REPRODUCED"), nr)
        self.assertEqual(P.patch_verdict(it), "INCONCLUSIVE(tests_not_run)")

    def test_patched_item_runs_no_suite_for_a_client_change(self):
        it = {"id": "p0", "base_sha": "a" * 40, "files": PSQL_FILES,
              "reproducer": {"base_verdict": "REPRODUCED"},
              "tests": {"selection": [{"dir": "src/test/regress", "kind": "regress"}],
                        "coverage": "full"}}
        inst = mock.Mock()
        inst.meta = {"trust": "untrusted"}
        out = {"build": {"class": "ok", "ok": True}, "log": b"", "install": inst,
               "base_install": mock.Mock()}
        m = mock.Mock()
        m.builds = []
        with mock.patch.object(V, "l3_build_record", return_value={"class": "ok"}), \
                mock.patch.object(V, "_measure_patched",
                                  return_value={"verdict": "REPRODUCED", "reps": []}), \
                mock.patch("pg_claim_gate.suiterun.run_item_suites",
                           side_effect=AssertionError("a suite ran")):
            V._patched_item({}, mock.Mock(), it, out, m, None)
        self.assertEqual(it["tests"]["not_run"], [{"dir": "src/test/regress",
                                                   "kind": "regress",
                                                   "why": "client_changed_by_patch"}])
        self.assertEqual(it["tests"]["new_failures"], [])


class R1RerunJudged(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sys.path.insert(0, os.path.join(here, "calib"))
        import patch_run
        cls.PR = patch_run

    def _it(self, **kw):
        it = {"status": "FIXES", "fixes_reproducer": True,
              "reproducer": {"base_verdict": "REPRODUCED", "patched_verdict": "NOT_REPRODUCED"},
              "build": {"log_sha256": "a" * 64},
              "tests": {"new_failures": [], "passed": ["x"], "not_run": [],
                        "runs": [{"baseline_cached": False,
                                  "status": [["base", "ok", ""], ["patched", "ok", ""]]}]}}
        it.update(kw)
        return it

    def test_execution_facts_do_not_count(self):
        a = self._it()
        b = self._it(build={"log_sha256": "b" * 64})
        b["tests"]["runs"] = [{"baseline_cached": True, "status": [["patched", "ok", ""]]}]
        self.assertEqual(self.PR.judged(a), self.PR.judged(b))

    def test_judged_facts_count(self):
        a = self._it()
        for b in (self._it(status="DOES_NOT_FIX"),
                  self._it(tests=dict(self._it()["tests"], new_failures=["t"])),
                  self._it(reproducer={"base_verdict": "REPRODUCED",
                                       "patched_verdict": "REPRODUCED"})):
            self.assertNotEqual(self.PR.judged(a), self.PR.judged(b))
        self.assertIsNone(self.PR.judged(None))

    def test_client_not_run_is_structural(self):
        self.assertIn("client_changed_by_patch", self.PR.STRUCTURAL_NOT_RUN)


FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def _fx(name):
    with open(os.path.join(FIX, "r29f", name)) as f:
        return json.load(f)


class P1HarnessParity(unittest.TestCase):
    """The night smoke's parity row, on night L's own items (fixtures/r29f, captured)."""

    @classmethod
    def setUpClass(cls):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sys.path.insert(0, os.path.join(here, "calib"))
        sys.path.insert(0, os.path.join(here, "hard-run-e2"))
        import e2_pilots
        import kit_e2
        cls.EP, cls.KE = e2_pilots, kit_e2
        with open(os.path.join(FIX, "r29e", "pilot-k1patch2-5069fef1cfae.verdict.json")) as f:
            cls.k1 = json.load(f)["claimed_vs_measured"]["patches"]["items"][0]

    def test_night_l_noop_fails_parity_a_sound_noop_passes(self):
        bad = _fx("nightl-k3patch2-noop-9f12da78d953.item.json")
        good = _fx("nightl-k3patch2-noop-5069fef1cfae.item.json")
        self.assertEqual(self.EP.PATCH_PARITY[1], "k3patch2-noop-9f12da78d953")
        self.assertIn("triggers", self.EP.parity_reasons(bad)[0])
        self.assertEqual(self.EP.parity_reasons(good), [])
        # the machinery check alone passed night L's broken harness
        self.assertEqual(self.EP.patch_verdict(0, bad), ("PASSED", []))

    def _cmd(self, parity_item):
        out = tempfile.mkdtemp(prefix="pcg-p1-")
        self.addCleanup(shutil.rmtree, out, True)
        rows = iter([(0, self.k1, ["k1"]), (0, parity_item, ["par"])])
        with mock.patch.object(self.EP, "_patch_row", side_effect=lambda *a: next(rows)):
            rc = self.EP.cmd_patch(mock.Mock(out=out, timeout=3600))
        with open(os.path.join(out, "pilot.json")) as f:
            return rc, json.load(f)

    def test_pilot_fails_on_night_l_noop(self):
        rc, doc = self._cmd(_fx("nightl-k3patch2-noop-9f12da78d953.item.json"))
        self.assertEqual((rc, doc["status"]), (self.EP.RC_INFRA, "FAILED"))
        self.assertEqual(doc["parity"]["new_failures"], ["triggers"])
        self.assertFalse(self.KE._smoke_row("patch-k1patch2", doc, rc)[0])

    def test_pilot_passes_on_a_sound_noop_and_the_smoke_row_says_so(self):
        rc, doc = self._cmd(_fx("nightl-k3patch2-noop-5069fef1cfae.item.json"))
        self.assertEqual((rc, doc["status"]), (self.EP.RC_OK, "PASSED"), doc.get("reasons"))
        ok, text, _ = self.KE._smoke_row("patch-k1patch2", doc, rc)
        self.assertTrue(ok, text)
        self.assertIn("noop parity k3patch2-noop-9f12da78d953", text)

    def test_smoke_row_without_parity_fails(self):
        doc = {"status": "PASSED", "reasons": [], "build_class": "ok", "client": "base",
               "suites_ran": 2, "wall_s": 1.0}
        self.assertFalse(self.KE._smoke_row("patch-k1patch2", doc, 0)[0])

    def test_night_l_psql_item_is_the_client_rule_case(self):
        it = _fx("nightl-k1patch2-2e1d4fdb10e6.item.json")
        self.assertEqual(it["files"], PSQL_FILES)
        self.assertEqual(it["tests"]["new_failures"], PSQL_NEW_FAILURES)
        self.assertEqual({k: it["reproducer"].get(k) for k in PSQL_REPRO}, PSQL_REPRO)
        nr = V.suites_not_run(it["tests"], P.CLIENT_NOT_RUN)
        self.assertEqual(P.patch_verdict(dict(it, tests=nr)), "INCONCLUSIVE(tests_not_run)")
        self.assertEqual(P.patch_verdict(it), "BREAKS(tests)")      # night L, tests run


if __name__ == "__main__":
    unittest.main()
