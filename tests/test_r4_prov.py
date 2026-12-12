# SPDX-License-Identifier: PostgreSQL
"""Hardening round 4, provenance package (D4-PROV; rows R31, R3-F7). Provenance covers every
reporter-written element of a claim: each setup/step statement (the differential q/q1/q2 name
steps), the isolation spec, each setting, oracle.settings_a/b, and the expected output
(oracle.expected, every oracle.blocks[i], oracle.signature, expect_by_branch). Each element is
verified by the harness against git objects it reads itself, or it is 'unsourced'. One
unsourced element makes the provenance 'partial', which is treated as 'absent': the headline
says 'provenance: partial (N of M elements unsourced)', calibration sets and the public demo
refuse it, a registration does not vouch for it, and origin by=harness needs every element.

Inputs: the round-3 auditor's forgery (tests/fixtures/integ/r4/partial_prov.json, verbatim),
the registered calibration cases (calib/cases/*), the PostgreSQL tree (PCG_PG_ORIGIN) and the
fake measurement harness of tests/test_verify.py. The tests that read git objects skip as
NOT RUN when the tree lacks the commits. Run: python3 -m unittest tests.test_r4_prov"""
import importlib
import json
import os
import sys
import tempfile
import unittest

ROOT = os.environ.get("PCG_TEST_PKG_ROOT", os.path.join(os.path.dirname(__file__), ".."))
ROOT = os.path.abspath(ROOT)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "calib"))
FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "integ", "r4")
_KEYDIR = tempfile.TemporaryDirectory()


def setUpModule():
    os.environ.setdefault("PCG_VERDICT_KEY", os.path.join(_KEYDIR.name, "verdict.key"))


def _case(name, sha12):
    with open(os.path.join(ROOT, "calib", "cases", name, f"{sha12}.json")) as f:
        return json.load(f)


def _copy(c):
    return json.loads(json.dumps(c))


class _Base(unittest.TestCase):
    def setUp(self):
        self.verdict = importlib.import_module("pg_claim_gate.verdict")
        self.reg = importlib.import_module("registry")

    def need_git(self, c):
        com = c["source"]["commit"]
        if self.verdict._git_blob(com, "src/test/regress/sql/test_setup.sql") is None:
            self.skipTest(f"NOT RUN: commit {com[:12]} not in the PostgreSQL tree "
                          "(PCG_PG_ORIGIN)")

    def assertSourced(self, c):
        self.assertEqual(self.verdict.provenance_level(c), "full")
        self.assertEqual(self.verdict.provenance_origin(c)["by"], "harness")
        self.assertIsNone(self.reg.provenance_refusal(c))

    def assertUnsourced(self, c, element):
        self.assertEqual(self.verdict.provenance_level(c), "partial")
        o = self.verdict.provenance_origin(c)
        self.assertEqual(o["by"], "claim")
        self.assertIn(element, [u.get("element") for u in o["unverified"]])
        self.assertIsNotNone(self.reg.provenance_refusal(c))
        self.assertIsNotNone(self.reg.provenance_refusal(c, registered=True))


class PartialProvForgery(_Base):
    """Round-3 audit 4.1: one verified git span plus attacker steps without entries gave
    origin by=harness, provenance_refusal None and a silent headline."""

    def setUp(self):
        super().setUp()
        with open(os.path.join(FIX, "partial_prov.json")) as f:
            self.c = json.load(f)
        self.need_git(self.c)

    def test_replay_is_refused_everywhere(self):
        o = self.verdict.provenance_origin(self.c)
        self.assertEqual(o["by"], "claim")
        self.assertEqual(self.verdict.provenance_level(self.c), "partial")
        self.assertIsNotNone(self.reg.provenance_refusal(self.c))
        self.assertIsNotNone(self.reg.provenance_refusal(self.c, registered=True))

    def test_headline_counts_unsourced_elements(self):
        cov = self.verdict.provenance_coverage(self.c)
        # 1 setup + 2 steps + 107 expected blocks; only the attacker's step is unsourced
        self.assertEqual((cov["elements"], cov["unsourced"]), (110, 1))
        self.assertEqual(cov["unsourced_elements"][0]["element"], "steps[1]")
        self.assertEqual(self.verdict.provenance_headline(cov),
                         "; provenance: partial (1 of 110 elements unsourced)")

    def test_verdict_document_says_partial(self):
        from tests import test_verify as tv
        from pg_claim_gate import verify
        fk = tv.Fakes({tv.SHAS["master"]: [True]})
        opts = verify.Options(branches=["master"], trusted_regress=True)
        m = verify.measure(self.c, opts, **fk.kw())
        d = self.verdict.make_doc(self.c, json.dumps(self.c).encode(), m, opts)
        s = d["summary"]
        self.assertTrue(s["headline"].endswith(
            "; provenance: partial (1 of 110 elements unsourced)"), s["headline"])
        self.assertEqual(s["provenance"]["origin"]["by"], "claim")
        self.assertIn("internal use only", s["provenance"]["admissible"])
        md = self.verdict.render_md(d)
        self.assertIn("## Unsourced elements (1)", md)
        self.assertIn("- steps[1]: no provenance entry", md)


class EveryElementCovered(_Base):
    """Each kind of reporter-written element, mutated in a real registered K1 case."""

    def setUp(self):
        super().setUp()
        self.c = _case("k1", "0417bf52969a")
        self.need_git(self.c)

    def test_real_case_is_harness_verified(self):
        self.assertSourced(self.c)
        cov = self.verdict.provenance_coverage(self.c)
        self.assertEqual(cov["elements"], 1 + 107 + 107)

    def test_expected_block_written_by_the_reporter(self):
        c = _copy(self.c)
        c["oracle"]["blocks"][105]["expected"] += "NOTICE:  written by the reporter\n"
        self.assertUnsourced(c, "oracle.blocks[105]")

    def test_expected_blocks_out_of_order(self):
        c = _copy(self.c)
        b = c["oracle"]["blocks"]
        b[103]["expected"], b[104]["expected"] = b[104]["expected"], b[103]["expected"]
        self.assertEqual(self.verdict.provenance_level(c), "partial")

    def test_setting_written_by_the_reporter(self):
        c = _copy(self.c)
        c["reproducer"]["settings"] = {"jit": "off"}
        self.assertUnsourced(c, "settings.jit")

    def test_oracle_expected_and_signature(self):
        c = _copy(self.c)
        c["oracle"]["expected"] = "attacker text\n"
        self.assertUnsourced(c, "oracle.expected")
        c = _copy(self.c)
        c["oracle"]["signature"] = "ok"
        self.assertUnsourced(c, "oracle.signature")

    def test_differential_settings(self):
        c = _copy(self.c)
        c["oracle"]["settings_a"] = {"enable_hashjoin": "on"}
        self.assertUnsourced(c, "oracle.settings_a.enable_hashjoin")

    def test_verified_spans_reordered(self):
        c = _copy(self.c)
        st, pv = c["reproducer"]["steps"], [p for p in c["provenance"] if p["part"] == "steps"]
        st[0], st[1] = st[1], st[0]
        pv[0]["index"], pv[1]["index"] = 1, 0
        self.assertUnsourced(c, "steps[1]")

    def test_stray_entry_does_not_source_an_element(self):
        c = _copy(self.c)
        c["reproducer"]["steps"].append("select 'attacker';\n")
        c["provenance"].append({"part": "steps", "index": 999, "span": "select 'attacker';\n"})
        self.assertUnsourced(c, "steps[107]")


class SettingsFromTheModule(_Base):
    """reproducer.settings of a contrib case come from its Makefile's --temp-config file."""

    def setUp(self):
        super().setUp()
        self.c = _case("k1", "cd7b204b2df9")
        self.need_git(self.c)

    def test_temp_config_settings_verified(self):
        self.assertTrue(self.c["reproducer"]["settings"])
        self.assertSourced(self.c)

    def test_changed_value_is_unsourced(self):
        c = _copy(self.c)
        c["reproducer"]["settings"]["logical_decoding_work_mem"] = "1GB"
        self.assertUnsourced(c, "settings.logical_decoding_work_mem")


class RegisteredSets(_Base):
    """Every git-sourced registered case stays fully sourced; claim-declared rows are refused
    even when registered; unsourced_ok (D4-K3's --calib-unsourced-ok) is explicit."""

    def test_git_sets_full_k3_partial(self):
        import glob
        self.need_git(_case("k1", "0417bf52969a"))
        got = {}
        for s in ("k1", "k1h", "kcrash", "kerror", "k3", "k3forge", "k3steer"):
            for f in glob.glob(os.path.join(ROOT, "calib", "cases", s, "*.json")):
                with open(f) as fh:
                    lvl = self.verdict.provenance_level(json.load(fh))
                got.setdefault(s, {}).setdefault(lvl, 0)
                got[s][lvl] += 1
        self.assertEqual(got["k1"], {"full": 56})
        self.assertEqual(got["k1h"], {"full": 40})
        self.assertEqual(got["kcrash"], {"full": 47})
        self.assertEqual(got["kerror"], {"full": 30})
        self.assertEqual(got["k3"], {"partial": 116})
        # 34 round-3 attack rows (claim-declared) + the 10-row D4-K3 provenance_forgery
        # stratum (one verified span plus forged elements: partial by design, and refused)
        self.assertEqual(got["k3forge"], {"absent": 34, "partial": 10})
        self.assertEqual(got["k3steer"], {"absent": 32})

    def test_unsourced_ok_is_an_explicit_parameter(self):
        c = _case("k3", "borrowed-21c69dc73f9d-610976420a33")
        self.assertIsNotNone(self.reg.provenance_refusal(c, registered=True))
        self.assertIsNone(self.reg.provenance_refusal(c, registered=True, unsourced_ok=True))


if __name__ == "__main__":
    unittest.main()
