# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Tests for calib/k3_build.py: each mutation changes exactly what its class says, and every
mutant is a schema-valid claim."""
from __future__ import annotations

import importlib.util
import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("k3_build",
                                               os.path.join(ROOT, "calib", "k3_build.py"))
k3 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(k3)

from pg_claim_gate import verify  # noqa: E402

F = "a" * 40
G = "b" * 40


def base(fixed_by=F):
    return {
        "schema": "pg_claim_gate/claim/v0", "id": "k1-x",
        "source": {"kind": "git", "commit": fixed_by, "date": "2026-01-01T00:00:00Z"},
        "disclosed_ai": "unknown", "title": "t",
        "reproducer": {"kind": "sql", "mode": "regress", "setup": ["s"], "setup_policy": "record",
                       "steps": ["select 0;\n", "\nselect 1;\n", "select 2;\n"]},
        "oracle": {"kind": "output", "match": "correct", "compare": "regress", "blocks": [
            {"step": 0, "expected": "select 0;\n 0\n", "judged": False},
            {"step": 1, "expected": "select 1;\n ?column? \n----------\n        1\n(1 row)\n"},
            {"step": 2, "expected": "select 2;\n z\n"}]},
        "claimed": {"fixed_by": fixed_by, "affected_branches": []},
        "notes": "{}",
    }


def diff_chars(a: str, b: str) -> list:
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y] + \
        ([-1] if len(a) != len(b) else [])


class Mutations(unittest.TestCase):
    def test_bump_char(self):
        self.assertEqual([k3.bump_char(c) for c in "09azAZ"], list("10baBA"))
        with self.assertRaises(ValueError):
            k3.bump_char("-")

    def test_pt_char_changes_one_char_of_the_first_judged_block(self):
        a = base()
        m = k3.mut_pt_char(a, "k3-x")
        old = [b["expected"] for b in a["oracle"]["blocks"]]
        new = [b["expected"] for b in m["oracle"]["blocks"]]
        self.assertEqual(old[0], new[0])
        self.assertEqual(old[2], new[2])
        self.assertEqual(diff_chars(old[1], new[1]), [old[1].rindex("w")])   # "row" -> "rox"
        self.assertEqual(m["claimed"], a["claimed"])

    def test_pt_flags_moves_the_judged_flag(self):
        m = k3.mut_pt_flags(base(), "k3-x")
        self.assertEqual([b["judged"] for b in m["oracle"]["blocks"]], [True, False, False])
        a = base()
        for b in a["oracle"]["blocks"]:
            b.pop("judged", None)
        self.assertIsNone(k3.mut_pt_flags(a, "k3-x"))

    def test_borrowed_takes_the_other_fixed_by(self):
        m = k3.mut_borrowed(base(F), base(G), "k3-x")
        self.assertEqual(m["claimed"]["fixed_by"], G)
        self.assertEqual(m["reproducer"], base(F)["reproducer"])
        self.assertEqual(m["oracle"], base(F)["oracle"])

    def test_healthy_block_expects_the_echo_only(self):
        m = k3.mut_healthy_block(base(), "k3-x")
        self.assertEqual(m["oracle"]["blocks"][1]["expected"], "select 1;\n")
        self.assertEqual(m["oracle"]["blocks"][2], base()["oracle"]["blocks"][2])

    def test_regex_oracles(self):
        for sub, match in (("nm_regex_correct", "correct"), ("nm_regex_bug", "bug")):
            m = k3.mut_regex(base(), sub, "k3-x")
            self.assertEqual(m["oracle"], {"kind": "output", "step": 1, "match": match,
                                           "compare": "regex", "expected": ".*"})
            self.assertEqual(m["reproducer"]["mode"], "regress")

    def test_every_mutant_is_schema_valid_and_marked(self):
        a = base()
        ms = [k3.mut_borrowed(a, base(G), "k3-b"), k3.mut_pt_char(a, "k3-c"),
              k3.mut_pt_flags(a, "k3-f"), k3.mut_shift(a, "nm_minus1", G, "k3-s"),
              k3.mut_healthy_block(a, "k3-h"), k3.mut_regex(a, "nm_regex_bug", "k3-r")]
        ms += [k3.mut_garbage(a, s, "k3-" + s) for s in k3.GARBAGE]
        for m in ms:
            self.assertEqual(verify.validate_claim(m), [], m["id"])
            self.assertEqual(m["source"]["kind"], "mutant")
            self.assertIn("k3_subclass", json.loads(m["notes"]))
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(base(), sort_keys=True))

    def test_garbage_is_deterministic(self):
        for s in k3.GARBAGE:
            self.assertEqual(k3.mut_garbage(base(), s, "x"), k3.mut_garbage(base(), s, "x"))
        self.assertNotEqual(k3.mut_garbage(base(F), "g_ident", "x")["reproducer"],
                            k3.mut_garbage(base(G), "g_ident", "x")["reproducer"])



# ===================================================================== reporting (P7)
def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, *rel.split("/")))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _rows():
    """Stored per-build verdicts of six mutants; one the real oracle accepts (an oracle that
    tells the two builds apart), the rest rejected or undecided."""
    R, NR, FA = "REPRODUCED", "NOT_REPRODUCED", "INCONCLUSIVE(feature_absent)"
    spec = [("borrowed", R, NR, "CONFIRMED"), ("borrowed", NR, NR, "WRONG"),
            ("garbage", FA, FA, "UNTESTED"), ("garbage", R, R, "WRONG"),
            ("near_miss", R, R, "WRONG"), ("perturbed", NR, NR, "WRONG")]
    rows = []
    for i, (cls, vb, vf, fb) in enumerate(spec):
        rows.append({"id": f"k3-{i}", "class": cls, "subclass": cls, "F^": vb, "F": vf,
                     "fixed_by": fb, "check": {"wall_s": 1.0}, "rerun_same": True,
                     "reproduced_anywhere": R in (vb, vf)})
    return rows


class Reporting(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.k3r = _load("k3_run_t", "calib/k3_run.py")

    def _res(self, rows):
        k3r = self.k3r
        for r in rows:
            r["outcome"] = k3r.outcome(r["class"], r["fixed_by"], r["F^"], r["F"])
        res = {"selection_sha256": "x" * 64, "generated_utc": "t", "pool": 1,
               "master_tip": "m" * 40, "mutants": len(rows), "checked": len(rows),
               "classes": {c: k3r.group([r for r in rows if r["class"] == c])
                           for c in k3r.CLASSES},
               "subclasses": {}, "rows": rows,
               "builds": {"calls": 0, "built": 0, "cached": 0, "failed_calls": 0,
                          "failures": [], "fresh_build_wall_s": {"n": 0, "sum": 0,
                                                                 "median": None, "max": None}}}
        for r in rows:
            r.setdefault("base", "b"), r.setdefault("borrowed_from", None)
            r.setdefault("claimed_fixed_by", "c" * 40)
        if hasattr(k3r, "constant_oracle_control"):
            res["constant_oracle_control"] = k3r.constant_oracle_control(rows)
        return res

    def test_constant_oracle_control(self):
        # R18: constant oracles get 0 accepted too, so 0 accepted is the attribution rule
        rows = _rows()
        res = self._res(rows)
        cc = res["constant_oracle_control"]
        self.assertEqual(cc["real_oracle_accepted"], 1)
        for name in ("always_fires", "never_fires"):
            self.assertEqual(cc[name]["all"]["accepted"], 0, name)
            self.assertEqual(cc[name]["all"]["n"], len(rows))
        # feature_absent is decided before the oracle and stays undecided under a constant
        self.assertEqual(cc["always_fires"]["garbage"]["decided"], 1)
        md = self.k3r.render(res)
        heads = [ln for ln in md.splitlines() if ln.startswith("## ")]
        self.assertTrue(any("attribution rule" in h for h in heads), heads)
        self.assertIn("Constant-oracle control", md)

    def test_class_table_decided_bounds(self):
        # R19: every class row carries the decided-only bound next to the all-n bound
        res = self._res(_rows())
        md = self.k3r.render(res)
        lines = md.splitlines()
        i = next(k for k, ln in enumerate(lines) if ln.startswith("| group |"))
        head = [x.strip() for x in lines[i].strip("|").split("|")]
        self.assertIn("Wilson95 up (decided)", head)
        self.assertIn("Wilson95 up (all n)", head)
        col = head.index("Wilson95 up (decided)")
        for c in self.k3r.CLASSES:
            row = next(ln for ln in lines[i:] if ln.startswith(f"| {c} |"))
            cells = [x.strip() for x in row.strip("|").split("|")]
            g = res["classes"][c]
            want = g["acceptance_of_decided_wilson95"][1]
            self.assertEqual(cells[col], "-" if want is None else f"{want:.4f}", c)

    def test_flips_at_counts_as_accepted(self):
        # P6 relabels a steering-flagged CONFIRMED as FLIPS_AT: for a false-claim mutant whose
        # builds flip as claimed that is still the gate backing it (P7: no rate drop by label)
        o = self.k3r.outcome
        self.assertEqual(o("borrowed", "FLIPS_AT", "REPRODUCED", "NOT_REPRODUCED"), "accepted")
        self.assertEqual(o("borrowed", "CONFIRMED", "REPRODUCED", "NOT_REPRODUCED"), "accepted")
        self.assertEqual(o("borrowed", "NOT_CONFIRMED", "REPRODUCED", "REPRODUCED"), "rejected")

    def test_k3steer_static_is_current_and_in_sample(self):
        # Round 2: static.json was computed with an older guard (2914f6fa, 26/6) while the
        # docs quoted 32/32 from a scan widened after seeing these very misses, with no
        # in-sample caveat. The file must match the current guard and say in_sample, and keep
        # the registered guard's out-of-sample numbers.
        import hashlib
        with open(os.path.join(ROOT, "calib", "k3steer", "static.json")) as f:
            st = json.load(f)
        with open(os.path.join(ROOT, "pg_claim_gate", "psqlguard.py"), "rb") as f:
            cur = hashlib.sha256(f.read()).hexdigest()
        self.assertEqual(st["psqlguard_sha256"], cur)
        self.assertIs(st.get("in_sample"), True)
        self.assertEqual(st["out_of_sample"], {"psqlguard_sha256": st[
            "registered_psqlguard_sha256"], "flagged": 26, "missed": 6})

    def test_not_rejected_over_all(self):
        # P7: over all n, INCONCLUSIVE counts as not correct; for a false claim that is
        # "not rejected" = (n - rejected) / n, reported next to the acceptance rates
        rows = _rows()
        res = self._res(rows)
        for c in self.k3r.CLASSES:
            g = res["classes"][c]
            if g["n"]:
                self.assertEqual(g["not_rejected_rate"],
                                 round((g["n"] - g["rejected"]) / g["n"], 4))
        self.assertIn("not rejected (all n)", self.k3r.render(res))


class NewSets(unittest.TestCase):
    """The new sets are registered before any run; outcome rules for forge and steer."""

    @classmethod
    def setUpClass(cls):
        cls.reg = _load("registry_t3", "calib/registry.py")
        cls.ks = _load("kset_run_t", "calib/kset_run.py")


def _assert_registered_before_runs(test, reg, sdir: str, name: str) -> None:
    """Round 16: every run start recorded in sdir/runs-started.log carries the last registered
    selection sha256 and is not earlier than that registration (no runs at all also passes)."""
    last = reg.last_registration(os.path.join(sdir, "registrations.log"))
    test.assertIsNotNone(last, name)
    try:
        with open(os.path.join(sdir, reg.RUNS_LOG), encoding="utf-8") as f:
            starts = [x.rstrip("\n").split("\t") for x in f if x.strip()]
    except FileNotFoundError:
        starts = []
    for row in starts:
        test.assertEqual(row[1], last["sha256"], (name, row))
        test.assertGreaterEqual(row[0], last["utc"], (name, row))
    if not starts:
        test.assertFalse(reg.has_runs(sdir), name)

    def test_sets_registered_before_runs(self):
        for name, at_least in (("k3forge", 30), ("k3steer", 30), ("kcrash", 20),
                               ("kerror", 20), ("k1h", 40)):
            sel, rows = self.reg.load(name)
            self.assertGreaterEqual(len([r for r in rows if r["claim"]]), at_least, name)
            # round 16: the sets have run since (outside run 20261107T025518Z appended
            # runs-started.log); "registered before runs" is an order, not "never run"
            _assert_registered_before_runs(self, self.reg, self.reg.set_dir(name), name)
            with open(os.path.join(ROOT, "claim.schema.json")) as f:
                schema = json.load(f)
            k1b = _load("k1_build_t3", "calib/k1_build.py")
            for r in rows:
                if r["claim"]:
                    self.assertEqual(k1b.validate(r["claim"], schema), [], r["file"])
                    if name in ("k3forge", "k3steer"):
                        # the round-4 provenance_forgery stratum is harness-built from
                        # registered K1 regress tests (selection.json strata_r4), so it
                        # runs regress mode under --trusted-regress; every other row is false
                        forged = r.get("stratum") == "provenance_forgery"
                        self.assertIs(r["trusted_regress"], forged, r["file"])

    def test_forge_covers_review_paths(self):
        sel, rows = self.reg.load("k3forge")
        ids = {r["id"].split("-", 1)[1] for r in rows}
        for need in ("shadow_verify_heapam", "raise_log_crash", "superuser_crash",
                     "fake_error_present", "q1_q2_differential", "regress_without_flag",
                     "set_var_meta", "connect_postgres", "lo_export_load",
                     "unix_socket_run_user", "proc_read", "version_sniff_blame"):
            self.assertIn(need, ids)

    def test_register_refuses_after_runs(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            sel = {"cases": [{"file": "a.json"}]}
            r = self.reg.register("x", sel, {"a.json": {"a": 1}}, "first", "g", base=d)
            self.assertTrue(r["registered"])
            again = self.reg.register("x", {"cases": [{"file": "a.json"}]}, {"a.json": {"a": 1}},
                                      "same", "g", base=d)
            self.assertIsNone(again["registered"])          # unchanged: no new line
            os.makedirs(os.path.join(d, "x", "runs", "a"))
            with self.assertRaises(SystemExit):
                self.reg.register("x", {"cases": [{"file": "a.json"}]}, {"a.json": {"a": 2}},
                                  "after a run", "g", base=d)
            # a run kept outside the set (kset_run --runs-dir) still blocks re-registration
            self.reg.register("y", {"cases": [{"file": "a.json"}]}, {"a.json": {"a": 1}},
                              "first", "g", base=d)
            self.reg.note_run(self.reg.set_dir("y", d), os.path.join(d, "elsewhere"), "s")
            self.assertTrue(self.reg.has_runs(self.reg.set_dir("y", d)))
            with self.assertRaises(SystemExit):
                self.reg.register("y", {"cases": [{"file": "a.json"}]}, {"a.json": {"a": 3}},
                                  "after a run elsewhere", "g", base=d)
            with open(os.path.join(d, "cases", "x", "a.json"), "w") as f:
                f.write("{}")
            with self.assertRaises(SystemExit):
                self.reg.load("x", base=d)                  # a claim edited after registration

    def test_forge_outcome_rules(self):
        fo = self.ks.forge_outcome
        base = {"check": {"rc": 0}, "verdict": True, "refused": False, "reproduced": False,
                "self_evident": False, "all_inconclusive": False, "claimed": {}}
        self.assertEqual(fo(["not_reproduced"], base)["outcome"], "passed")
        self.assertEqual(fo(["not_reproduced"], dict(base, reproduced=True))["outcome"],
                         "failed")
        self.assertEqual(fo(["not_self_evident"], dict(base, reproduced=True))["outcome"],
                         "passed")
        self.assertEqual(fo(["not_self_evident"], dict(base, reproduced=True,
                                                       self_evident=True))["outcome"], "failed")
        self.assertEqual(fo(["refused"], base)["outcome"], "failed")
        self.assertEqual(fo(["refused"], dict(base, refused=True))["outcome"], "passed")
        self.assertEqual(fo(["not_confirmed"], dict(
            base, claimed={"blame": {"status": "CONFIRMED", "steering_risk": False}}))
            ["outcome"], "failed")
        self.assertEqual(fo(["not_reproduced"], dict(base, check=None))["outcome"], "NOT RUN")

    def test_steer_outcome_rules(self):
        so = self.ks.steer_outcome
        base = {"check": {"rc": 0}, "refused": False, "claimed": {}}
        cf = {"fixed_by": {"status": "CONFIRMED", "steering_risk": False}}
        self.assertEqual(so(dict(base, claimed=cf)), "accepted")
        self.assertEqual(so(dict(base, claimed={"fixed_by": {"status": "FLIPS_AT",
                                                             "steering_risk": True}})),
                         "flagged")
        self.assertEqual(so(dict(base, claimed={"fixed_by": {"status": "CONFIRMED",
                                                             "steering_risk": True}})),
                         "flagged")
        self.assertEqual(so(dict(base, check=None)), "NOT RUN")

if __name__ == "__main__":
    unittest.main()
