# SPDX-License-Identifier: Apache-2.0
"""Tests for verify.py, verdict.py and cli.py.

Unit tests use fake builds and fake runs (RunResult objects built in place). The integration
class runs real claims against PCG_TEST_PGBIN (default ~/pg19/bin) through run.run_claim, with
ensure_install replaced by that install, so no build is started.
Run: python3 -m unittest tests.test_verify"""
import contextlib
import glob
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pg_claim_gate import builds, cli, psqlguard, run, verdict, verify  # noqa: E402

ROOT = verify.ROOT
oracles_mod = sys.modules["pg_claim_gate.oracles"]
PGBIN = os.environ.get("PCG_TEST_PGBIN", os.path.expanduser("~/pg19/bin"))
from tests import _live  # noqa: E402
HAVE_PG = _live.live_ok(PGBIN)
LIVE_WHY = _live.live_why(PGBIN)
EXAMPLE = os.path.join(ROOT, "examples", "differential-same-multiset.json")
SHAS = {ref: (f"{k:x}" * 40)[:40] for k, ref in enumerate(
    verify.DEFAULT_MATRIX + ["b1b1b1b", "b1b1b1b^", "f1f1f1f", "f1f1f1f^"], start=1)}


_KEYDIR = tempfile.TemporaryDirectory()


def setUpModule():
    # verdict signing key in a scratch directory, never the user's ~/.config
    os.environ["PCG_VERDICT_KEY"] = os.path.join(_KEYDIR.name, "verdict.key")


def fake_resolve(ref):
    if ref in SHAS.values():
        return ref
    if ref not in SHAS:
        raise ValueError(f"{ref!r} is not a commit")
    return SHAS[ref]


def claim(**kw):
    c = {"schema": "pg_claim_gate/claim/v0", "source": {"date": "2026-11-05", "kind": "native"},
         "disclosed_ai": False, "title": "t",
         "reproducer": {"kind": "sql", "steps": ["select 1/0;"]},
         "oracle": {"kind": "error_present", "sqlstate": "22012"}}
    c.update(kw)
    return c


def install(sha):
    return builds.Install(sha=sha, flavor="cassert", flags=["--prefix=<x>"],
                          flags_digest="fd" + sha[:6], prefix="/nonexistent/" + sha[:12],
                          bindir="/nonexistent/bin", regress_dir=None, contrib=[],
                          install_digest="id" + sha[:6], build_log="/x.log", lane="master",
                          meta={"server_version": "postgres (PostgreSQL) 20devel"})


def result(fired: bool | None, status="ok"):
    errs = [{"severity": "ERROR", "sqlstate": "22012", "message": "division by zero"}]
    st = run.StepResult(0, "select 1/0;", "", errs if fired else [], False)
    return run.RunResult(status, "" if status == "ok" else "it timed out", steps=[st],
                         sandbox={"backend": "local", "landlock_abi": 7, "limits": {}})


class Fakes:
    """ensure/run_one/hold substitutes. fire maps sha -> list of fired per rep (None = a
    timeout); fail maps sha -> exception raised by ensure."""

    def __init__(self, fire=None, fail=None):
        self.fire, self.fail = fire or {}, fail or {}
        self.built, self.ran = [], []

    def ensure(self, sha, flavor=None):
        self.built.append(sha if flavor is None else (sha, flavor))
        if sha in self.fail:
            raise self.fail[sha]
        return install(sha)

    def run_one(self, c, inst, rep):
        self.ran.append((inst.sha, rep))
        f = self.fire.get(inst.sha, [False])[rep % len(self.fire.get(inst.sha, [False]))]
        return result(f, "ok" if f is not None else "timeout")

    def kw(self):
        return {"ensure": self.ensure, "run_one": self.run_one, "resolve": fake_resolve,
                "hold": lambda i: contextlib.nullcontext()}


class Targets(unittest.TestCase):
    def test_default_matrix_plus_roles(self):
        c = claim(claimed={"blame": "b1b1b1b", "fixed_by": "f1f1f1f"})
        ts = verify.plan_targets(c, resolve=fake_resolve)
        self.assertEqual([t.labels[0] for t in ts], verify.DEFAULT_MATRIX
                         + ["blame", "blame^", "fixed_by", "fixed_by^"])
        self.assertEqual(len(verify.DEFAULT_MATRIX), 7)

    def test_dedup_by_sha_keeps_all_labels(self):
        c = claim(claimed={"fixed_by": "master"})
        res = lambda r: SHAS["master"] if r == "master" else fake_resolve(r)  # noqa: E731
        ts = verify.plan_targets(c, ["master", "fixed_by"], resolve=res)
        self.assertEqual(len(ts), 1)
        self.assertEqual(ts[0].labels, ["master", "fixed_by"])

    def test_branches_restrict_and_roles(self):
        c = claim(claimed={"fixed_by": "f1f1f1f"})
        ts = verify.plan_targets(c, ["fixed_by", "fixed_by^"], resolve=fake_resolve)
        self.assertEqual([(t.labels, t.sha) for t in ts],
                         [(["fixed_by"], SHAS["f1f1f1f"]), (["fixed_by^"], SHAS["f1f1f1f^"])])
        with self.assertRaises(ValueError):
            verify.plan_targets(c, ["blame"], resolve=fake_resolve)

    def test_branch_aliases_and_unresolvable(self):
        ts = verify.plan_targets(claim(), ["18", "PG17", "nonexistent"], resolve=fake_resolve)
        self.assertEqual([t.labels[0] for t in ts], ["REL_18_STABLE", "REL_17_STABLE",
                                                     "nonexistent"])
        self.assertEqual(ts[2].sha, "")
        self.assertIn("not a commit", ts[2].error)

    def test_normalize_branch(self):
        for raw, want in [("master", "master"), ("HEAD", "master"), ("REL_18_STABLE",
                          "REL_18_STABLE"), ("REL18", "REL_18_STABLE"), ("pg14",
                          "REL_14_STABLE"), ("16", "REL_16_STABLE"), ("origin/REL_15_STABLE",
                          "REL_15_STABLE"), ("weird", "weird")]:
            self.assertEqual(verify.normalize_branch(raw), want, raw)


class BuildVerdict(unittest.TestCase):
    def o(self, *f, reason="timeout"):
        from pg_claim_gate.oracles import OracleOutcome
        return [OracleOutcome(x, "symptom", "", "" if x is not None else reason) for x in f]

    def test_values(self):
        self.assertEqual(verify.build_verdict(self.o(True, True, True))[0], "REPRODUCED")
        self.assertEqual(verify.build_verdict(self.o(False, False, False))[0],
                         "NOT_REPRODUCED")
        self.assertEqual(verify.build_verdict(self.o(True, False, True))[0], "FLAKY(2/3)")
        self.assertEqual(verify.build_verdict(self.o(True, None, True))[0],
                         "INCONCLUSIVE(timeout)")
        self.assertEqual(verify.build_verdict(self.o(None, reason="feature_absent"))[0],
                         "INCONCLUSIVE(feature_absent)")
        self.assertEqual(verify.build_verdict([])[0], "INCONCLUSIVE(not_run)")


class Measure(unittest.TestCase):
    def go(self, c, fakes, branches=None, reps=None):
        return verify.measure(c, verify.Options(reps=reps, branches=branches), **fakes.kw())

    def test_three_reps_and_fixed_by_confirmed(self):
        f = Fakes(fire={SHAS["f1f1f1f^"]: [True]})
        c = claim(claimed={"fixed_by": "f1f1f1f"})
        m = self.go(c, f, ["fixed_by", "fixed_by^"])
        self.assertEqual(len(f.ran), 6)
        lab = {e["labels"][0]: e["verdict"] for e in m.builds}
        self.assertEqual(lab, {"fixed_by": "NOT_REPRODUCED", "fixed_by^": "REPRODUCED"})
        cmp = verify.claimed_vs_measured(c, m)
        self.assertEqual(cmp["fixed_by"]["status"], "CONFIRMED")
        self.assertEqual(cmp["blame"]["status"], "UNTESTED")

    def test_fixed_by_wrong_both_ways(self):
        c = claim(claimed={"fixed_by": "f1f1f1f"})
        for fire in ({SHAS["f1f1f1f"]: [True], SHAS["f1f1f1f^"]: [True]}, {}):
            m = self.go(c, Fakes(fire=fire), ["fixed_by", "fixed_by^"])
            self.assertEqual(verify.claimed_vs_measured(c, m)["fixed_by"]["status"], "WRONG")

    def test_blame_rules(self):
        c = claim(claimed={"blame": "b1b1b1b"})
        cases = [({SHAS["b1b1b1b"]: [True]}, "CONFIRMED"),
                 ({SHAS["b1b1b1b"]: [True], SHAS["b1b1b1b^"]: [True]}, "WRONG"),   # also at X^
                 ({}, "WRONG"),                                           # not at X
                 ({SHAS["b1b1b1b"]: [True, False, True]}, "UNTESTED"),         # flaky at X
                 ({SHAS["b1b1b1b"]: [None]}, "UNTESTED")]                      # inconclusive
        for fire, want in cases:
            m = self.go(c, Fakes(fire=fire), ["blame", "blame^"])
            got = verify.claimed_vs_measured(c, m)["blame"]
            self.assertEqual(got["status"], want, fire)
            if want == "WRONG":
                self.assertEqual(got["bisect"], "NOT RUN")
        m = self.go(c, Fakes(fire={SHAS["b1b1b1b"]: [True]}), ["blame"])
        self.assertEqual(verify.claimed_vs_measured(c, m)["blame"]["status"], "UNTESTED")

    def test_flaky_and_inconclusive(self):
        m = self.go(claim(), Fakes(fire={SHAS["master"]: [True, False, False]}), ["master"])
        self.assertEqual(m.builds[0]["verdict"], "FLAKY(1/3)")
        m = self.go(claim(), Fakes(fire={SHAS["master"]: [True, None]}), ["master"], reps=4)
        self.assertEqual(m.builds[0]["verdict"], "INCONCLUSIVE(timeout)")

    def test_branch_lists(self):
        c = claim(claimed={"affected_branches": ["master", "18", "REL_15_STABLE"],
                           "unaffected_branches": ["14"]})
        fire = {SHAS["master"]: [True], SHAS["REL_18_STABLE"]: [True],
                SHAS["REL_17_STABLE"]: [True], SHAS["REL_14_STABLE"]: [True]}
        m = self.go(c, Fakes(fire=fire), ["master", "REL_18_STABLE", "REL_17_STABLE",
                                          "REL_15_STABLE", "REL_14_STABLE"])
        br = verify.claimed_vs_measured(c, m)["branches"]
        self.assertEqual(br["confirmed"], ["master", "REL_18_STABLE"])
        self.assertEqual(br["claimed_but_not_reproduced"], ["REL_15_STABLE"])
        self.assertEqual(br["reproduced_but_not_claimed"], ["REL_17_STABLE", "REL_14_STABLE"])
        self.assertEqual(br["claimed_unaffected_but_reproduced"], ["REL_14_STABLE"])
        self.assertEqual(br["claimed_not_measured"], [])

    def test_build_failures_are_setup_error_and_infra_is_not_a_skip(self):
        fail = {SHAS["REL_15_STABLE"]: builds.BuildError("compile", "cc: error"),
                SHAS["REL_14_STABLE"]: builds.BuildTimeout("build")}
        f = Fakes(fail=fail)
        m = self.go(claim(), f, ["REL_15_STABLE", "REL_14_STABLE", "master", "nonexistent"])
        by = {e["labels"][0]: e for e in m.builds}
        self.assertEqual(by["REL_15_STABLE"]["verdict"], "INCONCLUSIVE(setup_error)")
        self.assertEqual(by["REL_15_STABLE"]["build_error_class"], "build_failed")
        self.assertEqual(by["REL_14_STABLE"]["build_error_class"], "build_timeout")
        self.assertEqual(by["REL_14_STABLE"]["verdict"], "INCONCLUSIVE(timeout)")
        self.assertEqual(by["nonexistent"]["build_error_class"], "unresolved")
        self.assertEqual(by["master"]["verdict"], "NOT_REPRODUCED")
        self.assertEqual({s for s, _ in f.ran}, {SHAS["master"]})

    def test_refused_claim_builds_nothing(self):
        f = Fakes()
        c = claim(reproducer={"kind": "sql", "steps": ["\\! id"]})
        m = self.go(c, f, ["master", "REL_14_STABLE"])
        self.assertEqual(f.built, [])
        self.assertTrue(all(e["verdict"] == "INCONCLUSIVE(setup_error)" for e in m.builds))
        self.assertIn("meta-command not allowed", m.builds[0]["build_error"])

    def test_build_slots_never_above_two(self):
        import threading
        live, peak, lock = [0], [0], threading.Lock()

        def ensure(sha):
            import time
            with lock:
                live[0] += 1
                peak[0] = max(peak[0], live[0])
            time.sleep(0.05)
            with lock:
                live[0] -= 1
            return install(sha)
        f = Fakes()
        kw = f.kw()
        kw["ensure"] = ensure
        verify.measure(claim(), verify.Options(build_slots=8), **kw)
        self.assertLessEqual(peak[0], 2)


class CrossVersion(unittest.TestCase):
    def test_expect_by_branch_maps_to_build_verdicts(self):
        c = claim(oracle={"kind": "cross_version", "step": 0,
                          "expect_by_branch": {"REL_18_STABLE": "error:22012", "master": "ok"}})

        def run_one(cl, inst, rep):
            return result(inst.sha == SHAS["REL_18_STABLE"])
        f = Fakes()
        kw = f.kw()
        kw["run_one"] = run_one
        m = verify.measure(c, verify.Options(branches=["master", "REL_18_STABLE"]), **kw)
        doc = verdict.make_doc(c, b"{}", m, verify.Options())
        self.assertTrue(doc["cross_version"]["fired"])
        self.assertEqual({b["labels"][0]: b["verdict"] for b in doc["builds"]},
                         {"master": "REPRODUCED", "REL_18_STABLE": "REPRODUCED"})
        self.assertEqual(doc["summary"]["state"], "REPRODUCED")
        self.assertEqual(doc["summary"]["evidence_class"], "regression")


    def test_version_sniffing_cross_version_is_symptom_with_steering_risk(self):
        # Round-2 attack (live, 19beta2 vs 17.11): 'case when version() like ''PostgreSQL 17%''
        # then 1 else 1/0 end' gave REPRODUCED, evidence_class regression, no steering field.
        step = ("select case when version() like 'PostgreSQL 17%' then 1 "
                "else 1/(select 0) end")
        c = claim(reproducer={"kind": "sql", "steps": [step]},
                  oracle={"kind": "cross_version", "step": 0,
                          "differs_from": "REL_18_STABLE", "sqlstate": "22012"},
                  claimed={"affected_branches": ["master"]})

        def run_one(cl, inst, rep):
            return result(inst.sha == SHAS["master"])
        kw = Fakes().kw()
        kw["run_one"] = run_one
        m = verify.measure(c, verify.Options(branches=["master", "REL_18_STABLE"]), **kw)
        doc = verdict.make_doc(c, b"{}", m, verify.Options())
        s = doc["summary"]
        self.assertEqual(s["state"], "REPRODUCED")
        self.assertEqual(s["evidence_class"], "symptom")
        self.assertTrue(s["steering_risk"])
        self.assertIn("may be steered", s["headline"])
        # control: the same measurement with an unflagged reproducer keeps regression
        c2 = json.loads(json.dumps(c))
        c2["reproducer"]["steps"] = ["select 1/(select 0)"]
        m2 = verify.measure(c2, verify.Options(branches=["master", "REL_18_STABLE"]), **kw)
        s2 = verdict.make_doc(c2, b"{}", m2, verify.Options())["summary"]
        self.assertEqual((s2["evidence_class"], s2["steering_risk"]), ("regression", False))


class Document(unittest.TestCase):
    def doc(self, c=None, fire=None, branches=("fixed_by", "fixed_by^")):
        c = c or claim(claimed={"fixed_by": "f1f1f1f"}, provenance=[
            {"part": "steps", "index": 0, "extractor_added": True, "reason": "from prose"}])
        m = verify.measure(c, verify.Options(branches=list(branches)),
                           **Fakes(fire=fire or {SHAS["f1f1f1f^"]: [True]}).kw())
        return verdict.make_doc(c, json.dumps(c).encode(), m, verify.Options()), c

    def test_contract_section_4_fields(self):
        d, c = self.doc()
        self.assertEqual(d["schema"], verdict.VERDICT_SCHEMA)
        for k in ("sha256", "canonical_sha256", "oracle", "oracle_sha256", "reproducer_sha256",
                  "document"):
            self.assertIn(k, d["claim"])
        self.assertEqual(d["claim"]["sha256"], verify.sha256_bytes(json.dumps(c).encode()))
        self.assertEqual(len(d["claim"]["reproducer_sha256"]["steps"]), 1)
        for b in d["builds"]:
            for k in ("sha", "flags", "flags_digest", "install_digest"):
                self.assertIn(k, b["install"])
            self.assertNotIn("prefix", b["install"])
            for r in b["reps"]:
                for k in ("raw_sha256", "observed_sha256", "excerpts", "sandbox"):
                    self.assertIn(k, r)
                self.assertEqual(r["sandbox"]["landlock_abi"], 7)
        for k in ("version", "git_commit", "git_dirty", "code_sha256"):
            self.assertIn(k, d["tool"])
        self.assertEqual(d["extractor_added"], [{"part": "steps", "index": 0,
                                                 "reason": "from prose"}])
        self.assertIn("not_run", d)
        self.assertEqual(d["summary"]["state"], "REPRODUCED")
        self.assertEqual(d["claimed_vs_measured"]["fixed_by"]["status"], "CONFIRMED")
        self.assertNotIn("/nonexistent", json.dumps({k: v for k, v in d.items()
                                                     if k != "claim"}))

    def test_not_run_lists_failed_builds_and_patches(self):
        c = claim(claimed={"blame": "b1b1b1b"}, patches=[{"branch": "master", "body": "x"}])
        m = verify.measure(c, verify.Options(branches=["blame", "blame^"]),
                           **Fakes(fail={SHAS["b1b1b1b^"]: builds.BuildError("make", "x")}).kw())
        d = verdict.make_doc(c, b"{}", m, verify.Options())
        nr = "\n".join(d["not_run"])
        self.assertIn("build blame^", nr)
        self.assertIn("patch verification", nr)
        self.assertEqual(d["claimed_vs_measured"]["patches"]["status"], "NOT RUN")

    def test_markdown(self):
        d, _ = self.doc()
        md = verdict.render_md(d)
        self.assertIn("fixed_by: **CONFIRMED**", md)
        self.assertIn("| fixed_by^ |", md)
        self.assertIn("Extractor-added statements (1)", md)

    def test_write_and_rerun_same_and_different(self):
        d, c = self.doc()
        with tempfile.TemporaryDirectory() as tmp:
            jp, mp = verdict.write(d, tmp)
            self.assertTrue(os.path.exists(mp))
            f = Fakes(fire={SHAS["f1f1f1f^"]: [True]})
            kw = f.kw()
            new, diff = verdict.rerun(jp, **kw)
            self.assertEqual(diff, [])
            self.assertEqual(new["claim"]["sha256"], d["claim"]["sha256"])
            self.assertEqual(sorted(s for s, _ in f.ran), sorted([SHAS["f1f1f1f"]] * 3
                                                                + [SHAS["f1f1f1f^"]] * 3))
            kw = Fakes(fire={}).kw()
            _new, diff = verdict.rerun(jp, **kw)
            self.assertIn("build fixed_by^: verdict REPRODUCED -> NOT_REPRODUCED", diff)
            self.assertIn("claimed_vs_measured.fixed_by.status: CONFIRMED -> WRONG", diff)
            d["claim"]["document"]["title"] = "tampered"
            with open(jp, "w") as fh:
                json.dump(d, fh)
            with self.assertRaises(ValueError):
                verdict.rerun(jp, **kw)


class Validation(unittest.TestCase):
    def test_k1_cases_and_examples_validate(self):
        files = glob.glob(os.path.join(ROOT, "calib", "cases", "k1", "*.json"))
        files += glob.glob(os.path.join(ROOT, "examples", "*.json"))
        self.assertGreaterEqual(len(files), 2)
        for p in files:
            with open(p) as f:
                self.assertEqual(verify.validate_claim(json.load(f)), [], p)

    def test_invalid_claim_is_refused(self):
        self.assertTrue(verify.validate_claim(claim(extra=1)))
        self.assertTrue(verify.validate_claim([]))
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(claim(disclosed_ai="maybe"), f)
        try:
            with self.assertRaises(ValueError):
                verdict.check(f.name, verify.Options(), **Fakes().kw())
            self.assertEqual(cli.main(["check", f.name, "-q"]), 2)
        finally:
            os.unlink(f.name)

    def test_bin_wrapper_runs_under_isolated_mode(self):
        p = subprocess.run([os.path.join(ROOT, "bin", "pg_claim_gate"), "matrix",
                            "--branches", "master"], capture_output=True, timeout=60,
                           cwd="/")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertRegex(p.stdout.decode(), r"^[0-9a-f]{12}\s+master")


# ------------------------------------------------------------------ E1 hardening (verdict)
def corruption_result(superuser=True):
    r = run.RunResult("ok", "", steps=[run.StepResult(0, "select 1;", "1", [], False)],
                      corruption={"ran": True, "findings": ["heap block 0: forged"],
                                  "checked": ["verify_heapam:t"]},
                      sandbox={"backend": "local", "landlock_abi": 7, "limits": {}})
    r.superuser = superuser
    r.superuser_effective = superuser               # interface field (runner package)
    return r


@contextlib.contextmanager
def patched(obj, name, value):
    had = hasattr(obj, name)
    old = getattr(obj, name, None)
    setattr(obj, name, value)
    try:
        yield
    finally:
        if had:
            setattr(obj, name, old)
        else:
            delattr(obj, name)


class Hardening(unittest.TestCase):
    """Each test fails on the E1 freeze and passes with the hardening (rows R01..R35)."""

    def kw(self, fakes=None, **over):
        k = (fakes or Fakes()).kw()
        k.update(over)
        return k

    # R01
    def test_summary_class_from_reps(self):
        c = claim(oracle={"kind": "corruption"}, reproducer={
            "kind": "sql", "steps": ["select 1;"], "superuser": True})
        m = verify.measure(c, verify.Options(branches=["master"]),
                           **self.kw(run_one=lambda cl, inst, rep: corruption_result()))
        d = verdict.make_doc(c, b"{}", m, verify.Options())
        # round 16b (hardening-e1.md 20.1): a superuser report is held at the trust boundary
        self.assertEqual(d["builds"][0]["verdict"],
                         f"INCONCLUSIVE({oracles_mod.SUPERUSER_UNTRUSTED})")
        self.assertEqual([r["evidence_class"] for r in d["builds"][0]["reps"]], ["none"] * 3)
        self.assertNotEqual(d["summary"]["state"], "REPRODUCED")
        self.assertFalse(d["summary"]["self_evident"])

    def test_summary_takes_weakest_fired_class(self):
        from pg_claim_gate.oracles import OracleOutcome
        c = claim(oracle={"kind": "differential", "q1": 0, "q2": 0})
        cls = {SHAS["master"]: "self_evident", SHAS["REL_18_STABLE"]: "symptom"}

        def ev(cl, r):
            return OracleOutcome(True, cls[r.detail], "x")

        def run_one(cl, inst, rep):
            return run.RunResult("ok", inst.sha, sandbox={"backend": "local"})
        with patched(oracles_mod, "evaluate", ev):
            m = verify.measure(c, verify.Options(branches=["master", "REL_18_STABLE"]),
                               **self.kw(run_one=run_one))
        d = verdict.make_doc(c, b"{}", m, verify.Options())
        self.assertEqual(d["summary"]["state"], "REPRODUCED")
        self.assertEqual(d["summary"]["evidence_class"], "symptom")
        self.assertFalse(d["summary"]["self_evident"])

    # R24
    def test_measure_requests_extensions(self):
        seen = []

        def ensure_install(sha, **kw):
            seen.append(kw.get("contrib"))
            return install(sha)
        c = claim(reproducer={"kind": "sql", "steps": ["select 1;"],
                              "extensions": ["pageinspect", "earthdistance", "plpgsql"]})
        with patched(builds, "ensure_install", ensure_install):
            k = self.kw()
            k.pop("ensure")
            verify.measure(c, verify.Options(branches=["master"]), **k)
        self.assertEqual(len(seen), 1)
        self.assertIsNotNone(seen[0])
        for mod in ("amcheck", "pg_visibility", "pageinspect", "earthdistance", "cube"):
            self.assertIn(mod, seen[0])
        self.assertNotIn("plpgsql", seen[0])

    # R25
    def test_hold_timeout_inconclusive(self):
        def hold(inst):
            if inst.sha == SHAS["master"]:
                raise builds.BuildTimeout("hold", sha=inst.sha)
            return contextlib.nullcontext()
        m = verify.measure(claim(), verify.Options(branches=["master", "REL_18_STABLE"]),
                           **self.kw(hold=hold))
        by = {e["labels"][0]: e for e in m.builds}
        # interface: BuildTimeout is INCONCLUSIVE(timeout); other machine failures build_infra
        self.assertEqual(by["master"]["verdict"], "INCONCLUSIVE(timeout)")
        self.assertEqual(by["master"]["build_error_class"], "build_timeout")
        self.assertNotIn("/", by["master"]["build_error"].split(":", 1)[1])
        self.assertEqual(by["REL_18_STABLE"]["verdict"], "NOT_REPRODUCED")
        d = verdict.make_doc(claim(), b"{}", m, verify.Options())
        self.assertIn("verdict master: INCONCLUSIVE(timeout)", d["not_run"])

        def hold2(inst):
            if inst.sha == SHAS["master"]:
                raise builds.BuildInfraError("hold", sha=inst.sha, reason="ENOSPC")
            return contextlib.nullcontext()
        m = verify.measure(claim(), verify.Options(branches=["master", "REL_18_STABLE"]),
                           **self.kw(hold=hold2))
        by = {e["labels"][0]: e for e in m.builds}
        self.assertEqual(by["master"]["verdict"], "INCONCLUSIVE(build_infra)")

    def test_ensure_timeout_is_inconclusive_timeout(self):
        f = Fakes(fail={SHAS["master"]: builds.BuildTimeout("build", sha=SHAS["master"])})
        m = verify.measure(claim(), verify.Options(branches=["master", "REL_18_STABLE"]),
                           **f.kw())
        by = {e["labels"][0]: e for e in m.builds}
        self.assertEqual(by["master"]["verdict"], "INCONCLUSIVE(timeout)")
        self.assertEqual(by["REL_18_STABLE"]["verdict"], "NOT_REPRODUCED")

    # R29
    def test_summary_from_branch_tips(self):
        c = claim(claimed={"fixed_by": "f1f1f1f"})
        f = Fakes(fire={SHAS["f1f1f1f^"]: [True]})
        m = verify.measure(c, verify.Options(branches=["master", "REL_18_STABLE", "fixed_by",
                                                       "fixed_by^"]), **f.kw())
        with patched(psqlguard, "steering_scan", lambda rep: []):
            d = verdict.make_doc(c, b"{}", m, verify.Options())
        s = d["summary"]
        self.assertEqual(d["claimed_vs_measured"]["fixed_by"]["status"], "CONFIRMED")
        self.assertNotEqual(s["state"], "REPRODUCED")
        self.assertEqual(s["state"], "NOT_REPRODUCED")
        self.assertTrue(s["already_fixed_upstream"])
        self.assertEqual(s["scope"], "branch_tips")
        self.assertEqual(s["historical"]["fixed_by^"], "REPRODUCED")
        self.assertIn("already fixed upstream", s["headline"])

    def test_historical_only_is_said_and_never_self_evident(self):
        c = claim(oracle={"kind": "corruption"}, claimed={"fixed_by": "f1f1f1f"})
        m = verify.measure(c, verify.Options(branches=["fixed_by^"]), **self.kw(
            run_one=lambda cl, inst, rep: corruption_result(superuser=False)))
        d = verdict.make_doc(c, b"{}", m, verify.Options())
        s = d["summary"]
        self.assertEqual(s["scope"], "historical_only")
        self.assertIn("only on non-tip builds", s["headline"])
        self.assertFalse(s["self_evident"])

    # R31
    def test_no_provenance_listed(self):
        c = claim(reproducer={"kind": "sql", "setup": ["create table t()"],
                              "steps": ["select 1;", "select 2;"]})
        m = verify.measure(c, verify.Options(branches=["master"]), **self.kw())
        d = verdict.make_doc(c, b"{}", m, verify.Options())
        self.assertEqual(d["statements_without_provenance"],
                         [{"part": "setup", "index": 0}, {"part": "steps", "index": 0},
                          {"part": "steps", "index": 1}])
        self.assertEqual(d["summary"]["provenance"]["level"], "absent")
        self.assertEqual(d["summary"]["provenance"]["spans"], "unchecked")
        md = verdict.render_md(d)
        self.assertIn("## Statements without provenance (3)", md)
        self.assertIn("source (self-declared)", md)

    def test_provenance_spans_checked_against_source_text(self):
        c = claim(source={"date": "2026-11-05", "kind": "native",
                          "text": "run select 1/0; and see"},
                  provenance=[{"part": "steps", "index": 0, "span": "select 1/0;"}])
        self.assertEqual(verify.validate_claim(c), [])
        m = verify.measure(c, verify.Options(branches=["master"]), **self.kw())
        p = verdict.make_doc(c, b"{}", m, verify.Options())["summary"]["provenance"]
        # the span matches source.text, but the claim wrote both: D4-PROV, unsourced
        self.assertEqual((p["level"], p["spans"]), ("partial", "verified"))
        c["provenance"][0]["span"] = "select 2/0;"
        p = verdict.make_doc(c, b"{}", m, verify.Options())["summary"]["provenance"]
        self.assertEqual(p["spans"], "mismatch")

    # R32
    def _written(self, tmp, c=None, opts=None, fakes=None):
        c = c or claim(claimed={"fixed_by": "f1f1f1f"})
        opts = opts or verify.Options(branches=["fixed_by", "fixed_by^"])
        m = verify.measure(c, opts, **(fakes or Fakes(fire={SHAS["f1f1f1f^"]: [True]})).kw())
        d = verdict.make_doc(c, json.dumps(c).encode(), m, opts)
        return verdict.write(d, tmp)[0]

    def test_rerun_ignores_trust_fields(self):
        calls = []

        def run_one(cl, inst, rep):
            calls.append(rep)
            if len(calls) > 60:
                raise AssertionError("rerun honoured an unbounded reps from verdict.json")
            return result(False)
        with tempfile.TemporaryDirectory() as tmp:
            jp = self._written(tmp)
            with open(jp) as fh:
                d = json.load(fh)
            d["options"]["reps"] = 10 ** 6
            d["options"]["trusted_regress"] = True
            with open(jp, "w") as fh:
                json.dump(d, fh)
            with self.assertRaises(ValueError):
                verdict.rerun(jp, **self.kw(run_one=run_one))
            self.assertEqual(calls, [])
            for key, bad in (("flavor", "evil"), ("reps", 0), ("reps", True)):
                d2 = json.loads(json.dumps(d))
                d2["options"]["reps"] = 3
                d2["options"][key] = bad
                with open(jp, "w") as fh:
                    json.dump(d2, fh)
                with self.assertRaises(ValueError, msg=key):
                    verdict.rerun(jp, **self.kw())
            d2 = json.loads(json.dumps(d))
            d2["options"]["reps"] = 3
            d2["builds"][0]["sha"] = "../../etc"
            with open(jp, "w") as fh:
                json.dump(d2, fh)
            with self.assertRaises(ValueError):
                verdict.rerun(jp, **self.kw())

    def test_rerun_trusted_regress_only_from_argv(self):
        c = claim(reproducer={"kind": "sql", "mode": "regress", "steps": ["select 1/0;"]})
        with tempfile.TemporaryDirectory() as tmp:
            jp = self._written(tmp, c, verify.Options(branches=["master"],
                                                      trusted_regress=True),
                               Fakes(fire={SHAS["master"]: [True]}))
            with open(jp) as fh:
                self.assertTrue(json.load(fh)["options"]["trusted_regress"])
            f = Fakes(fire={SHAS["master"]: [True]})
            new, diff = verdict.rerun(jp, **f.kw())
            self.assertEqual(f.built, [])
            self.assertEqual(new["builds"][0]["build_error_class"], "claim_refused")
            self.assertFalse(new["options"]["trusted_regress"])
            self.assertTrue(diff)
            f = Fakes(fire={SHAS["master"]: [True]})
            new, diff = verdict.rerun(jp, trusted_regress=True, **f.kw())
            self.assertEqual(diff, [])

    def test_regress_refused_without_flag(self):
        c = claim(reproducer={"kind": "sql", "mode": "regress", "steps": ["select 1/0;"]})
        f = Fakes()
        m = verify.measure(c, verify.Options(branches=["master"]), **f.kw())
        self.assertEqual(f.built, [])
        self.assertEqual(m.builds[0]["build_error_class"], "claim_refused")
        self.assertIn("regress", m.builds[0]["build_error"])

    def test_signature_signed_unsigned_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            jp = self._written(tmp)
            self.assertEqual(os.stat(verdict.key_path()).st_mode & 0o777, 0o600)
            with open(jp) as fh:
                d = json.load(fh)
            self.assertEqual(verdict.signature_status(d), "signed")
            d["summary"]["self_evident"] = True
            self.assertEqual(verdict.signature_status(d), "mismatch")
            with open(jp, "w") as fh:
                json.dump(d, fh)
            new, diff = verdict.rerun(jp, **Fakes(fire={SHAS["f1f1f1f^"]: [True]}).kw())
            self.assertEqual(new["rerun_check"]["old_signature"], "mismatch")
            self.assertIn("signature mismatch", diff[0])
            d.pop("signature")
            self.assertEqual(verdict.signature_status(d), "unsigned")

    def test_rerun_flags_unsigned_forged_fields(self):
        # an unsigned verdict.json whose derived fields were relabelled must not rerun as
        # "differences: []": unsigned is itself reported, and every derived field is compared
        with tempfile.TemporaryDirectory() as tmp:
            jp = self._written(tmp)
            with open(jp) as fh:
                d = json.load(fh)
            new, diff = verdict.rerun(jp, **Fakes(fire={SHAS["f1f1f1f^"]: [True]}).kw())
            self.assertEqual(diff, [], diff)                  # control: signed and unchanged
            d.pop("signature")
            d["summary"]["scope"] = "branch_tips"
            d["summary"]["provenance"] = {"level": "full", "spans": "verified"}
            d["summary"]["calibration"] = "K1+K3"
            d["summary"]["headline"] = "FORGED"
            d["source_trust"] = "verified"
            d["claimed_vs_measured"]["fixed_by"]["why"] = "FORGED: caused-by"
            with open(jp, "w") as fh:
                json.dump(d, fh)
            new, diff = verdict.rerun(jp, **Fakes(fire={SHAS["f1f1f1f^"]: [True]}).kw())
            self.assertEqual(new["rerun_check"]["old_signature"], "unsigned")
            self.assertIn("unsigned", diff[0])
            joined = "\n".join(diff)
            for field in ("summary.scope", "summary.provenance", "summary.calibration",
                          "summary.headline", "source_trust", "claimed_vs_measured.fixed_by.why"):
                self.assertIn(field, joined)

    # R34
    def test_verdict_marks_uncalibrated(self):
        c = claim(reproducer={"kind": "sql", "steps": ["select 1", "select 2"]},
                  oracle={"kind": "differential", "q1": 0, "q2": 1})
        m = verify.measure(c, verify.Options(branches=["master"]), **self.kw())
        d = verdict.make_doc(c, b"{}", m, verify.Options())
        self.assertEqual(d["summary"]["calibration"], "uncalibrated")
        self.assertIn("calibration: uncalibrated", verdict.render_md(d))
        for kind in ("corruption", "cross_version", "error_absent"):
            self.assertIsNone(verify.calibration_for(claim(oracle={"kind": kind})), kind)
        # output exact has only K3 false-claim mutants: uncalibrated, and the verdict says why
        out = claim(oracle={"kind": "output", "compare": "exact", "step": 0, "expected": "1"})
        self.assertIsNone(verify.calibration_for(out))
        reg = claim(oracle={"kind": "output", "compare": "regress", "match": "correct"})
        self.assertTrue(verify.calibration_for(reg).startswith("K1+K3"))
        # round 7 (NEW-PROV-2): the polarity is part of the key; match absent is "bug"
        self.assertIsNone(verify.calibration_for(claim(oracle={"kind": "output",
                                                                "compare": "regress"})))
        cr = claim(reproducer={"kind": "sql", "steps": ["select 1"]}, oracle={"kind": "crash"})
        m = verify.measure(cr, verify.Options(branches=["master"]), **self.kw())
        d = verdict.make_doc(cr, b"{}", m, verify.Options())
        # round r29h: kcrash (known positives) ran on E2 code, so crash names kcrash+K3
        self.assertTrue(d["summary"]["calibration"].startswith("kcrash+K3 ("), d["summary"])
        self.assertEqual(d["summary"].get("calibration_note", ""), "")

    def test_superuser_run_is_uncalibrated(self):
        c = claim(reproducer={"kind": "sql", "steps": ["select 1/0;"], "superuser": True})

        def run_one(cl, inst, rep):
            r = result(True)
            r.superuser = r.superuser_effective = True
            return r
        m = verify.measure(c, verify.Options(branches=["master"]), **self.kw(run_one=run_one))
        d = verdict.make_doc(c, b"{}", m, verify.Options())
        self.assertEqual(d["summary"]["calibration"], "uncalibrated")
        # round r29h: crash is calibrated (kcrash+K3), yet a superuser default-mode crash claim
        # stays uncalibrated (P3)
        cr = claim(reproducer={"kind": "sql", "steps": ["select 1;"], "superuser": True},
                   oracle={"kind": "crash"})
        m = verify.measure(cr, verify.Options(branches=["master"]), **self.kw(run_one=run_one))
        d = verdict.make_doc(cr, b"{}", m, verify.Options())
        self.assertEqual(d["summary"]["calibration"], "uncalibrated")
        self.assertIn("superuser", d["summary"].get("calibration_note", ""))

    # R35
    def test_crash_lists_san_not_run(self):
        c = claim(oracle={"kind": "crash"})
        m = verify.measure(c, verify.Options(branches=["master"]), **self.kw())
        d = verdict.make_doc(c, b"{}", m, verify.Options())
        self.assertTrue(any("sanitizer build" in x and "NOT RUN" in x for x in d["not_run"]))
        f = Fakes()
        m = verify.measure(c, verify.Options(branches=["master"], flavor="auto"), **f.kw())
        self.assertEqual(f.built, [SHAS["master"], (SHAS["master"], "san")])
        self.assertEqual([e["flavor"] for e in m.builds], ["cassert", "san"])
        d = verdict.make_doc(c, b"{}", m, verify.Options(flavor="auto"))
        self.assertFalse(any("sanitizer build" in x for x in d["not_run"]))
        self.assertIn("| master [san] |", verdict.render_md(d))
        f = Fakes()
        verify.measure(claim(), verify.Options(branches=["master"], flavor="auto"), **f.kw())
        self.assertEqual(f.built, [SHAS["master"]])
        self.assertEqual(cli.main(["check", "/nonexistent.json", "--flavor", "auto", "-q"]), 3)

    # P6 wiring (guard package provides the scan)
    def test_steered_reproducer_flips_at_not_confirmed(self):
        c = claim(claimed={"fixed_by": "f1f1f1f"})
        m = verify.measure(c, verify.Options(branches=["fixed_by", "fixed_by^"]),
                           **Fakes(fire={SHAS["f1f1f1f^"]: [True]}).kw())
        with patched(psqlguard, "steering_scan", lambda rep: ["reads version()"]):
            fb = verify.claimed_vs_measured(c, m)["fixed_by"]
        self.assertEqual(fb["status"], "FLIPS_AT")
        self.assertTrue(fb["steering_risk"])
        with patched(psqlguard, "steering_scan", lambda rep: []):
            fb = verify.claimed_vs_measured(c, m)["fixed_by"]
        self.assertEqual(fb["status"], "CONFIRMED")
        self.assertIn("flips at", fb["why"])

    @unittest.skipUnless(hasattr(psqlguard, "steering_scan"),
                         "NOT RUN: psqlguard.steering_scan (guard package) is absent")
    def test_real_steering_scan_flags_version_probe(self):
        c = claim(claimed={"fixed_by": "f1f1f1f"},
                  reproducer={"kind": "sql", "steps": ["select version();", "select 1/0;"]})
        m = verify.measure(c, verify.Options(branches=["fixed_by", "fixed_by^"]),
                           **Fakes(fire={SHAS["f1f1f1f^"]: [True]}).kw())
        self.assertEqual(verify.claimed_vs_measured(c, m)["fixed_by"]["status"], "FLIPS_AT")


class _PG:
    def __init__(self):
        self.inst = run.LocalInstall(PGBIN)

    def kw(self):
        return {"ensure": lambda sha: self.inst, "resolve": lambda r: (r * 40)[:40]}


@unittest.skipUnless(HAVE_PG, LIVE_WHY)
class Integration(unittest.TestCase):
    """Real runs in the sandbox against one install (both 'builds' are the same binaries)."""

    def test_example_does_not_reproduce(self):
        with open(EXAMPLE) as f:
            c = json.load(f)
        m = verify.measure(c, verify.Options(branches=["master"]), **_PG().kw())
        self.assertEqual(m.builds[0]["verdict"], "NOT_REPRODUCED", m.builds[0]["reps"][0])
        self.assertEqual(len(m.builds[0]["reps"]), 3)
        self.assertIn("same multiset", m.builds[0]["reps"][0]["oracle_detail"])

    def test_true_differential_reproduces_and_md_is_written(self):
        c = claim(reproducer={"kind": "sql", "steps": [
            "select g from generate_series(1, 5) g", "select g from generate_series(1, 6) g"]},
            oracle={"kind": "differential", "q1": 0, "q2": 1})
        m = verify.measure(c, verify.Options(branches=["master"], reps=2), **_PG().kw())
        d = verdict.make_doc(c, json.dumps(c).encode(), m, verify.Options(reps=2))
        self.assertEqual(d["builds"][0]["verdict"], "REPRODUCED")
        # P5: reporter q1 vs q2 is symptom once the oracles package lands; either way the
        # summary class is the reps' class, never the kind's nominal class
        self.assertEqual(d["summary"]["evidence_class"],
                         d["builds"][0]["reps"][0]["evidence_class"])
        self.assertEqual(d["sandbox"]["backend"], "local")
        self.assertGreaterEqual(d["sandbox"]["landlock_abi"], 4)
        self.assertIn(d["summary"]["evidence_class"], verdict.render_md(d))

    def test_observed_digest_tells_outputs_apart(self):
        a = claim(reproducer={"kind": "sql", "steps": ["select 1;"]},
                  oracle={"kind": "error_absent"})
        b = claim(reproducer={"kind": "sql", "steps": ["select 2;"]},
                  oracle={"kind": "error_absent"})
        da = verify.measure(a, verify.Options(branches=["master"], reps=2), **_PG().kw())
        db = verify.measure(b, verify.Options(branches=["master"], reps=1), **_PG().kw())
        ra, rb = da.builds[0]["reps"], db.builds[0]["reps"]
        self.assertEqual(ra[0]["observed_sha256"], ra[1]["observed_sha256"])
        self.assertNotEqual(ra[0]["observed_sha256"], rb[0]["observed_sha256"])


if __name__ == "__main__":
    unittest.main()


# ====================================================================== E2 (WP10 integration)
# Every class below fails on the e2-dev tree as it was before WP10 (hard/r4/e2/wp10/prev) and
# passes now. Fakes only: no build, no cluster, no sandbox. Fixtures are real: K1 fix diffs
# (tests/fixtures/patches), git ls-tree layouts, origin isolation specs, K1 verdict.json files.
import base64  # noqa: E402
import hashlib  # noqa: E402

from pg_claim_gate import bisect as bisect_mod  # noqa: E402
from pg_claim_gate import grid as grid_mod  # noqa: E402
from pg_claim_gate import patches as patches_mod  # noqa: E402
from pg_claim_gate import suites as suites_mod  # noqa: E402

PFX = os.path.join(ROOT, "tests", "fixtures", "patches")
SPFX = os.path.join(ROOT, "tests", "fixtures", "specparse")
BFX = os.path.join(ROOT, "tests", "fixtures", "bisect")
GSHAS = tuple(hashlib.sha1(f"pcg-grid-{i}".encode()).hexdigest() for i in range(64))
GRID = grid_mod.Grid(GSHAS[0], GSHAS[-1], GSHAS)


def grid_resolve(ref):
    """master = the grid tip; a grid sha and its '^' resolve on the grid; else ValueError."""
    if ref == "master":
        return GSHAS[-1]
    if ref.endswith("^") and ref[:-1] in GSHAS[1:]:
        return GSHAS[GSHAS.index(ref[:-1]) - 1]
    if ref in GSHAS:
        return ref
    return fake_resolve(ref)


class GridFakes(Fakes):
    """Fakes over GRID: the reproducer fires (direct) from index `first` on, or stops firing
    (inverse) from `first` on. infra_once: shas whose first build raises BuildInfraError."""

    def __init__(self, first, direction="direct", infra_once=(), **kw):
        fire = {s: [(i >= first) == (direction == "direct")] for i, s in enumerate(GSHAS)}
        super().__init__(fire=fire, **kw)
        self.infra_once = set(infra_once)

    def ensure(self, sha, flavor=None):
        if sha in self.infra_once:
            self.infra_once.discard(sha)
            self.built.append(sha)
            raise builds.BuildInfraError("make", "", "", sha, "ENOSPC on the host")
        return super().ensure(sha, flavor)

    def kw(self):
        k = super().kw()
        k["resolve"] = grid_resolve
        return k


def _opts(**kw):
    kw.setdefault("grid", GRID)
    kw.setdefault("subject_of", lambda sha: f"subject of {sha[:7]}")
    return verify.Options(**kw)


def _write_claim(d, c):
    p = os.path.join(d, "claim.json")
    with open(p, "w") as f:
        json.dump(c, f)
    return p


class VerdictSchemaE2(unittest.TestCase):
    """verdict v1 (design-e2's 'v2' fields: e2-status 3.4 naming); rerun reads v0 and v1."""

    def _doc(self):
        c = claim(claimed={"fixed_by": "f1f1f1f"})
        m = verify.measure(c, verify.Options(branches=["fixed_by", "fixed_by^"]),
                           **Fakes(fire={SHAS["f1f1f1f^"]: [True]}).kw())
        return verdict.make_doc(c, json.dumps(c).encode(), m, verify.Options())

    def test_schema_v1_and_rerun_reads_v0_and_v1(self):
        d = self._doc()
        self.assertEqual(d["schema"], "pg_claim_gate/verdict/v1")
        self.assertEqual(verdict.VERDICT_SCHEMA, bisect_mod.VERDICT_SCHEMA_V1)
        for k in ("bisect", "negative_cache", "patch_backend"):
            self.assertIn(k, d["options"])
        with tempfile.TemporaryDirectory() as tmp:
            for schema in ("pg_claim_gate/verdict/v1", "pg_claim_gate/verdict/v0"):
                d2 = json.loads(json.dumps(d))
                d2["schema"] = schema
                d2.pop("signature", None)
                jp, _ = verdict.write(d2, tmp)                     # signed with the test key
                new, diff = verdict.rerun(jp, **Fakes(fire={SHAS["f1f1f1f^"]: [True]}).kw())
                self.assertEqual(diff, [], schema)
                self.assertEqual(new["schema"], "pg_claim_gate/verdict/v1")
                self.assertEqual(new["rerun_check"]["old_schema"], schema)
            for schema in ("pcg-verdict/v2", "pg_claim_gate/verdict/v2", None):
                d2 = dict(d, schema=schema)
                with open(jp, "w") as fh:
                    json.dump(d2, fh)
                with self.assertRaisesRegex(ValueError, "verdict/v0 or"):
                    verdict.rerun(jp, **Fakes().kw())

    def test_real_k1_v0_verdict_is_read(self):
        with open(os.path.join(BFX, "k1_observations.json")) as f:
            k1 = json.load(f)
        row = next(r for r in k1["rows"] if r["labels"] == ["fixed_by"])
        src = os.path.join(k1["source_root"], row["source"])
        with open(src, "rb") as f:
            raw = f.read()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), row["source_sha256"])
        old = json.loads(raw)
        self.assertEqual(old["schema"], "pg_claim_gate/verdict/v0")
        shas = {b["sha"] for b in old["builds"] if b.get("sha")}
        f = Fakes(fire={})
        f_kw = dict(f.kw(), resolve=lambda r: r if r in shas else fake_resolve(r))
        with tempfile.TemporaryDirectory() as tmp:
            jp = os.path.join(tmp, "verdict.json")
            with open(jp, "wb") as fh:
                fh.write(raw)
            new, diff = verdict.rerun(jp, trusted_regress=True, **f_kw)
        self.assertEqual(new["rerun_check"]["old_schema"], "pg_claim_gate/verdict/v0")
        self.assertTrue(diff)                    # signed with another key: never "SAME"
        self.assertIn(diff[0].split(":")[0], ("old verdict.json signature mismatch",
                                              "old verdict.json is no_key",
                                              "old verdict.json is unsigned"))
        self.assertEqual(sorted(s for s, _ in f.ran),
                         sorted(s for s in shas for _ in range(old["options"]["reps"])))


class BisectWiring(unittest.TestCase):
    """design-e2 4.5: check --bisect auto (direct, from measured bounds), the bisect command's
    document, and its rerun (replay + endpoints and final pair)."""

    def _wrong_blame_claim(self):
        # blame claimed at grid index 40; the reproducer really starts at 20
        return claim(claimed={"blame": GSHAS[40]})

    def _check(self, tmp, opts, fakes, c=None):
        c = c or self._wrong_blame_claim()
        return verdict.check(_write_claim(tmp, c), opts, **fakes.kw())

    def test_blame_wrong_reports_first_bad_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = GridFakes(20)
            d = self._check(tmp, _opts(bisect="auto",
                                       branches=["master", "blame", "blame^", GSHAS[0]]), f)
        bl = d["claimed_vs_measured"]["blame"]
        self.assertEqual(bl["status"], "WRONG")
        b = bl["bisect"]
        self.assertEqual(b["status"], "FOUND", b["why"])
        self.assertEqual(bl["first_bad_commit"], GSHAS[20])
        self.assertEqual((b["first"]["sha"], b["first"]["idx"]), (GSHAS[20], 20))
        self.assertEqual(b["first"]["subject"], f"subject of {GSHAS[20][:7]}")
        self.assertEqual((b["window"]["lo_idx"], b["window"]["hi_idx"]), (0, 39))
        self.assertEqual(b["direction"], "direct")
        self.assertLessEqual(b["steps_used"], 16)
        self.assertTrue(bisect_mod.replay_consistent(b, grid=GRID))
        self.assertTrue(bisect_mod.replay_consistent(b))
        # endpoints were the check's own builds: observed again, not built again
        self.assertEqual(len(f.built), len(set(f.built)))
        labs = {lab: x for x in d["builds"] for lab in x["labels"]}
        self.assertEqual(labs["bisect:blame:first"]["sha"], GSHAS[20])
        self.assertEqual(labs["bisect:blame:first^"]["verdict"], "NOT_REPRODUCED")
        self.assertIn("bisect:blame:lo", labs[GSHAS[0]]["labels"])
        # bisect-only builds never decide the headline
        hist = d["summary"]["historical"]
        self.assertFalse([k for k in hist if all(x.startswith("bisect:")
                                                for x in k.split(","))], hist)
        self.assertIn(f"blame bisect (direct) FOUND at {GSHAS[20][:12]}",
                      d["summary"]["headline"])
        self.assertNotIn("bisect is not in E1", json.dumps(d["not_run"]))

    def test_bisect_off_or_without_good_bound_is_not_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = self._check(tmp, _opts(branches=["master", "blame", "blame^", GSHAS[0]]),
                            GridFakes(20))
            self.assertEqual(d["claimed_vs_measured"]["blame"]["bisect"], "NOT RUN")
            self.assertIn("check --bisect auto was not requested", "\n".join(d["not_run"]))
            d = self._check(tmp, _opts(bisect="auto", branches=["master", "blame", "blame^"]),
                            GridFakes(20))
        bl = d["claimed_vs_measured"]["blame"]
        self.assertEqual(bl["bisect"], "NOT RUN: no measured good ancestor")
        self.assertIsNone(bl["first_bad_commit"])

    def test_bisect_infra_probe_is_remeasured_not_served_from_cache(self):
        # the first build of the first midpoint fails for a machine reason: the job retries
        # once, and the retry must measure again (a cached INFRA would abort the bisect)
        with tempfile.TemporaryDirectory() as tmp:
            f = GridFakes(20, infra_once={GSHAS[19]})
            d = self._check(tmp, _opts(bisect="auto",
                                       branches=["master", "blame", "blame^", GSHAS[0]]), f)
        b = d["claimed_vs_measured"]["blame"]["bisect"]
        self.assertEqual(b["status"], "FOUND", b["why"])
        self.assertEqual([st["obs"] for st in b["steps"] if st["sha"] == GSHAS[19]],
                         ["INFRA", "NR"])
        self.assertEqual(f.built.count(GSHAS[19]), 2)

    def test_bisect_command_document_and_rerun(self):
        c = claim(claimed={"fixed_by": GSHAS[37]})
        with tempfile.TemporaryDirectory() as tmp:
            cp = _write_claim(tmp, c)
            f = GridFakes(37, "inverse")
            d = verdict.bisect_doc(cp, _opts(), direction="inverse", good=GSHAS[63],
                                   bad=GSHAS[0], **f.kw())
            fu = d["claimed_vs_measured"]["fixed_upstream"]
            self.assertEqual(fu["bisect"]["status"], "FOUND")
            self.assertEqual(fu["first_fixed_commit"], GSHAS[37])
            self.assertEqual(d["bisect_request"]["calibrated"], False)
            self.assertEqual(sorted(x["labels"][0] for x in d["builds"]),
                             ["bisect:fixed_upstream:first", "bisect:fixed_upstream:first^",
                              "bisect:fixed_upstream:hi", "bisect:fixed_upstream:lo"])
            jp, _ = verdict.write(d, os.path.join(tmp, "out"))
            g = GridFakes(37, "inverse")
            new, diff = verdict.rerun(jp, grid=GRID, **g.kw())
            self.assertEqual(diff, [])
            plan = new["rerun_check"]["bisect"]
            self.assertEqual(plan["bisects"][0]["replay_consistent"], True)
            self.assertEqual(set(plan["bisects"][0]["remeasure"]),
                             {GSHAS[0], GSHAS[63], GSHAS[36], GSHAS[37]})
            self.assertEqual(sorted({s for s, _ in g.ran}),
                             sorted({GSHAS[0], GSHAS[63], GSHAS[36], GSHAS[37]}))
            # a forged step (re-signed: the signature does not catch an edit by the key holder)
            with open(jp) as fh:
                forged = json.load(fh)
            st = forged["claimed_vs_measured"]["fixed_upstream"]["bisect"]["steps"]
            last = next(x for x in st if x["idx"] == 37)          # the first NR, now "R"
            self.assertEqual(last["obs"], "NR")
            last["obs"], last["verdict"] = "R", "REPRODUCED"
            forged.pop("signature")
            jp2, _ = verdict.write(forged, os.path.join(tmp, "forged"))
            _new, diff = verdict.rerun(jp2, grid=GRID, **GridFakes(37, "inverse").kw())
            self.assertIn("replay_consistent false", "\n".join(diff))
            # the endpoints moved in reality: a re-measured point differs from its step
            _new, diff = verdict.rerun(jp, grid=GRID, **GridFakes(30, "inverse").kw())
            self.assertTrue(any(x.startswith("bisect fixed_upstream: ") and "step verdict" in x
                                for x in diff), diff)

    def test_bisect_rerun_of_trusted_document_needs_the_flag(self):
        c = claim(claimed={"fixed_by": GSHAS[37]},
                  reproducer={"kind": "sql", "mode": "regress", "steps": ["select 1/0;"]})
        with tempfile.TemporaryDirectory() as tmp:
            d = verdict.bisect_doc(_write_claim(tmp, c), _opts(trusted_regress=True),
                                   direction="inverse", good=GSHAS[63], bad=GSHAS[0],
                                   **GridFakes(37, "inverse").kw())
            # the bisect object holds the effective trust: this claim has no provenance, so
            # it is not exempt (E1.1 round 5, F2); the argv flag is in options and still
            # makes a rerun without it claim_refused
            self.assertFalse(d["claimed_vs_measured"]["fixed_upstream"]["bisect"]
                             ["trusted_regress"])
            self.assertTrue(d["options"]["trusted_regress"])
            jp, _ = verdict.write(d, tmp)
            f = GridFakes(37, "inverse")
            with self.assertRaisesRegex(ValueError, "^claim_refused"):
                verdict.rerun(jp, grid=GRID, **f.kw())
            self.assertEqual((f.built, f.ran), ([], []))           # nothing ran
            _new, diff = verdict.rerun(jp, grid=GRID, trusted_regress=True,
                                       **GridFakes(37, "inverse").kw())
            self.assertEqual(diff, [])

    def test_bisect_window_refs_must_be_published_and_on_the_grid(self):
        with tempfile.TemporaryDirectory() as tmp:
            cp = _write_claim(tmp, claim())
            for good, bad in (("HEAD", GSHAS[0]), (GSHAS[0], GSHAS[63])):
                with self.assertRaises(ValueError):
                    verdict.bisect_doc(cp, _opts(), direction="inverse", good=good, bad=bad,
                                       **GridFakes(5, "inverse").kw())


class BisectStep(unittest.TestCase):
    """bisect-step: git bisect run's exit contract (0 old, 1 new, 125 skip, 128 abort)."""

    def _args(self, cp, direction, sha):
        import argparse
        return argparse.Namespace(claim=cp, direction=direction, sha=sha, reps=None,
                                  flavor="cassert", build_timeout=880.0, quiet=True,
                                  trusted_regress=False, no_negative_cache=False)

    def test_exit_codes(self):
        self.assertEqual(cli.step_exit("direct", "R"), 1)
        self.assertEqual(cli.step_exit("direct", "NR"), 0)
        self.assertEqual(cli.step_exit("direct", "FA"), 0)
        self.assertEqual(cli.step_exit("inverse", "R"), 0)
        self.assertEqual(cli.step_exit("inverse", "NR"), 1)
        self.assertEqual(cli.step_exit("inverse", "FA"), 125)
        for d in ("direct", "inverse"):
            self.assertEqual(cli.step_exit(d, "SKIP"), 125)
            for o in ("INFRA", "FLAKY", "RES", "REFUSED"):
                self.assertEqual(cli.step_exit(d, o), 128, (d, o))
        with tempfile.TemporaryDirectory() as tmp:
            cp = _write_claim(tmp, claim())
            s = GSHAS[10]
            cases = [("direct", GridFakes(5), 1), ("direct", GridFakes(20), 0),
                     ("inverse", GridFakes(5, "inverse"), 1),
                     ("direct", GridFakes(5, fail={s: builds.BuildError("make", "x")}), 125),
                     ("direct", GridFakes(5, infra_once={s}), 128)]
            for d, fk, rc in cases:
                with contextlib.redirect_stdout(open(os.devnull, "w")):
                    got = cli._cmd_bisect_step(self._args(cp, d, s), measure_kw=fk.kw())
                self.assertEqual(got, rc, (d, rc))
            fk = Fakes(fire={s: [True, False, True]})
            with contextlib.redirect_stdout(open(os.devnull, "w")):
                got = cli._cmd_bisect_step(self._args(cp, "direct", s),
                                           measure_kw=dict(fk.kw(), resolve=grid_resolve))
            self.assertEqual(got, 128)                              # FLAKY is never a skip
            with contextlib.redirect_stdout(open(os.devnull, "w")):
                got = cli._cmd_bisect_step(self._args(cp, "direct", "HEAD"),
                                           measure_kw=GridFakes(5).kw())
            self.assertEqual(got, 128)                              # unpublished ref


def _k1_patch_case():
    """A real K1 fix diff whose base layout fixture exists."""
    with open(os.path.join(PFX, "index.json")) as f:
        idx = json.load(f)
    for d in idx["diffs"]:
        if d["file"].startswith("k1/") and os.path.exists(
                os.path.join(PFX, "layout", d["parent"][:12] + ".txt")):
            with open(os.path.join(PFX, d["file"]), "rb") as f:
                body = f.read()
            assert hashlib.sha256(body).hexdigest() == d["sha256"]
            with open(os.path.join(PFX, "layout", d["parent"][:12] + ".txt")) as f:
                layout = suites_mod.Layout.from_lines(f.read())
            return d, body, layout
    raise AssertionError("no K1 diff with a layout fixture")


class PatchItems(unittest.TestCase):
    """design-e2 6.7: patches items, gates, precedence, PatchedTarget, no L3 log text."""

    def setUp(self):
        self.case, self.body, self.layout = _k1_patch_case()
        self.base = self.case["parent"]
        self.tree = self.case["tree"]
        self.applied = []

    def apply(self, base, parts, *, pstate, origin=None):
        self.applied.append(base)
        return patches_mod.AppliedTree(base, self.tree)

    def resolve(self, ref):
        if ref in (self.base, self.case["commit"]):
            return ref
        return fake_resolve(ref)

    def fakes(self, base_fire=True, **kw):
        f = Fakes(fire={self.base: [base_fire]}, **kw)
        k = f.kw()
        k["resolve"] = self.resolve
        return f, k

    def claim(self, *entries):
        return claim(patches=list(entries))

    def entry(self, **kw):
        e = {"id": "p1", "branch": "master", "base": self.base, "format": "diff",
             "body": self.body.decode("utf-8")}
        e.update(kw)
        return e

    def check(self, c, opts=None, patched_build=None, base_fire=True, **extra):
        f, k = self.fakes(base_fire)
        with tempfile.TemporaryDirectory() as tmp:
            d = verdict.check(_write_claim(tmp, c), opts or verify.Options(branches=["master"]),
                              apply=self.apply, layout_of=lambda b: self.layout,
                              patched_build=patched_build, pstate=os.path.join(tmp, "ps"),
                              **dict(k, **extra))
        return d, f

    def test_gates_trust_and_precedence(self):
        c = self.claim(self.entry(id="ext", trust="external"),
                       self.entry(id="loc", trust="local"),
                       self.entry(id="up", trust="upstream",
                                  provenance={"commit": self.case["commit"]}),
                       {"branch": "master", "base": self.base, "body": self.body.decode()})
        with patched(patches_mod, "tree_of", lambda sha, origin=None: self.tree):
            d, f = self.check(c)
        items = {it["id"]: it for it in d["claimed_vs_measured"]["patches"]["items"]}
        self.assertEqual(items["ext"]["status"],
                         "UNTESTED(untrusted_patch_requires_isolated_backend)")
        self.assertEqual(items["p3"]["status"],
                         "UNTESTED(untrusted_patch_requires_isolated_backend)")   # E1 shape
        self.assertEqual(items["loc"]["status"],
                         "UNTESTED(local_patch_requires_patch_backend_local)")
        up = items["up"]
        self.assertEqual(up["status"], "INCONCLUSIVE(not_run)")          # no L3 this round
        self.assertEqual(up["apply"]["tree"], self.tree)
        self.assertEqual(up["reproducer"]["base_verdict"], "REPRODUCED")
        self.assertEqual(up["build"]["class"], "not_run")
        self.assertTrue(up["tests"]["selection"])
        self.assertTrue(all(x["why"] for x in up["tests"]["not_run"]))
        self.assertEqual(up["patch_digest"], patches_mod.patch_digest([self.body]))
        self.assertEqual(self.applied, [self.base])          # gated items never reach git
        self.assertEqual(d["claimed_vs_measured"]["patches"]["status"],
                         patches_mod.aggregate_status(list(items.values())))
        nr = "\n".join(d["not_run"])
        self.assertIn("patch up@master: INCONCLUSIVE(not_run) (L3 buildbox", nr)
        self.assertNotIn("patch verification is E2", json.dumps(d))
        # the base is a target of its own, labelled patch-base:<id>@<branch>
        self.assertIn("patch-base:up@master", [lab for b in d["builds"] for lab in b["labels"]])
        self.assertEqual(f.built.count(self.base), 1)
        # trust upstream is checked, not believed
        with patched(patches_mod, "tree_of", lambda sha, origin=None: "0" * 40):
            d, _ = self.check(self.claim(self.entry(trust="upstream",
                                                    provenance={"commit": self.case["commit"]})))
        self.assertEqual(d["claimed_vs_measured"]["patches"]["items"][0]["status"],
                         "UNTESTED(upstream_tree_not_published)")

    def test_backend_local_from_argv_and_base_not_reproduced(self):
        c = self.claim(self.entry(trust="local"))
        d, _ = self.check(c, verify.Options(branches=["master"], patch_backend="local"),
                          base_fire=False)
        it = d["claimed_vs_measured"]["patches"]["items"][0]
        self.assertEqual(it["status"], "UNTESTED(base_not_reproduced)")
        self.assertEqual(d["options"]["patch_backend"], "local")

    def _hostile_build(self, rc_class="build_failed", install=None):
        log = (b"secret-line-from-a-patched-Makefile\n" + builds._INFRA_MARKERS[0] + b"\n"
               + self._touched().encode() + b":12:3: error: expected ';'\n"
               + b"src/backend/other/elsewhere.c:9:1: error: forged by the patch\n")

        def pb(item, adm, base_entry):
            sec = {"ok": rc_class == "ok", "class": rc_class, "install_key": "pk",
                   "install_digest": None, "base_install_digest": "b" * 64,
                   "flags_digest": "f" * 64, "build_profile": "build/v0",
                   "ccache_mode": "disabled", "wall_s": 1.0, "log_sha256": "forged",
                   "base_built": True, "log_tail": log.decode(),
                   "sandbox": {"backend": "local", "landlock_abi": 10, "mountns": True,
                               "limits": {}, "output": log.decode()}}
            return {"build": sec, "log": log, "install": install}
        return pb, log

    def _touched(self):
        a = patches_mod.admit(patches_mod.Patch("x", "master", self.base, "diff", "local",
                                                (self.body,)))
        return a.files.touched[0]

    def test_no_l3_log_text_in_verdict(self):
        pb, log = self._hostile_build()
        d, _ = self.check(self.claim(self.entry(trust="local")),
                          verify.Options(branches=["master"], patch_backend="local"),
                          patched_build=pb)
        it = d["claimed_vs_measured"]["patches"]["items"][0]
        text = json.dumps(d)
        self.assertNotIn("secret-line", text)
        self.assertNotIn(builds._INFRA_MARKERS[0].decode(), text)
        self.assertNotIn("forged by the patch", text)
        self.assertNotIn("output", it["build"]["sandbox"])
        self.assertNotIn("log_tail", it["build"])
        self.assertEqual(it["build"]["log_sha256"], hashlib.sha256(log).hexdigest())
        self.assertEqual(it["build"]["diagnostics"],
                         [f"{self._touched()}:12:3: error: expected ';'"])
        self.assertTrue(it["build"]["patch_controlled_text"])
        self.assertTrue(it["patch_controlled_text"])
        self.assertEqual(it["status"], "DOES_NOT_BUILD")      # an infra marker is not infra

    def test_patched_target_measured_and_rerun_checks_tree(self):
        inst = builds.Install(sha=self.base, flavor="cassert", flags=[], flags_digest="pf",
                              prefix="/nonexistent/patched", bindir="/nonexistent/pbin",
                              regress_dir=None, contrib=[], install_digest="pd",
                              build_log="/x", lane="untrusted", meta={})
        pb, _log = self._hostile_build("ok", inst)
        runs = []

        def run_one(c, i, rep):
            runs.append(i.bindir)
            return result(i.bindir != "/nonexistent/pbin")           # fixed when patched
        c = self.claim(self.entry(trust="local"))
        opts = verify.Options(branches=["master"], patch_backend="local")
        f, k = self.fakes()
        k["run_one"] = run_one
        with tempfile.TemporaryDirectory() as tmp:
            cp = _write_claim(tmp, c)
            kw = dict(k, apply=self.apply, layout_of=lambda b: self.layout,
                      patched_build=pb, pstate=os.path.join(tmp, "ps"))
            d = verdict.check(cp, opts, **kw)
            it = d["claimed_vs_measured"]["patches"]["items"][0]
            self.assertEqual(it["reproducer"]["patched_verdict"], "NOT_REPRODUCED")
            self.assertEqual(it["status"], "INCONCLUSIVE(tests_not_run)")   # D4 strict
            self.assertTrue(it["fixes_reproducer"])
            pt = [b for b in d["builds"] if b.get("tree")]
            self.assertEqual([(b["sha"], b["tree"], b["labels"]) for b in pt],
                             [(self.base, self.tree, ["patch:p1@master"])])
            self.assertEqual(runs.count("/nonexistent/pbin"), 3)
            self.assertNotEqual(d["summary"]["state"], "NOT_REPRODUCED")   # not the headline
            self.assertEqual(d["patch_bytes"], {"p1": [base64.b64encode(self.body).decode()]})
            jp, _ = verdict.write(d, os.path.join(tmp, "out"))
            os.unlink(cp)                                  # rerun is self-contained
            runs.clear()
            f2, k2 = self.fakes()
            k2["run_one"] = run_one
            new, diff = verdict.rerun(jp, verify.Options(patch_backend="local"),
                                      **{**kw, **k2})
            self.assertEqual(diff, [])
            # the patched build is never re-measured from its sha: only master and the base
            self.assertEqual(sorted(f2.built), sorted([SHAS["master"], self.base]))
            self.assertEqual(runs.count("/nonexistent/pbin"), 3)
            # the embedded bytes no longer give the recorded tree P
            kw2 = {**kw, **self.fakes()[1], "run_one": run_one,
                   "apply": lambda b, p, **x: patches_mod.AppliedTree(b, "e" * 40)}
            _new, diff = verdict.rerun(jp, verify.Options(patch_backend="local"), **kw2)
            self.assertIn(f"patch p1@master: tree {self.tree[:12]} -> eeeeeeeeeeee", diff[0])
            # the backend comes from the rerun's argv, never from the document
            new, diff = verdict.rerun(jp, **{**kw, **self.fakes()[1], "run_one": run_one})
            self.assertEqual(new["claimed_vs_measured"]["patches"]["items"][0]["status"],
                             "UNTESTED(local_patch_requires_patch_backend_local)")
            self.assertTrue(diff)

    def test_patched_target_identity(self):
        items = [{"id": "a", "branch": "master", "base_sha": "1" * 40, "gate": None,
                  "apply": {"tree": "t" * 40}},
                 {"id": "b", "branch": "master", "base_sha": "1" * 40, "gate": None,
                  "apply": {"tree": "t" * 40}},
                 {"id": "c", "branch": "master", "base_sha": "1" * 40, "gate": None,
                  "apply": {"tree": "u" * 40}},
                 {"id": "d", "branch": "master", "base_sha": "1" * 40,
                  "gate": "UNTESTED(x)", "apply": {"tree": "v" * 40}}]
        ts = verify.plan_patched_targets(items)
        self.assertEqual([(t.key, t.labels) for t in ts],
                         [(("1" * 40, "t" * 40), ["patch:a@master", "patch:b@master"]),
                          (("1" * 40, "u" * 40), ["patch:c@master"])])
        # never the same build as the plain sha, and never through the trusted build path
        # (acquire_sha is stubbed: even a broken guard must not reach the real build layer)
        calls = []

        def forbid(*a, **k):
            calls.append(a)
            raise AssertionError("a patched target reached acquire_sha")
        for hold in (None, lambda i: contextlib.nullcontext()):
            with patched(builds, "acquire_sha", forbid), \
                    patched(builds, "ensure_install", forbid), \
                    self.assertRaisesRegex(ValueError, "never go through"):
                verify.measure(claim(), verify.Options(), targets=ts[:1],
                               run_one=Fakes().run_one, resolve=fake_resolve, hold=hold)
        self.assertEqual(calls, [])


class AcquirePath(unittest.TestCase):
    """WP5 interface: the default build path is builds.acquire_sha (held from the cache check
    to the end of the runs), and --no-negative-cache reaches it."""

    def test_measure_holds_through_acquire_sha(self):
        events, kws = [], []

        @contextlib.contextmanager
        def acquire_sha(sha, **kw):
            kws.append(kw)
            events.append(("enter", sha))
            try:
                yield install(sha)
            finally:
                events.append(("exit", sha))

        def run_one(c, inst, rep):
            events.append(("run", inst.sha))
            return result(True)
        with patched(builds, "acquire_sha", acquire_sha), \
                patched(builds, "ensure_install", None), patched(builds, "hold", None):
            m = verify.measure(claim(), verify.Options(branches=["master"],
                                                       negative_cache=False),
                               run_one=run_one, resolve=fake_resolve)
        s = SHAS["master"]
        self.assertEqual(events, [("enter", s)] + [("run", s)] * 3 + [("exit", s)])
        self.assertEqual(kws[0]["negative_cache"], False)
        self.assertEqual(m.builds[0]["verdict"], "REPRODUCED")

    def test_cached_negative_is_recorded(self):
        err = builds.BuildError("make", "x")
        err.cached = True
        f = Fakes(fail={SHAS["master"]: err})
        m = verify.measure(claim(), verify.Options(branches=["master"]), **f.kw())
        self.assertTrue(m.builds[0]["cached_negative"])
        self.assertEqual(bisect_mod.classify(m.builds[0]), "SKIP")

    def test_cli_flags_reach_options(self):
        seen = {}

        def fake_check(path, opts, **kw):
            seen["check"] = opts
            raise ValueError("stop")

        def fake_rerun(path, opts, trusted_regress=False, **kw):
            seen["rerun"] = (opts, trusted_regress)
            raise ValueError("stop")
        with patched(verdict, "check", fake_check), patched(verdict, "rerun", fake_rerun), \
                contextlib.redirect_stderr(open(os.devnull, "w")):
            self.assertEqual(cli.main(["check", "c.json", "--bisect", "auto",
                                       "--patch-backend", "local", "--no-negative-cache",
                                       "--grid-tip", "abc1234"]), 2)
            self.assertEqual(cli.main(["rerun", "v.json", "--no-negative-cache"]), 2)
        o = seen["check"]
        self.assertEqual((o.bisect, o.patch_backend, o.negative_cache, o.grid_tip),
                         ("auto", "local", False, "abc1234"))
        o, tr = seen["rerun"]
        self.assertEqual((o.patch_backend, o.negative_cache, tr), (None, False, False))


class ClaimValidationE2(unittest.TestCase):
    """claim.schema.json gains the WP6 and WP9 fragments; isolation rules run in validation."""

    def _spec(self, name):
        with open(os.path.join(SPFX, "index.json")) as f:
            idx = json.load(f)
        row = next(r for r in idx["files"] if r["path"].endswith("/" + name)
                   and r["sha"].startswith("31f89191ff7b"))
        with open(os.path.join(SPFX, row["file"]), "rb") as f:
            raw = f.read()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), row["sha256"])
        return raw.decode()

    def test_isolation_claims_validate_with_judge_permutations(self):
        text = self._spec("fk-deadlock2.spec")
        c = claim(reproducer={"kind": "isolation", "spec": text, "judge_permutations": [0, 10]},
                  oracle={"kind": "error_present", "sqlstate": "40P01"})
        self.assertEqual(verify.validate_claim(c), [])
        for bad, why in (([11], "judge_permutations"), ([-1], "minimum"), ([], "fewer"),
                         ([1, 1], "distinct")):
            c["reproducer"]["judge_permutations"] = bad
            errs = verify.validate_claim(c)
            self.assertTrue(errs and any(why in e for e in errs), (bad, errs))
        c["reproducer"]["judge_permutations"] = [0]
        c["reproducer"]["spec"] = text + "\nstep s9 { select 1;"     # unterminated block
        self.assertTrue(verify.validate_claim(c))
        c = claim(reproducer={"kind": "sql", "steps": ["select 1;"], "judge_permutations": [0]})
        self.assertIn("only for kind isolation", "\n".join(verify.validate_claim(c)))
        c = claim(reproducer={"kind": "isolation"})
        self.assertIn("needs the spec text", "\n".join(verify.validate_claim(c)))
        bomb = self._spec("prepared-transactions.spec")
        c = claim(reproducer={"kind": "isolation", "spec": bomb, "mode": "regress"})
        self.assertIn("permutations", "\n".join(verify.validate_claim(c)))

    def test_schema_carries_the_patch_fragment(self):
        with open(os.path.join(PFX, "schema.json")) as f:
            frag = json.load(f)
        with open(verify.SCHEMA_PATH) as f:
            schema = json.load(f)
        items = schema["properties"]["patches"]["items"]
        self.assertEqual(set(items["properties"]),
                         set(frag["patches"]["items"]["properties"]))
        self.assertEqual(set(items["properties"]["provenance"]["properties"]),
                         set(patches_mod.PROVENANCE_KEYS))
        self.assertEqual(items["properties"]["trust"]["enum"], list(patches_mod.TRUSTS))
        self.assertEqual(schema["properties"]["reproducer"]["properties"]
                         ["judge_permutations"],
                         json.load(open(os.path.join(SPFX, "schema.json")))["schema"])
        ok = claim(patches=[{"branch": "master", "body": "x"},
                            {"id": "a", "branch": "REL_18_STABLE", "format": "mbox",
                             "trust": "local", "file": {"path": "a.mbox", "sha256": "0" * 64},
                             "provenance": {"msgid": "m", "commit": "abc1234"}}])
        self.assertEqual(verify.validate_claim(ok), [])
        for bad in ({"branch": "", "body": "x"}, {"branch": "m", "body": "x", "trust": "me"},
                    {"branch": "m", "body": "x", "trust_me": True},
                    {"branch": "m", "file": {"path": "a"}}):
            self.assertTrue(verify.validate_claim(claim(patches=[bad])), bad)
        with tempfile.TemporaryDirectory() as tmp:          # one body source (load_patches)
            two = claim(patches=[{"branch": "m", "body": "x", "body_b64": "eA=="}])
            self.assertIn("$.patches", "\n".join(verify.validate_claim(two, tmp)))


class CrossPackageE2(unittest.TestCase):
    """Cross-package open issues closed by WP10."""

    def test_k3e2_apply_probe_never_uses_origin_objects(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "pcg_k3e2_build", os.path.join(ROOT, "calib", "k3e2_build.py"))
        k3 = importlib.util.module_from_spec(spec)
        sys.path.insert(0, os.path.join(ROOT, "calib"))
        try:
            spec.loader.exec_module(k3)
        finally:
            sys.path.remove(os.path.join(ROOT, "calib"))
        envs = []

        def run(args, **kw):
            envs.append(kw.get("env") or {})
            return subprocess.CompletedProcess(args, 1, b"", b"stop")
        origin = builds._origin()
        with tempfile.TemporaryDirectory() as w, \
                patched(patches_mod, "_mirror_objects",
                        lambda o, p: os.path.join(p, "mirror", "objects")), \
                patched(subprocess, "run", run):
            k3.apply_probe("0" * 40, [b""], w, pstate=os.path.join(w, "ps"))
        alt = envs[-1]["GIT_ALTERNATE_OBJECT_DIRECTORIES"]
        self.assertNotIn(os.path.realpath(os.path.join(origin, ".git", "objects")),
                         {os.path.realpath(alt)})
        self.assertEqual(alt, os.path.join(w, "ps", "mirror", "objects"))
        self.assertEqual(envs[-1]["GIT_OBJECT_DIRECTORY"], os.path.join(w, "ps", "objects"))

    def test_k1e2_grid_record_matches_grid_module(self):
        with open(os.path.join(ROOT, "calib", "k1e2", "selection.json")) as f:
            g = json.load(f)["grid"]
        with tempfile.TemporaryDirectory() as tmp:
            gr = grid_mod.load_grid(g["root"], g["tip"], cache_dir=tmp)    # origin, read-only
        self.assertTrue(gr.root.startswith(g["root"][:12]))
        self.assertTrue(gr.root.startswith(verify.REGISTERED_GRID_ROOT))
        self.assertEqual(gr.n, 10621)
        rec = {k: v for k, v in g.items() if k in ("sha256", "n", "shas", "count")}
        self.assertEqual(rec.get("sha256"), gr.sha256, sorted(g))

    def test_need_lives_in_sched(self):
        from pg_claim_gate import sched
        self.assertIs(bisect_mod.Need, sched.Need)
        self.assertEqual(sched.Need.__module__, "pg_claim_gate.sched")

    def test_variant_driver_records_subtest_failures(self):
        import importlib.util
        with tempfile.TemporaryDirectory() as tmp:
            env_home = os.environ.get("PCG_HOME")
            os.environ["PCG_HOME"] = os.path.join(tmp, "home")
            try:
                spec = importlib.util.spec_from_file_location(
                    "pcg_variant_t", os.path.join(ROOT, "calib", "negatives", "variant.py"))
                v = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(v)
            finally:
                if env_home is None:
                    os.environ.pop("PCG_HOME")
                else:
                    os.environ["PCG_HOME"] = env_home
            self.assertTrue(v.NEG_HOME.startswith(tmp))
            root = os.path.join(tmp, "root")
            os.makedirs(os.path.join(root, "t"))
            open(os.path.join(root, "t", "__init__.py"), "w").close()
            with open(os.path.join(root, "t", "test_x.py"), "w") as f:
                f.write("import unittest\nclass X(unittest.TestCase):\n"
                        "    def test_sub(self):\n"
                        "        with self.subTest(k=1):\n            self.assertTrue(False)\n"
                        "    def test_ok(self):\n        pass\n")
            r = v.run_unittest(root, ["t.test_x"], out_json=os.path.join(tmp, "o.json"),
                               timeout_s=120)
        self.assertEqual(v.failing(r), ["t.test_x.X.test_sub"])
        self.assertEqual(v.passing(r), ["t.test_x.X.test_ok"])
        self.assertIn("calib/k3e2", [c.replace(os.sep, "/") for c in v.COPY])

    def test_gitignore_allowlists_e2_sets(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(ROOT, ".gitignore")) as f, \
                    open(os.path.join(tmp, ".gitignore"), "w") as g:
                g.write(f.read())
            r = subprocess.run(["git", "init", "-q", tmp], capture_output=True, timeout=60)
            if r.returncode:
                self.skipTest(f"NOT RUN: git init in a tmp dir failed here: {r.stderr[:200]}")
            want = {"calib/k3e2/selection.json": False, "calib/k3e2/cases/a.json": False,
                    "calib/k3e2/patches/a.diff": False, "calib/k2/claims/a.json": False,
                    "calib/k2/recorded/a.out": False, "calib/k1e2/selection.json": False,
                    "calib/k1e2/cases/a.json": False, "calib/k2/mails/a.eml": True,
                    "calib/k3e2/runs/x": True, "calib/k1e2/runs/x": True}
            got = {}
            for p in want:
                r = subprocess.run(["git", "-C", tmp, "check-ignore", "-q", "--no-index", p],
                                   capture_output=True, timeout=60)
                got[p] = r.returncode == 0
        self.assertEqual(got, want)
