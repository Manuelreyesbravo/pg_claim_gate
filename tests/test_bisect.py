# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Tests for pg_claim_gate.bisect (WP7, design-e2 4.3-4.6). Pure: no build, no run.

The fake observer only replays real per-build verdict entries on a synthetic monotone grid:
tests/fixtures/bisect/k1_observations.json holds every build row of the 236 K1 verdict.json
files (source path + sha256 each, re-derived by test_fixture_rows_trace_to_sources), and
hard_observations.json the rows of three hardening runs for the reasons K1 never produced
(nondeterministic, build_infra, claim_refused). Classes no real run has produced yet
(build_failed, build_timeout, bad_ref, FLAKY(k/n), resource) are produced at test time by the
real verify.measure / verify.build_verdict code with the failure injected, never typed in."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pg_claim_gate import bisect, builds, grid, oracles, verify  # noqa: E402

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "bisect")


def _load(name):
    with open(os.path.join(FIX, name)) as f:
        return json.load(f)


K1 = _load("k1_observations.json")
HARD = _load("hard_observations.json")
ROWS = K1["rows"]


def _entry(row: dict) -> dict:
    e = {k: row[k] for k in ("sha", "labels", "verdict", "reason", "build_error_class",
                             "fired", "n")}
    e["install"] = dict(row["install"]) if row["install"] else None
    return e


def _pick(rows, pred):
    out = [r for r in rows if pred(r)]
    assert out, "no fixture row for a predicate"
    return out


KIND_ROWS = {
    "R": _pick(ROWS, lambda r: r["verdict"] == "REPRODUCED"),
    "NR": _pick(ROWS, lambda r: r["verdict"] == "NOT_REPRODUCED"),
    "FA": _pick(ROWS, lambda r: r["reason"] == "feature_absent"),
    "SKIP": _pick(ROWS, lambda r: r["reason"] in ("setup_error", "not_run")),
    "RES": _pick(ROWS, lambda r: r["reason"] == "timeout"),
    "FLAKY": _pick(HARD["rows"], lambda r: r["reason"] == "nondeterministic"),
    "INFRA": _pick(HARD["rows"], lambda r: r["build_error_class"] == "build_infra"),
    "REFUSED": _pick(HARD["rows"], lambda r: r["build_error_class"] == "claim_refused"),
}


def synth(n: int) -> grid.Grid:
    shas = tuple(hashlib.sha1(f"synthetic-grid-{i}".encode()).hexdigest() for i in range(n))
    return grid.Grid(shas[0], shas[-1], shas)


G = synth(1 << 14 | 1 + 64)                  # 16449 shas: windows up to 2^14 + extra room


class Observer:
    """kind_at(idx) -> one of KIND_ROWS; replays the next real row of that kind."""

    def __init__(self, kind_at):
        self.kind_at, self.used, self.needs = kind_at, {}, []

    def __call__(self, need):
        self.needs.append(need)
        k = self.kind_at(need.idx)
        i = self.used.get(k, 0)
        self.used[k] = i + 1
        rows = KIND_ROWS[k]
        return _entry(rows[i % len(rows)])


def monotone(direction, t, extra=None, fa_below=None):
    extra = dict(extra or {})

    def kind(i):
        if i in extra:
            return extra[i]
        if direction == "inverse":
            return "R" if i < t else "NR"
        if fa_below is not None and i < fa_below:
            return "FA"
        return "NR" if i < t else "R"
    return kind


def job(direction, lo, hi, **kw):
    spec_kw = {k: kw.pop(k) for k in ("cap", "bound_moves", "reps") if k in kw}
    return bisect.BisectJob(bisect.BisectSpec(direction, lo, hi, **spec_kw), G, **kw)


def go(direction, lo, hi, kind_at, **kw):
    obs = Observer(kind_at)
    res = bisect.run_job(job(direction, lo, hi, **kw), obs)
    return res, obs


def probes(res):
    return [s["idx"] for s in res["steps"]]


# ------------------------------------------------------------------ verify-produced entries
def _k1_claim():
    src = os.path.join(K1["source_root"], ROWS[0]["source"])
    with open(src) as f:
        return json.load(f)["claim"]["document"]


def verify_entries() -> dict:
    """Per-build entries written by the real verify.measure with each build failure injected
    (ensure raises), plus build_verdict over real OracleOutcome objects."""
    claim = _k1_claim()
    fails = {"a" * 40: builds.BuildError("compile", "tail", "/x.log", "a" * 40),
             "b" * 40: builds.BuildTimeout("compile", "", "/x.log", "b" * 40),
             "c" * 40: builds.BuildInfraError("compile", "", "/x.log", "c" * 40, "ENOSPC"),
             "d" * 40: ValueError("not a published ref")}

    def ensure(sha, **kw):
        raise fails[sha]
    targets = [verify.Target(["fixed_by"], [s], s) for s in fails]
    m = verify.measure(claim, verify.Options(reps=1, trusted_regress=True), ensure=ensure,
                       targets=targets)
    out = {e["build_error_class"]: e for e in m.builds}
    refused = verify.measure(claim, verify.Options(reps=1), ensure=ensure,
                             targets=[verify.Target(["fixed_by"], ["a" * 40], "a" * 40)])
    out["claim_refused"] = refused.builds[0]
    oc = oracles.OracleOutcome
    v, r = verify.build_verdict([oc(True, "symptom", ""), oc(False, "symptom", ""),
                                 oc(True, "symptom", "")])
    out["flaky"] = {"verdict": v, "reason": r, "build_error_class": ""}
    v, r = verify.build_verdict([oc(None, "none", "", reason="resource")])
    out["resource"] = {"verdict": v, "reason": r, "build_error_class": ""}
    return out


class Fixtures(unittest.TestCase):

    def test_fixture_rows_trace_to_sources(self):
        spec = importlib.util.spec_from_file_location("capture", os.path.join(FIX,
                                                                            "capture.py"))
        cap = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cap)
        self.assertEqual(K1["files"], 236)
        self.assertEqual(len({r["source"] for r in ROWS}), 236)
        checked = 0
        for doc, root in ((K1, K1["source_root"]), (HARD, "")):
            by_src = {}
            for r in doc["rows"]:
                by_src.setdefault(r["source"], []).append(r)
            for src, rows in by_src.items():
                path = os.path.join(root, src) if root else src
                if not os.path.exists(path):
                    self.skipTest(f"source {path} not present")
                self.assertEqual(cap.rows_of(path, src), rows, src)
                checked += 1
        self.assertEqual(checked, 239)


class Classify(unittest.TestCase):

    def test_classify_maps_hardened_reasons(self):
        want = {"R": "R", "NR": "NR", "FA": "FA", "SKIP": "SKIP", "RES": "RES",
                "FLAKY": "FLAKY", "INFRA": "INFRA", "REFUSED": "REFUSED"}
        for kind, rows in KIND_ROWS.items():
            for r in rows:
                self.assertEqual(bisect.classify(_entry(r)), want[kind], r["source"])
        v = verify_entries()
        self.assertEqual(bisect.classify(v["build_failed"]), "SKIP")
        self.assertEqual(v["build_timeout"]["verdict"], "INCONCLUSIVE(timeout)")
        self.assertEqual(bisect.classify(v["build_timeout"]), "INFRA")      # not RES
        self.assertEqual(bisect.classify(v["build_infra"]), "INFRA")
        self.assertEqual(v["bad_ref"]["verdict"], "INCONCLUSIVE(setup_error)")
        self.assertEqual(bisect.classify(v["bad_ref"]), "INFRA")            # never a skip
        self.assertEqual(bisect.classify(v["claim_refused"]), "REFUSED")
        self.assertRegex(v["flaky"]["verdict"], r"^FLAKY\(2/3\)$")
        self.assertEqual(bisect.classify(v["flaky"]), "FLAKY")
        self.assertEqual(bisect.classify(v["resource"]), "RES")
        # unknown text fails closed (never a skip)
        for e in ({"verdict": "INCONCLUSIVE(whatever)"}, {"verdict": "?"},
                  {"verdict": "REPRODUCED", "build_error_class": "new_class"}):
            self.assertEqual(bisect.classify(e), "INFRA")

    def test_schema_v1_and_rerun_accepts_v0_v1(self):
        self.assertEqual(bisect.VERDICT_SCHEMA_V1, "pg_claim_gate/verdict/v1")
        with open(os.path.join(K1["source_root"], ROWS[0]["source"])) as f:
            doc = json.load(f)
        self.assertEqual(doc["schema"], "pg_claim_gate/verdict/v0")
        self.assertTrue(bisect.schema_accepted(doc))
        self.assertTrue(bisect.schema_accepted(dict(doc, schema="pg_claim_gate/verdict/v1")))
        for s in ("pcg-verdict/v2", "pg_claim_gate/verdict/v2", None):
            self.assertFalse(bisect.schema_accepted(dict(doc, schema=s)))
            with self.assertRaises(ValueError):
                bisect.rerun_plan(dict(doc, schema=s), trusted_regress=True)


class Engine(unittest.TestCase):

    def test_inverse_exact_on_monotone_all_offsets(self):
        for t in range(1, 1025):
            res, obs = go("inverse", 0, 1024, monotone("inverse", t))
            self.assertEqual(res["status"], "FOUND", t)
            self.assertEqual(res["first"]["idx"], t)
            self.assertEqual(res["first"]["sha"], G.at(t))
            self.assertEqual(res["boundary"], "strict")
            self.assertLessEqual(res["steps_used"], 12)
            idxs = probes(res)
            self.assertIn(t, idxs)
            self.assertIn(t - 1, idxs)                    # both X^ and X observed
        for t in (1, 190, 379, 380):                       # a short (non-dyadic) window
            res, _ = go("inverse", 0, 380, monotone("inverse", t))
            self.assertEqual((res["status"], res["first"]["idx"]), ("FOUND", t))
        for t in range(1, 65):
            res, _ = go("direct", 0, 64, monotone("direct", t))
            self.assertEqual((res["status"], res["first"]["idx"]), ("FOUND", t))

    def test_direct_fa_old_side_flagged(self):
        # FA all the way to the transition: the last old observation is FA; round r30b: a
        # feature boundary is PRESENT_SINCE (bisect/v2), never FOUND
        res, _ = go("direct", 0, 1024, monotone("direct", 700, fa_below=700))
        self.assertEqual((res["status"], res["first"]["idx"], res["boundary"]),
                         ("PRESENT_SINCE", 700, "feature"))
        # NR between the feature and the transition: strict
        res, _ = go("direct", 0, 1024, monotone("direct", 700, fa_below=300))
        self.assertEqual((res["status"], res["first"]["idx"], res["boundary"]),
                         ("FOUND", 700, "strict"))
        # inverse treats FA as a skip, never as old or new
        res, _ = go("inverse", 0, 1024, monotone("inverse", 700, extra={512: "FA"}))
        self.assertEqual((res["status"], res["first"]["idx"]), ("FOUND", 700))
        self.assertIn(G.at(512), res["skipped"])

    def test_bound_moves_f_free(self):
        moves = set()
        for t in (600, 700, 900):
            kind = monotone("inverse", t, extra={i: "FA" for i in range(300)})
            res, _ = go("inverse", 0, 1024, kind)
            self.assertEqual((res["status"], res["first"]["idx"]), ("FOUND", t))
            moves.add(json.dumps(res["window"]["moves"]))
        self.assertEqual(len(moves), 1)                   # the move does not depend on t
        self.assertEqual(json.loads(moves.pop())[0]["to_idx"], 512)
        # a move that passes the transition ends in BOUNDS_INVALID, after 2 moves
        res, _ = go("inverse", 0, 1024,
                    monotone("inverse", 400, extra={i: "FA" for i in range(300)}))
        self.assertEqual((res["status"], res["reason"], res["bounds_obs"]),
                         ("BOUNDS_INVALID", "lo", "NR"))
        self.assertEqual([m["to_idx"] for m in res["window"]["moves"]], [512, 768])

    def test_skip_order_deterministic(self):
        kind = monotone("inverse", 600, extra={i: "SKIP" for i in (512, 513, 511, 514)})
        a, _ = go("inverse", 0, 1024, kind)
        b, _ = go("inverse", 0, 1024, kind)
        self.assertEqual(probes(a)[:7], [0, 1024, 512, 513, 511, 514, 510])
        self.assertEqual(probes(a), probes(b))
        self.assertEqual((a["status"], a["first"]["idx"]), ("FOUND", 600))
        self.assertEqual(a["skipped"], [G.at(i) for i in (512, 513, 511, 514)])

    def test_skip_straddle_ambiguous(self):
        t = 30
        kind = monotone("inverse", t, extra={i: "SKIP" for i in range(27, 34)})
        res, _ = go("inverse", 0, 64, kind, cap=64)
        self.assertEqual(res["status"], "AMBIGUOUS")
        r = res["range"]
        self.assertTrue(r["lo_idx"] < t <= r["hi_idx"])
        inner = {G.at(i) for i in range(r["lo_idx"] + 1, r["hi_idx"])}
        self.assertTrue(inner <= set(res["skipped"]))
        self.assertIsNone(res["first"])

    def test_cap_counts_cached_probes(self):
        self.assertTrue(all(r["install"]["cached"] for r in ROWS))   # every K1 probe cached
        res, _ = go("inverse", 0, 1 << 14, monotone("inverse", 9000))
        self.assertEqual((res["status"], res["first"]["idx"]), ("FOUND", 9000))
        self.assertEqual((res["steps_used"], res["builds_used"]), (16, 0))
        res, obs = go("inverse", 0, 1 << 14, monotone("inverse", 9000, extra={8192: "SKIP"}))
        self.assertEqual(res["status"], "BUDGET")
        self.assertEqual((res["steps_used"], res["builds_used"]), (16, 0))
        self.assertEqual(len(obs.needs), 16)

    def test_infra_retried_then_aborted(self):
        state = {"n": 0}

        def once(i):
            if i == 512 and state["n"] == 0:
                state["n"] = 1
                return "INFRA"
            return monotone("inverse", 700)(i)
        res, _ = go("inverse", 0, 1024, once)
        self.assertEqual((res["status"], res["first"]["idx"]), ("FOUND", 700))
        self.assertEqual([s["obs"] for s in res["steps"] if s["idx"] == 512], ["INFRA", "R"])
        self.assertEqual(res["steps_used"], len(set(probes(res))))
        res, obs = go("inverse", 0, 1024, monotone("inverse", 700, extra={512: "INFRA"}))
        self.assertEqual((res["status"], res["reason"]), ("ABORTED", "infra_at"))
        self.assertEqual(res["at"]["idx"], 512)
        self.assertEqual(probes(res), [0, 1024, 512, 512])
        self.assertEqual(res["skipped"], [])

    def test_refused_claim_aborts(self):
        res, _ = go("inverse", 0, 1024, lambda i: "REFUSED")
        self.assertEqual((res["status"], res["reason"], probes(res)),
                         ("ABORTED", "claim_refused", [0]))

    def test_flaky_stops_not_skipped(self):
        res, _ = go("inverse", 0, 1024, monotone("inverse", 700, extra={512: "FLAKY"}))
        self.assertEqual((res["status"], res["reason"], res["at"]["idx"]),
                         ("STOPPED", "flaky_at", 512))
        self.assertEqual(probes(res), [0, 1024, 512])
        self.assertEqual(res["skipped"], [])
        flaky = verify_entries()["flaky"]                  # FLAKY(2/3) from build_verdict
        j = job("inverse", 0, 1024)
        for e in (_entry(KIND_ROWS["R"][0]), _entry(KIND_ROWS["NR"][0]), flaky):
            n = j.need()
            j.feed(n, bisect.classify(e), e)
        self.assertEqual((j.result()["status"], j.need()), ("STOPPED", None))

    def test_resource_stops(self):
        res, _ = go("direct", 0, 1024, monotone("direct", 300, extra={512: "RES"}))
        self.assertEqual((res["status"], res["reason"], res["at"]["idx"]),
                         ("STOPPED", "resource_at", 512))

    def test_bounds_invalid_both_R(self):
        res, _ = go("inverse", 0, 1024, lambda i: "R")
        self.assertEqual((res["status"], res["reason"], res["bounds_obs"]),
                         ("BOUNDS_INVALID", "hi", "R"))
        self.assertEqual([(m["side"], m["to_idx"]) for m in res["window"]["moves"]],
                         [("hi", 512), ("hi", 256)])
        self.assertIsNone(res["first"])
        res, _ = go("direct", 0, 1024, lambda i: "R")
        self.assertEqual((res["status"], res["reason"]), ("BOUNDS_INVALID", "lo"))

    def test_bounds_invalid_both_NR(self):
        res, _ = go("inverse", 0, 1024, lambda i: "NR")
        self.assertEqual((res["status"], res["reason"], res["bounds_obs"]),
                         ("BOUNDS_INVALID", "lo", "NR"))
        self.assertIsNone(res["first"])
        res, _ = go("direct", 0, 1024, lambda i: "NR")
        self.assertEqual((res["status"], res["reason"]), ("BOUNDS_INVALID", "hi"))

    def test_never_probes_outside_window(self):
        for lo, hi in ((100, 1124), (0, 64), (5000, 5380)):
            for t in range(lo + 1, hi + 1, max(1, (hi - lo) // 37)):
                for extra in ({}, {(lo + hi) // 2: "SKIP", (lo + hi) // 2 + 1: "SKIP"},
                              {i: "FA" for i in range(lo, lo + (hi - lo) // 3)}):
                    res, obs = go("inverse", lo, hi, monotone("inverse", t, extra=extra))
                    self.assertTrue(all(lo <= n.idx <= hi for n in obs.needs), (lo, hi, t))

    def test_window_too_large_refused(self):
        j = job("direct", 0, (1 << 14) + 1)
        self.assertIsNone(j.need())
        res = j.result()
        self.assertEqual((res["status"], res["reason"], res["steps_used"]),
                         ("BOUNDS_INVALID", "window_too_large", 0))
        self.assertIsNotNone(job("direct", 0, 1 << 14).need())

    def test_unpublished_bound_refused(self):
        def fake_resolve(ref):                 # what builds.resolve does for these refs
            if ref in ("HEAD", "my-local-branch", "master@{1}"):
                raise ValueError(f"{ref!r} is not a published ref")
            return ref
        for bad in ("HEAD", "my-local-branch", "master@{1}"):
            with self.assertRaises(ValueError):
                bisect.window_from_refs(G, "inverse", good=G.at(9), bad=bad,
                                        resolve=fake_resolve)
        with self.assertRaises(ValueError):            # published but off the grid
            bisect.window_from_refs(G, "inverse", good=G.at(9), bad="e" * 40,
                                    resolve=fake_resolve)
        with self.assertRaises(ValueError):            # bounds in the wrong order
            bisect.window_from_refs(G, "inverse", good=G.at(1), bad=G.at(9),
                                    resolve=fake_resolve)
        self.assertEqual(bisect.window_from_refs(G, "inverse", good=G.at(9), bad=G.at(1),
                                                 resolve=fake_resolve), (1, 9))
        self.assertEqual(bisect.window_from_refs(G, "direct", good=G.at(1), bad=G.at(9),
                                                 resolve=fake_resolve), (1, 9))
        origin = builds._origin()
        if os.path.isdir(os.path.join(origin, ".git")):
            for bad in ("HEAD", "HEAD~1", "master@{1}"):   # the real resolve refuses them
                with self.assertRaises(ValueError):
                    bisect.window_from_refs(G, "inverse", good=G.at(9), bad=bad)

    def test_steering_flag(self):
        kind = monotone("inverse", 700)
        hits = ["reads server_version_num"]
        res, _ = go("inverse", 0, 1024, kind, steering=hits)
        self.assertEqual((res["status"], res["steering_risk"]), ("FLIPS_AT", True))
        self.assertEqual(res["first"]["idx"], 700)
        res, _ = go("inverse", 0, 1024, kind, steering=hits, trusted_regress=True)
        self.assertEqual((res["status"], res["steering_risk"]), ("FOUND", True))
        res, _ = go("inverse", 0, 1024, kind)
        self.assertEqual((res["status"], res["steering_risk"]), ("FOUND", False))

    def test_steered_found_is_flips_at(self):
        hits = ["reads version()"]
        for tr in (False, True):
            lab = {"bug": {"verdict": "REPRODUCED"}, "clean": {"verdict": "NOT_REPRODUCED"}}
            cap = __import__("pg_claim_gate.psqlguard").psqlguard.steering_policy(
                hits, trusted_regress=tr)["cap"]
            cc = verify._commit_check(lab, "x", "x^", bug_at="bug", clean_at="clean",
                                      kind="fixed_by", steering=hits, cap=cap)
            res, _ = go("inverse", 0, 1024, monotone("inverse", 77), steering=hits,
                        trusted_regress=tr)
            self.assertEqual(res["status"] == "FLIPS_AT", cc["status"] == "FLIPS_AT")
            self.assertEqual(res["status"], "FOUND" if tr else "FLIPS_AT")
            self.assertTrue(res["steering_risk"])

    def test_trusted_regress_never_from_document(self):
        src = os.path.join(K1["source_root"], ROWS[0]["source"])
        with open(src) as f:
            doc = json.load(f)                           # real K1 verdict, regress-mode claim
        res, _ = go("inverse", 0, 1024, monotone("inverse", 700), trusted_regress=True)
        self.assertTrue(res["trusted_regress"])
        doc = dict(doc, schema=bisect.VERDICT_SCHEMA_V1)
        doc["claimed_vs_measured"] = dict(doc["claimed_vs_measured"])
        doc["claimed_vs_measured"]["fixed_by"] = dict(doc["claimed_vs_measured"]["fixed_by"],
                                                      bisect=res)
        plan = bisect.rerun_plan(doc)                   # no argv flag
        self.assertEqual((plan["status"], plan["bisects"]), ("claim_refused", []))
        plan = bisect.rerun_plan(doc, trusted_regress=True)
        self.assertEqual((plan["status"], plan["trusted_regress"]), ("ok", True))
        self.assertTrue(plan["bisects"][0]["replay_consistent"])
        # the options flag alone, and a default-mode claim with no flag anywhere
        claim = json.loads(json.dumps(doc["claim"]["document"]))
        claim["reproducer"]["mode"] = "default"
        claim.setdefault("oracle", {})["compare"] = "exact"
        d2 = dict(doc, claim=dict(doc["claim"], document=claim),
                  options=dict(doc["options"], trusted_regress=True))
        d2["claimed_vs_measured"] = {"fixed_by": {"bisect": dict(res, trusted_regress=False)}}
        self.assertEqual(bisect.rerun_plan(d2)["status"], "claim_refused")
        d3 = dict(d2, options=dict(doc["options"]))
        self.assertEqual(bisect.rerun_plan(d3)["status"], "ok")
        # a job never takes the flag from a document value (strings, None)
        for v in ("true", 1, None):
            with self.assertRaises(ValueError):
                job("inverse", 0, 1024, trusted_regress=v)
            with self.assertRaises(ValueError):
                bisect.rerun_plan(doc, trusted_regress=v)

    def test_replay_consistent_detects_tamper(self):
        kind = monotone("inverse", 600, extra={512: "SKIP", 640: "INFRA"})
        res, _ = go("inverse", 0, 1024, kind)
        self.assertEqual(res["status"], "ABORTED")
        res, _ = go("inverse", 0, 1024, monotone("inverse", 600, extra={512: "SKIP"}),
                    steering=["reads version()"])
        self.assertTrue(bisect.replay_consistent(res))
        self.assertTrue(bisect.replay_consistent(res, grid=G))

        def t(f, with_grid=False):
            r = json.loads(json.dumps(res))
            f(r)
            return bisect.replay_consistent(r, grid=G if with_grid else None)
        self.assertFalse(t(lambda r: r["steps"][3].update(obs="NR", verdict="NOT_REPRODUCED")))
        self.assertFalse(t(lambda r: r["steps"][3].update(obs="NR")))      # obs != verdict
        # a sha edited consistently is only visible against the grid itself
        self.assertFalse(t(lambda r: r["steps"][4].update(sha="f" * 40), with_grid=True))
        self.assertFalse(t(lambda r: r["steps"][4].update(sha=r["steps"][0]["sha"])))
        self.assertFalse(t(lambda r: r["steps"].pop(5)))
        self.assertFalse(t(lambda r: r["steps"].reverse()))
        self.assertFalse(t(lambda r: r["first"].update(idx=599)))
        self.assertFalse(t(lambda r: r.update(status="FOUND")))
        self.assertFalse(t(lambda r: r.update(trusted_regress=True)))      # FLIPS_AT -> FOUND
        self.assertFalse(t(lambda r: r.update(steps_used=3)))
        self.assertFalse(t(lambda r: r.update(builds_used=1)))
        self.assertFalse(t(lambda r: r["skipped"].clear()))
        self.assertFalse(t(lambda r: r["window"].update(lo_idx=1)))
        self.assertFalse(t(lambda r: r.pop("steps")))
        other = synth(G.n + 1)
        self.assertFalse(bisect.replay_consistent(res, grid=other))

    def test_rerun_replays_identical_steps(self):
        kind = monotone("direct", 333, extra={256: "SKIP"}, fa_below=100)
        a, _ = go("direct", 0, 1024, kind)
        b, _ = go("direct", 0, 1024, kind)
        self.assertEqual(a, b)
        self.assertEqual([(s["sha"], s["obs"]) for s in a["steps"]],
                         [(s["sha"], s["obs"]) for s in b["steps"]])
        self.assertTrue(bisect.replay_consistent(a, grid=G))
        doc = {"schema": bisect.VERDICT_SCHEMA_V0, "options": {},
               "claim": {"document": {"reproducer": {"mode": "default"}}},
               "claimed_vs_measured": {"blame": {"bisect": a}}}
        plan = bisect.rerun_plan(doc, grid=G)
        self.assertEqual(plan["status"], "ok")
        self.assertFalse(bisect.rerun_plan(doc, grid=synth(G.n + 1))["bisects"][0][
            "replay_consistent"])
        self.assertEqual(plan["bisects"][0]["remeasure"],
                         [G.at(0), G.at(1024), G.at(332), G.at(333)])


def _git_ok() -> str:
    """'' when a tmp git repository can be made and bisected here, else the reason."""
    if shutil.which("git") is None:
        return "no git binary"
    try:
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run(["git", "-C", d, "init", "-q"], capture_output=True, timeout=30,
                               env=_git_env(d))
            return "" if r.returncode == 0 else "git init failed: " + r.stderr.decode()[:200]
    except (OSError, subprocess.SubprocessError) as e:
        return f"git init failed: {e}"


def _git_env(home):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, HOME=home,
               GIT_AUTHOR_NAME="synthetic", GIT_AUTHOR_EMAIL="synthetic@invalid",
               GIT_COMMITTER_NAME="synthetic", GIT_COMMITTER_EMAIL="synthetic@invalid",
               GIT_AUTHOR_DATE="2000-01-01T00:00:00Z", GIT_COMMITTER_DATE="2000-01-01T00:00:00Z")
    return env


GIT_WHY = _git_ok()


@unittest.skipIf(GIT_WHY, f"NOT RUN: {GIT_WHY}")
class GitBisect(unittest.TestCase):

    def test_engine_matches_git_bisect_order_without_skips(self):
        """A synthetic linear repo in a tmp dir (no network, the origin untouched). On dyadic
        windows (the registered aligned windows) the commits git bisect checks out are exactly
        the engine's interior probes, in order; on other windows every git step with an even
        candidate count equals the engine's midpoint, and odd counts are git's tie-break."""
        n = 65
        with tempfile.TemporaryDirectory() as d:
            env = _git_env(d)

            def g(*a):
                r = subprocess.run(["git", "-C", d, "-c", "core.hooksPath=/dev/null", *a],
                                   capture_output=True, text=True, timeout=30, env=env)
                if r.returncode != 0:
                    raise AssertionError(f"git {a}: {r.stderr[:300]}")
                return r.stdout.strip()
            g("init", "-q")
            for i in range(n):
                g("commit", "-q", "--allow-empty", "-m", f"c{i}")
            shas = g("rev-list", "--reverse", "HEAD").split()
            idx = {s: i for i, s in enumerate(shas)}
            sg = grid.Grid(shas[0], shas[-1], tuple(shas))
            cases, dyadic, even_steps = 0, 0, set()
            for lo, hi in ((0, 2), (0, 3), (0, 5), (3, 10), (0, 16), (1, 32), (1, 33), (0, 64),
                           (7, 40)):
                for t in range(lo + 1, hi + 1):
                    g("bisect", "start", "--term-old=old", "--term-new=new",
                      shas[hi], shas[lo])
                    seq, first = [], None
                    for _ in range(20):               # bounded: never loops forever
                        i = idx[g("rev-parse", "HEAD")]
                        seq.append(i)
                        out = g("bisect", "new" if i >= t else "old")
                        if "is the first" in out:     # "<sha> is the first 'new' commit"
                            first = idx[out.split()[0]]
                            break
                    g("bisect", "reset")
                    j = bisect.BisectJob(bisect.BisectSpec("direct", lo, hi), sg)
                    res = bisect.run_job(j, lambda need: _entry(
                        KIND_ROWS["R" if need.idx >= t else "NR"][0]))
                    self.assertEqual(res["first"]["idx"], t)
                    self.assertEqual(first, t, (lo, hi, t))
                    # git halves the candidates (lo, hi]; with an even count the halving
                    # commit is unique and equals the engine's (lo + hi) // 2; with an odd
                    # count git breaks the tie by its own walk order (floor or ceil seen)
                    a, b = lo, hi
                    for i in seq:
                        if (b - a) % 2 == 0:
                            self.assertEqual(i, (a + b) // 2, (lo, hi, t))
                            even_steps.add((a, b))
                        else:
                            self.assertIn(i, ((a + b) // 2, (a + b + 1) // 2), (lo, hi, t))
                        a, b = (a, i) if i >= t else (i, b)
                    if (hi - lo) & (hi - lo - 1) == 0:     # dyadic window (design 7.3, D5)
                        self.assertEqual(probes(res)[2:], seq, (lo, hi, t))
                        dyadic += 1
                    cases += 1
            self.assertGreater(cases, 100)
            self.assertGreater(dyadic, 100)
            self.assertGreater(len(even_steps), 20)


if __name__ == "__main__":
    unittest.main()
