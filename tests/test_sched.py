# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Tests for pg_claim_gate.sched and calib/e2_run.py (WP8, design-e2 9.2-9.7). Pure: no build,
no cluster, no sandbox. The fake executor replays real per-build verdict entries
(tests/fixtures/bisect/k1_observations.json and hard_observations.json, WP7's fixtures, each
row with its source and sha256) on a synthetic monotone grid, with real cost samples
(tests/fixtures/sched/costs.json: install wall_s from inst/*/.pcg-install.json, check runs_s
from K1 verdict.json files, captured by tests/fixtures/sched/capture.py). The install dict of a
check is the fake build's (synthetic grid shas, synthetic install digest); verdict, reason,
build class, fired and n come from the real row unchanged."""
from __future__ import annotations

import glob
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "calib"))
from pg_claim_gate import bisect, grid, sched  # noqa: E402

import e2_run  # noqa: E402

FIX = os.path.join(ROOT, "tests", "fixtures")
GiB = 1 << 30


def rd(path: str, binary: bool = False):
    with open(path, "rb" if binary else "r") as f:
        return f.read()


def wr(path: str, data) -> None:
    with open(path, "wb" if isinstance(data, bytes) else "w") as f:
        f.write(data)


def _load(*p):
    with open(os.path.join(FIX, *p)) as f:
        return json.load(f)


K1 = _load("bisect", "k1_observations.json")["rows"]
HARD = _load("bisect", "hard_observations.json")["rows"]
COSTS = _load("sched", "costs.json")
KIND_ROWS = {
    "R": [r for r in K1 if r["verdict"] == "REPRODUCED"],
    "NR": [r for r in K1 if r["verdict"] == "NOT_REPRODUCED"],
    "FA": [r for r in K1 if r["reason"] == "feature_absent"],
    "SKIP": [r for r in K1 if r["reason"] in ("setup_error", "not_run")],
    "INFRA": [r for r in HARD if r["build_error_class"] == "build_infra"],
}
FD = KIND_ROWS["R"][0]["install"]["flags_digest"]


def _h(*parts) -> int:
    return int(hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:8], 16)


def synth(n: int) -> grid.Grid:
    shas = tuple(hashlib.sha1(f"synthetic-grid-{i}".encode()).hexdigest() for i in range(n))
    return grid.Grid(shas[0], shas[-1], shas)


G = synth(2100)


def claim_sha(name: str) -> str:
    return hashlib.sha256(f"claim-{name}".encode()).hexdigest()


def monotone(t: int):
    """Inverse truth: R before t (bug present), NR from t on (fixed)."""
    return lambda idx: "R" if idx < t else "NR"


class FakeExecutor:
    """build(need, tree) / check(need, outcome) / release(outcome). Remembers installs like
    the cache does (a second build of a sha is a hit), checks that every check runs while its
    install is held, and replays a real row chosen by hash of (claim, sha)."""

    def __init__(self, truth: dict, *, precached=(), infra_once=(), on_check=None,
                 events=None):
        self.truth, self.on_check = truth, on_check
        self.built = set(precached)
        self.infra_once = set(infra_once)
        self.builds, self.checks, self.released = [], [], []
        self.held: set[int] = set()
        self.violations: list[str] = []
        self.events = events if events is not None else []
        self.lock = threading.Lock()

    def build(self, need, tree):
        with self.lock:
            cached = need.sha in self.built
            self.built.add(need.sha)
            self.builds.append((need.sha, tree, cached))
            self.events.append(("build", need.idx))
            handle = object()
            self.held.add(id(handle))
        b = COSTS["builds"][_h("b", need.sha) % len(COSTS["builds"])]
        inst = {"sha": need.sha, "flags_digest": FD, "install_digest":
                hashlib.sha256(f"synthetic-install-{need.sha}".encode()).hexdigest()}
        return sched.BuildOutcome(ok=True, install=inst, handle=handle, cached=cached,
                                  build_s=0.0 if cached else float(b["wall_s"]))

    def check(self, need, outcome):
        with self.lock:
            if id(outcome.handle) not in self.held:
                self.violations.append(f"check of {need.sha[:8]} without a held install")
            key = (need.claim_sha256, need.idx)
            if key in self.infra_once:
                self.infra_once.discard(key)
                kind = "INFRA"
            else:
                kind = self.truth[need.claim_sha256](need.idx)
            self.checks.append(sched.check_key(need))
            self.events.append(("check", need.idx))
            n_checks = len(self.checks)
        rows = KIND_ROWS[kind]
        row = rows[_h(need.claim_sha256, need.sha) % len(rows)]
        e = {k: row[k] for k in ("labels", "verdict", "reason", "build_error_class", "fired",
                                 "n")}
        e["sha"] = need.sha
        e["install"] = (dict(outcome.install, cached=outcome.cached) if row.get("install")
                        else None)
        c = COSTS["checks"][_h("c", need.claim_sha256, need.sha) % len(COSTS["checks"])]
        e["runs_s"] = float(c["runs_s"])
        if self.on_check:
            self.on_check(n_checks)
        return e

    def release(self, outcome):
        with self.lock:
            if id(outcome.handle) not in self.held:
                self.violations.append("release of an install that is not held")
            self.held.discard(id(outcome.handle))
            self.released.append(id(outcome.handle))


def inv_job(name, lo, hi, *, claim=None, cap=16):
    spec = bisect.BisectSpec(direction="inverse", lo=lo, hi=hi, cap=cap)
    return bisect.BisectJob(spec, G, claim_sha256=claim or claim_sha(name), id=name)


def gate_ok():
    return sched.MemoryGate(read=lambda: 16 * GiB, sleep=lambda s: None)


class Tmp(unittest.TestCase):
    def setUp(self):
        base = os.environ.get("PCG_SCHED_TMP") or None
        self.tmp = tempfile.mkdtemp(prefix="pcg-sched-", dir=base)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.n = 0

    def journal(self, name="j"):
        self.n += 1
        return sched.Journal(os.path.join(self.tmp, f"{name}.jsonl")).open()

    def sched_(self, jobs, ex, j, **kw):
        kw.setdefault("gate", gate_ok())
        kw.setdefault("verdict_dir", os.path.join(self.tmp, "checks"))
        return sched.Scheduler(jobs, ex, j, campaign_sha256=kw.pop("csha", "c" * 64), **kw)


# ============================================================================ elevator
class Elevator(Tmp):
    def _run(self, precached=()):
        idxs = [40, 60, 70, 10, 100]
        jobs = [sched.MatrixJob(f"m{i}", [G.at(i)], claim_sha256=claim_sha(f"m{i}"), grid=G)
                for i in idxs]
        truth = {claim_sha(f"m{i}"): monotone(1000) for i in idxs}
        ex = FakeExecutor(truth, precached=[G.at(i) for i in precached])
        j = self.journal()
        s = self.sched_(jobs, ex, j, heads={"rg-master-cassert": 50})
        s.run(threaded=False)
        j.close()
        return [G.idx(sha) for sha, _, _ in ex.builds], ex

    def test_elevator_shortest_seek(self):
        # pure rule: distance from HEAD, ties to the newer sha, off-grid last, cold = newest
        self.assertEqual(sched.pick_nearest([("a", 40), ("b", 60)], 50), "b")
        self.assertEqual(sched.pick_nearest([("a", 45), ("b", 60)], 50), "a")
        self.assertEqual(sched.pick_nearest([("x", -1), ("a", 900)], 50), "a")
        self.assertEqual(sched.pick_nearest([("a", 3), ("b", 7)], None), "b")
        self.assertIsNone(sched.pick_nearest([], 5))
        # through the scheduler: HEAD 50, needs 40 60 70 10 100; each fresh build moves HEAD
        order, ex = self._run()
        self.assertEqual(order, [60, 70, 100, 40, 10])
        self.assertEqual(ex.violations, [])
        # a cache hit does not move the tree HEAD (nothing was checked out)
        order, _ = self._run(precached=[60])
        self.assertEqual(order, [60, 40, 70, 100, 10])

    def test_order_changes_time_not_results(self):
        def campaign(head, threaded, workers):
            jobs = [inv_job("a", 0, 1024), inv_job("b", 512, 1536), inv_job("c", 1024, 2048),
                    sched.TwoPointJob("tp", bug_at=G.at(700), clean_at=G.at(900),
                                      claim_sha256=claim_sha("a"), grid=G)]
            truth = {claim_sha("a"): monotone(801), claim_sha("b"): monotone(1300),
                     claim_sha("c"): monotone(1025)}
            ex = FakeExecutor(truth)
            j = self.journal()
            s = self.sched_(jobs, ex, j, heads={"rg-master-cassert": head},
                            check_workers=workers)
            r = s.run(threaded=threaded)
            j.close()
            self.assertEqual(ex.violations, [])
            return sched.strip_cost(r), [b[0] for b in ex.builds]
        ref, order0 = campaign(0, False, 1)
        for head, threaded, workers in ((2000, False, 1), (1000, True, 3), (None, True, 1)):
            r, order = campaign(head, threaded, workers)
            self.assertEqual(r, ref, (head, threaded, workers))
        self.assertNotEqual(order0, campaign(2000, False, 1)[1])   # the order did change
        self.assertEqual(ref["a"]["status"], "FOUND")
        self.assertEqual(ref["a"]["first"]["idx"], 801)


# ============================================================================ sharing
class Sharing(Tmp):
    def test_shared_probe_built_once(self):
        # two claims, one block: endpoints and upper levels of the search are shared
        jobs = [inv_job("x", 0, 1024), inv_job("y", 0, 1024)]
        truth = {claim_sha("x"): monotone(337), claim_sha("y"): monotone(345)}
        ex = FakeExecutor(truth)
        j = self.journal()
        s = self.sched_(jobs, ex, j)
        r = s.run(threaded=False)
        j.close()
        self.assertEqual((r["x"]["first"]["idx"], r["y"]["first"]["idx"]), (337, 345))
        calls = {}
        for sha, _, _ in ex.builds:
            calls[sha] = calls.get(sha, 0) + 1
        self.assertEqual(max(calls.values()), 1, "a sha was built twice")
        sx = {st["sha"] for st in r["x"]["steps"]}
        sy = {st["sha"] for st in r["y"]["steps"]}
        self.assertGreaterEqual(len(sx & sy), 3)                # lo, hi and the first midpoint
        self.assertEqual(set(calls), sx | sy)
        self.assertEqual(len(ex.checks), len(r["x"]["steps"]) + len(r["y"]["steps"]))
        # every check ran while its install was held; every build was released once
        self.assertEqual(ex.violations, [])
        self.assertEqual(len(ex.released), len(ex.builds))
        self.assertEqual(ex.held, set())
        # threaded: the same results, and still one fresh build per sha
        ex2 = FakeExecutor(truth)
        j2 = self.journal("t")
        r2 = self.sched_([inv_job("x", 0, 1024), inv_job("y", 0, 1024)], ex2, j2).run()
        j2.close()
        self.assertEqual(sched.strip_cost(r2), sched.strip_cost(r))
        fresh = [sha for sha, _, cached in ex2.builds if not cached]
        self.assertEqual(len(fresh), len(set(fresh)))
        self.assertEqual(ex2.violations, [])

    def test_shared_check_dedup(self):
        c = claim_sha("same")
        jobs = [inv_job("p", 0, 1024, claim=c), inv_job("q", 0, 1024, claim=c)]
        ex = FakeExecutor({c: monotone(600)})
        j = self.journal()
        s = self.sched_(jobs, ex, j)
        r = s.run(threaded=False)
        self.assertEqual(len(ex.checks), len(set(ex.checks)), "a check ran twice")
        self.assertEqual(len(ex.checks), r["p"]["steps_used"])
        obs = [x for x in j.records if x["type"] == "obs"]
        self.assertEqual(len(obs), 2 * len(ex.checks))           # both jobs journaled
        by_key = {}
        for x in obs:
            by_key.setdefault(x["obs"]["check"], []).append(x)
        self.assertTrue(all(len(v) == 2 and v[0]["obs"] == v[1]["obs"]
                            for v in by_key.values()))
        self.assertEqual(sched.strip_cost(r["p"]["steps"]), sched.strip_cost(r["q"]["steps"]))
        j.close()
        # a later job of the same claim is served from the journal, with no new check
        j = sched.Journal(j.path).open()
        tp = sched.TwoPointJob("tp", bug_at=G.at(0), clean_at=G.at(1024), claim_sha256=c,
                               grid=G)
        jobs = [inv_job("p", 0, 1024, claim=c), inv_job("q", 0, 1024, claim=c), tp]
        ex3 = FakeExecutor({c: monotone(600)})
        s3 = self.sched_(jobs, ex3, j)
        s3.replay()
        r3 = s3.run(threaded=False)
        j.close()
        self.assertEqual(ex3.checks, [])
        self.assertEqual(s3.calls["cached"], 2)
        self.assertEqual([p["obs"] for p in r3["tp"]["points"]], ["R", "NR"])

    def test_infra_not_served_from_cache(self):
        c = claim_sha("infra")
        ex = FakeExecutor({c: monotone(300)}, infra_once=[(c, 0)])
        j = self.journal()
        r = self.sched_([inv_job("i", 0, 1024, claim=c)], ex, j).run(threaded=False)
        j.close()
        k0 = [k for k in ex.checks if G.at(0) in k]
        self.assertEqual(len(k0), 2)                      # the retry got a new check
        self.assertEqual(r["i"]["status"], "FOUND")
        self.assertEqual([st["obs"] for st in r["i"]["steps"][:2]], ["INFRA", "R"])


class Lanes(Tmp):
    def test_untrusted_lane_and_slots(self):
        c = claim_sha("lane")
        mk = lambda: [sched.MatrixJob("t", [G.at(5)], claim_sha256=c, grid=G),   # noqa: E731
                      sched.MatrixJob("p", [G.at(5)], claim_sha256=c, grid=G, kind="patched")]
        j = self.journal()
        with self.assertRaises(ValueError):                  # no untrusted worker
            self.sched_(mk(), FakeExecutor({c: monotone(9)}), j).run(threaded=False)
        j.close()
        for threaded in (False, True):
            ex = FakeExecutor({c: monotone(9)})
            j = self.journal(f"u{threaded}")
            r = self.sched_(mk(), ex, j, untrusted=True).run(threaded=threaded)
            j.close()
            lanes = sorted((sha == G.at(5), tree) for sha, tree, _ in ex.builds)
            self.assertEqual(lanes, [(True, "rg-master-cassert"), (True, "untrusted")])
            self.assertEqual(len(ex.checks), 2)              # kind is part of the check key
            self.assertEqual(r["p"]["points"][0]["obs"], "R")
        with self.assertRaises(ValueError):                  # 2 trees + untrusted > 2 slots
            sched.Scheduler([], None, None, trees=("rg-master-cassert", "rg-master-cassert-b"),
                            untrusted=True)


# ============================================================================ journal
class JournalResume(Tmp):
    def campaign_jobs(self):
        return [inv_job("a", 0, 1024), inv_job("b", 0, 1024),
                inv_job("c", 1024, 2048),
                sched.TwoPointJob("tp", bug_at=G.at(5), clean_at=G.at(1500),
                                  claim_sha256=claim_sha("c"), grid=G)]

    TRUTH = {claim_sha("a"): monotone(100), claim_sha("b"): monotone(901),
             claim_sha("c"): monotone(1400)}

    def test_journal_resume_idempotent(self):
        ref_ex = FakeExecutor(self.TRUTH)
        jr = self.journal("ref")
        ref = self.sched_(self.campaign_jobs(), ref_ex, jr).run(threaded=False)
        jr.close()
        # interrupted: stop after 9 checks (the stop lets running work finish and journal)
        j = self.journal("run")
        holder = {}
        ex1 = FakeExecutor(self.TRUTH, on_check=lambda n: n == 9 and holder["s"].request_stop())
        s1 = holder["s"] = self.sched_(self.campaign_jobs(), ex1, j)
        s1.run(threaded=False)
        self.assertTrue(s1.stopping)
        done1 = [k for k, v in s1.jobs.items() if v.need() is None]
        j.close()
        jb = sched.Journal(j.path).open()
        before = list(jb.records)
        jb.close()
        journaled = {x["obs"]["check"] for x in before if x["type"] == "obs"}
        self.assertEqual(len(journaled), 9)
        # resume: replay, then only the missing checks run
        j = sched.Journal(j.path).open()
        ex2 = FakeExecutor(self.TRUTH)
        s2 = self.sched_(self.campaign_jobs(), ex2, j)
        rp = s2.replay()
        self.assertEqual(rp["finished"], len(done1))
        r2 = s2.run(threaded=False)
        j.close()
        self.assertEqual(set(ex2.checks) & journaled, set())
        self.assertEqual(sched.strip_cost(r2), sched.strip_cost(ref))
        # a second resume: nothing to do, no new observation, the same results
        lines = rd(j.path, True)
        j = sched.Journal(j.path).open()
        ex3 = FakeExecutor(self.TRUTH)
        s3 = self.sched_(self.campaign_jobs(), ex3, j)
        s3.replay()
        r3 = s3.run(threaded=False)
        j.close()
        after = rd(j.path, True)
        self.assertEqual((ex3.builds, ex3.checks), ([], []))
        self.assertTrue(after.startswith(lines))
        new = [json.loads(x) for x in after[len(lines):].splitlines()]
        self.assertEqual([x["type"] for x in new], ["start"])
        self.assertEqual(r3, r2)
        # replay alone is deterministic: two fresh replays give the same results
        rs = []
        for _ in range(2):
            jj = sched.Journal(j.path).open()
            ss = self.sched_(self.campaign_jobs(), FakeExecutor(self.TRUTH), jj)
            ss.replay()
            rs.append(ss.results())
            jj.close()
        self.assertEqual(rs[0], rs[1])
        self.assertEqual(rs[0], r3)

    def _ref_journal(self):
        j = self.journal("ref")
        self.sched_(self.campaign_jobs(), FakeExecutor(self.TRUTH), j).run(threaded=False)
        j.close()
        return j.path

    def _replay(self, path, **kw):
        j = sched.Journal(path).open()
        try:
            s = self.sched_(self.campaign_jobs(), FakeExecutor(self.TRUTH), j, **kw)
            return s.replay()
        finally:
            j.close()

    def test_journal_refuses_tampering(self):
        path = self._ref_journal()
        lines = rd(path).splitlines(True)
        obs_i = [i for i, x in enumerate(lines) if '"type":"obs"' in x]
        # an observed sha edited
        t = list(lines)
        rec = json.loads(t[obs_i[3]])
        rec["need"]["sha"] = G.at(7)
        t[obs_i[3]] = json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n"
        wr(path + ".1", "".join(t))
        with self.assertRaises(sched.JournalError):
            self._replay(path + ".1")
        # a duplicated record (seq repeats)
        t = list(lines)
        t.insert(obs_i[2] + 1, lines[obs_i[2]])
        wr(path + ".2", "".join(t))
        with self.assertRaises(sched.JournalError):
            self._replay(path + ".2")
        # a bad line in the middle is refused; only a torn LAST line is cut
        t = list(lines)
        t[obs_i[1]] = t[obs_i[1]][:40] + "\n"
        wr(path + ".3", "".join(t))
        with self.assertRaises(sched.JournalError):
            self._replay(path + ".3")
        # --trusted-regress must equal the earlier runs'
        with self.assertRaises(sched.JournalError):
            self._replay(path, trusted_regress=True)
        # a duplicated INFRA record: its need equals the retry's need, only seq tells them
        # apart (accepted, it would turn one INFRA into two and abort the bisect)
        c = claim_sha("a")
        j = self.journal("infra")
        self.sched_([inv_job("a", 0, 1024)], FakeExecutor(self.TRUTH, infra_once=[(c, 0)]),
                    j).run(threaded=False)
        j.close()
        t = rd(j.path).splitlines(True)
        i = next(k for k, x in enumerate(t) if '"obs":"INFRA"' in x)
        wr(j.path + ".4", "".join(t[:i + 1] + [t[i]]))          # killed right after it
        jj = sched.Journal(j.path + ".4").open()
        try:
            with self.assertRaises(sched.JournalError):
                self.sched_([inv_job("a", 0, 1024)], FakeExecutor(self.TRUTH), jj).replay()
        finally:
            jj.close()

    def test_torn_last_line_cut(self):
        path = self._ref_journal()
        good = rd(path, True)
        with open(path, "ab") as f:
            f.write(b'{"type":"obs","job":"a","se')             # a write cut by power loss
        j = sched.Journal(path).open()
        self.assertEqual(j.torn_bytes, 27)
        j.close()
        self.assertEqual(rd(path, True), good)
        self._replay(path)

    def test_write_ahead_and_fsync(self):
        j = self.journal()
        job = inv_job("w", 0, 1024)
        s = self.sched_([job], FakeExecutor({claim_sha("w"): monotone(10)}), j)
        n_before = job.need()
        calls = []
        real = os.fsync
        with mock.patch.object(sched.os, "fsync", side_effect=lambda fd: (calls.append(fd),
                                                                         real(fd))):
            j.append({"type": "note"})
        self.assertEqual(calls, [j.fd])
        # the first observation's journal write fails: the job must not have moved
        real_append = j.append

        def failing(rec):
            if rec.get("type") == "obs":
                raise OSError(28, "No space left on device")
            real_append(rec)
        with mock.patch.object(j, "append", side_effect=failing):
            with self.assertRaises(OSError):
                s.run(threaded=False)
        self.assertEqual([r["type"] for r in j.records], ["note", "start"])
        self.assertEqual(job.need(), n_before)
        self.assertEqual(job.steps, [])
        j.close()

    def test_one_runner_per_journal(self):
        j = self.journal()
        with self.assertRaises(sched.JournalError):
            sched.Journal(j.path).open()
        j.close()
        sched.Journal(j.path).open().close()


# ============================================================================ memory gate
class Memory(Tmp):
    def test_memory_gate_blocks(self):
        events = []
        reads = iter([3.9 * GiB, 3.99 * GiB, 4 * GiB, 1.4 * GiB, 1.5 * GiB])

        def read():
            v = int(next(reads))
            events.append(("read", v))
            return v
        gate = sched.MemoryGate(read=read, sleep=lambda s: events.append(("sleep", s)))
        job = sched.MatrixJob("m", [G.at(5)], claim_sha256=claim_sha("m"), grid=G)
        ex = FakeExecutor({claim_sha("m"): monotone(10)}, events=events)
        j = self.journal()
        self.sched_([job], ex, j, gate=gate).run(threaded=False)
        j.close()
        self.assertEqual([e[0] for e in events],
                         ["read", "sleep", "read", "sleep", "read", "build",
                          "read", "sleep", "read", "check"])
        self.assertEqual([e[1] for e in events if e[0] == "sleep"], [30.0] * 3)
        self.assertEqual(sched.BUILD_MIN_AVAIL, 4 * GiB)
        self.assertEqual(sched.CHECK_MIN_AVAIL, int(1.5 * GiB))
        # unreadable MemAvailable blocks; a stop while blocked builds nothing
        stop = {"n": 0}

        def sleeper(s):
            stop["n"] += 1
        g2 = sched.MemoryGate(read=lambda: None, sleep=sleeper)
        self.assertFalse(g2.admit(1, stopping=lambda: stop["n"] >= 2))
        ex2 = FakeExecutor({claim_sha("m"): monotone(10)})
        j2 = self.journal("b")
        s2 = self.sched_([sched.MatrixJob("m", [G.at(5)], claim_sha256=claim_sha("m"),
                                          grid=G)], ex2, j2,
                         gate=sched.MemoryGate(read=lambda: 2 * GiB,
                                               sleep=lambda s: s2.request_stop("t")))
        s2.run(threaded=True)
        j2.close()
        self.assertEqual(ex2.builds, [])

    def test_mem_available_parse(self):
        v = sched.mem_available()                     # the real /proc/meminfo, read only
        self.assertIsInstance(v, int)
        self.assertGreater(v, 0)
        p = os.path.join(self.tmp, "mi")
        with open("/proc/meminfo") as f:
            real = f.read()
        wr(p, "".join(x for x in real.splitlines(True) if not x.startswith("MemAvailable:")))
        self.assertIsNone(sched.mem_available(p))
        self.assertIsNone(sched.mem_available(os.path.join(self.tmp, "absent")))


# ============================================================================ cost rule
class CostRule(Tmp):
    def _obs(self, rows):
        return [{"build_id": b, "fresh": f, "build_s": bs, "check": c, "runs_s": rs,
                 "obs": "R", "verdict": "REPRODUCED"} for b, f, bs, c, rs in rows]

    def test_case_costs_pure(self):
        a = self._obs([("B1", True, 60.0, "k1", 3.0), ("B2", True, 40.0, "k2", 2.0)])
        b = self._obs([("B1", True, 60.0, "k3", 4.0), ("B3", False, 0.0, "k4", 1.0)])
        c = sched.case_costs([a, b])
        self.assertEqual((c["builds"], c["builds_per_case"]), (2, 1.0))     # B1 shared once
        self.assertAlmostEqual(c["wall_s"], 60 + 40 + 3 + 2 + 4 + 1)
        m = sched.CostModel(builds_per_case=0.5, wall_s_per_case=55.0)
        self.assertEqual(sched.cost_stop(c, m), [])                         # exactly 2x
        self.assertEqual(len(sched.cost_stop(c, sched.CostModel(0.49, 55.0))), 1)
        self.assertEqual(len(sched.cost_stop(c, sched.CostModel(0.49, 27.0))), 2)
        # exactness is never read: other obs/verdict/status values give the same cost
        for k, v in (("obs", "NR"), ("verdict", "FLAKY(1/3)"), ("status", "BOUNDS_INVALID")):
            mod = [[dict(o, **{k: v}) for o in lst] for lst in (a, b)]
            self.assertEqual(sched.case_costs(mod), c)

    def _cases(self, n_inv, n_dir=0):
        jobs, truth = [], {}
        for i in range(n_inv):
            lo = 64 * i
            name = f"inv{i:02d}"
            jobs.append(inv_job(name, lo, lo + 64))
            # every 4th case has both endpoints NR: BOUNDS_INVALID, it still counts as a case
            truth[claim_sha(name)] = (monotone(lo) if i % 4 == 3 else
                                      monotone(lo + 1 + _h(name) % 63))
        for i in range(n_dir):
            name = f"dir{i}"
            spec = bisect.BisectSpec(direction="direct", lo=1500, hi=1564)
            jobs.append(bisect.BisectJob(spec, G, claim_sha256=claim_sha(name), id=name))
            truth[claim_sha(name)] = lambda idx: "NR" if idx < 1530 else "R"
        return jobs, truth

    def test_cost_stop_rule(self):
        jobs, truth = self._cases(24, n_dir=3)
        ex = FakeExecutor(truth)
        j = self.journal()
        s = self.sched_(jobs, ex, j, cost_model=sched.CostModel(1.0, 10.0), csha="a" * 64)
        s.run(threaded=False)
        costs = [x for x in j.records if x["type"] == "cost"]
        self.assertEqual(len(costs), 1)
        self.assertEqual(len(costs[0]["cases"]), 20)
        self.assertTrue(all(c.startswith("inv") for c in costs[0]["cases"]))
        statuses = {s.jobs[c].result()["status"] for c in costs[0]["cases"]}
        self.assertIn("BOUNDS_INVALID", statuses)            # not only FOUND cases
        self.assertTrue(costs[0]["stop"])
        self.assertEqual([x["type"] for x in j.records][-1], "stop")
        self.assertTrue(s.stopping)
        unfinished = [k for k, v in s.jobs.items() if v.need() is not None]
        self.assertTrue(unfinished)                          # stopped before the end
        # the decision equals the pure rule on the journal's obs of those 20 cases
        per = {}
        for x in j.records:
            if x["type"] == "obs":
                per.setdefault(x["job"], []).append(x["obs"])
        self.assertEqual(costs[0]["cost"], sched.case_costs([per[c] for c in costs[0]["cases"]]))
        j.close()
        # the same campaign cannot resume; a re-registered one (other sha256) can
        j = sched.Journal(j.path).open()
        s2 = self.sched_(self._cases(24, 3)[0], FakeExecutor(truth), j,
                         cost_model=sched.CostModel(1.0, 10.0), csha="a" * 64)
        with self.assertRaises(sched.CampaignStopped):
            s2.replay()
        s3 = self.sched_(self._cases(24, 3)[0], FakeExecutor(truth), j,
                         cost_model=sched.CostModel(50.0, 5000.0), csha="b" * 64)
        s3.replay()
        r3 = s3.run(threaded=False)
        j.close()
        self.assertTrue(all(v.get("status") not in (None, "RUNNING") for v in r3.values()))
        c3 = [x for x in j.records if x["type"] == "cost" and x["campaign_sha256"] == "b" * 64]
        self.assertEqual(len(c3), 1)
        self.assertFalse(c3[0]["stop"])

    def test_cost_rule_waits_for_20_inverse(self):
        jobs, truth = self._cases(19, n_dir=3)
        j = self.journal()
        s = self.sched_(jobs, FakeExecutor(truth), j, cost_model=sched.CostModel(0.01, 0.01))
        s.run(threaded=False)
        j.close()
        self.assertEqual([x for x in j.records if x["type"] == "cost"], [])
        self.assertFalse(s.stopping)


# ============================================================================ e2_run
CLAIMS = sorted(glob.glob(os.path.join(ROOT, "calib", "k1e2", "cases", "*.json")))[:3]


def make_campaign(d: str, cost_model=None) -> dict:
    os.makedirs(os.path.join(d, "claims"), exist_ok=True)
    jobs, truth = [], {}
    for i, src in enumerate(CLAIMS):
        dst = os.path.join(d, "claims", os.path.basename(src))
        shutil.copyfile(src, dst)
        cs = hashlib.sha256(rd(dst, True)).hexdigest()
        lo = 512 * i
        jobs.append({"id": f"b{i}", "type": "bisect", "direction": "inverse",
                     "claim": f"claims/{os.path.basename(src)}", "claim_sha256": cs,
                     "lo": G.at(lo), "hi": G.at(lo + 1024)})
        truth[cs] = (lo + 1 + 97 * (i + 1)) % 1024 + lo
    jobs.append({"id": "tp", "type": "twopoint", "claim": jobs[0]["claim"],
                 "claim_sha256": jobs[0]["claim_sha256"], "bug_at": G.at(3),
                 "clean_at": G.at(1000)})
    jobs.append({"id": "mx", "type": "matrix", "claim": jobs[0]["claim"],
                 "claim_sha256": jobs[0]["claim_sha256"], "shas": [G.at(2099)]})
    camp = {"schema": e2_run.CAMPAIGN_SCHEMA, "name": "wp8-test", "jobs": jobs,
            "grid": {"root": G.root, "tip": G.tip, "sha256": G.sha256},
            "cost_model": cost_model or {"builds_per_case": 50, "wall_s_per_case": 1e6}}
    with open(os.path.join(d, "campaign.json"), "w") as f:
        json.dump(camp, f, indent=1)
    return {k: monotone(v) for k, v in truth.items()}


def _truth_of(d):
    camp = json.loads(rd(os.path.join(d, "campaign.json")))
    out = {}
    for i, j in enumerate(x for x in camp["jobs"] if x["type"] == "bisect"):
        lo = 512 * i
        out[j["claim_sha256"]] = monotone((lo + 1 + 97 * (i + 1)) % 1024 + lo)
    return out


def _child_main():
    """Child of the e2_run process tests: a threaded campaign whose 7th check blocks for
    argv[3] seconds after writing the marker."""
    d, marker, block_s = sys.argv[1], sys.argv[2], float(sys.argv[3])

    jpath = os.path.join(d, "runs", "journal.jsonl")

    def journaled_jobs():
        with open(jpath, "rb") as f:
            return {json.loads(x).get("job") for x in f.read().splitlines()}

    def on_check(n):
        if n == 7:
            # block only once a job has finished (mx: one check) and a bisect is mid-way,
            # so the kill always lands mid-campaign whatever the thread order
            t_end = time.monotonic() + 30
            while not ({"mx"} <= journaled_jobs() and journaled_jobs() & {"b0", "b1", "b2"}):
                if time.monotonic() > t_end:
                    break
                time.sleep(0.02)
            # round 16d: the marker appears complete (a reader saw it empty, int(''))
            wr(marker + ".tmp", f"{os.getpid()}\n")
            os.replace(marker + ".tmp", marker)
            time.sleep(block_s)
    ex = FakeExecutor(_truth_of(d), on_check=on_check)
    rc = e2_run.run_campaign(d, resume=False, trusted_regress=False, executor=ex, grid=G,
                             gate=gate_ok(), out=lambda s: print(s, flush=True))
    sys.exit(rc)


def _spawn(tmp, d, block_s):
    marker = os.path.join(tmp, "blocked")
    log = open(os.path.join(tmp, "child.out"), "w")
    code = ("import sys; sys.path.insert(0, sys.argv.pop(1)); "
            "from tests.test_sched import _child_main; _child_main()")
    try:
        proc = subprocess.Popen([sys.executable, "-I", "-B", "-c", code, ROOT, d, marker,
                                 str(block_s)], stdout=log, stderr=subprocess.STDOUT, cwd=tmp)
    finally:
        log.close()
    return proc, marker


def _marker_line(marker) -> str | None:
    """The marker's complete line (the child's pid and a newline), or None while it is absent
    or still being written."""
    try:
        text = rd(marker)
    except FileNotFoundError:
        return None
    return text if text.endswith("\n") else None


def _wait_marker(tc, proc, marker):
    # round 16d: wait for a complete marker, not for the name (the test raced the child's
    # write under load and read '' once, hard/r16c logs/final-try2)
    t_end = time.monotonic() + 120
    while _marker_line(marker) is None and proc.poll() is None:
        tc.assertLess(time.monotonic(), t_end, "child never reached check 7")
        time.sleep(0.05)
    tc.assertIsNone(proc.poll(), "child exited before the signal")
    tc.assertEqual(_marker_line(marker), f"{proc.pid}\n")


class E2Run(Tmp):
    def test_campaign_refusals(self):
        d = os.path.join(self.tmp, "c")
        make_campaign(d)
        p = os.path.join(d, "campaign.json")
        camp = json.loads(rd(p))
        e2_run.load_campaign(p)
        bad = dict(camp, jobs=[dict(camp["jobs"][0], claim_sha256="0" * 64)])
        wr(p, json.dumps(bad))
        with self.assertRaises(ValueError):
            e2_run.load_campaign(p)
        nocm = {k: v for k, v in camp.items() if k != "cost_model"}
        wr(p, json.dumps(nocm))
        with self.assertRaises(ValueError):
            e2_run.load_campaign(p)
        wr(p, json.dumps(camp))
        out = []
        rc = e2_run.run_campaign(d, resume=True, trusted_regress=False,
                                 executor=FakeExecutor(_truth_of(d)), grid=G, gate=gate_ok(),
                                 out=out.append, install_signals=False)
        self.assertEqual(rc, 2)                               # resume needs a journal
        rc = e2_run.run_campaign(d, resume=False, trusted_regress=False,
                                 executor=FakeExecutor(_truth_of(d)), grid=G, gate=gate_ok(),
                                 out=out.append, install_signals=False)
        self.assertEqual(rc, 0)
        self.assertIn("resume: " + e2_run.resume_command(d, False), out)
        rc = e2_run.run_campaign(d, resume=False, trusted_regress=False,
                                 executor=FakeExecutor(_truth_of(d)), grid=G, gate=gate_ok(),
                                 out=out.append, install_signals=False)
        self.assertEqual(rc, 2)                               # start over a journal: refused

    def test_resume_after_poweroff(self):
        # reference: the same campaign, uninterrupted, in-process
        dref = os.path.join(self.tmp, "ref")
        make_campaign(dref)
        rc = e2_run.run_campaign(dref, resume=False, trusted_regress=False,
                                 executor=FakeExecutor(_truth_of(dref)), grid=G,
                                 gate=gate_ok(), out=lambda s: None, install_signals=False)
        self.assertEqual(rc, 0)
        ref = json.loads(rd(os.path.join(dref, "runs", "results.json")))["results"]
        # child: threaded campaign, killed with SIGKILL while its 7th check runs
        d = os.path.join(self.tmp, "c")
        make_campaign(d)
        proc, marker = _spawn(self.tmp, d, 600)
        try:
            _wait_marker(self, proc, marker)
            proc.kill()                                       # SIGKILL to our own child
            self.assertEqual(proc.wait(timeout=30), -9)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)
        out = rd(os.path.join(self.tmp, "child.out"))
        self.assertIn("resume: " + e2_run.resume_command(d, False), out)
        jpath = os.path.join(d, "runs", "journal.jsonl")
        recs = [json.loads(x) for x in rd(jpath, True).splitlines()]
        obs = [r for r in recs if r["type"] == "obs"]
        self.assertGreaterEqual(len({r["obs"]["check"] for r in obs}), 6)
        self.assertFalse(os.path.exists(os.path.join(d, "runs", "results.json")))
        # the jobs as of the kill, from the journal alone
        camp, csha, claims = e2_run.load_campaign(os.path.join(d, "campaign.json"))
        jobs = e2_run.build_jobs(camp, claims, trusted_regress=False, grid=G)
        jj = sched.Journal(jpath).open()                      # the dead runner's lock is gone
        s0 = sched.Scheduler(jobs, FakeExecutor({}), jj, campaign_sha256=csha)
        s0.replay()
        jj.close()
        done_at_kill = {k for k, v in s0.jobs.items() if v.need() is None}
        mid_job = {k for k, v in s0.jobs.items() if v.need() is not None and s0.seq[k] > 0}
        self.assertTrue(done_at_kill, "no job finished before the kill")
        self.assertTrue(mid_job, "no job was mid-way at the kill")
        journaled = {r["obs"]["check"] for r in obs}
        done_checks = {r["obs"]["check"] for r in obs if r["job"] in done_at_kill}
        # resume: finished jobs and journaled checks are skipped
        ex = FakeExecutor(_truth_of(d))
        rc = e2_run.run_campaign(d, resume=True, trusted_regress=False, executor=ex, grid=G,
                                 gate=gate_ok(), out=lambda s: None, install_signals=False)
        self.assertEqual(rc, 0)
        self.assertEqual(set(ex.checks) & journaled, set())
        self.assertEqual(set(ex.checks) & done_checks, set())
        res = json.loads(rd(os.path.join(d, "runs", "results.json")))["results"]
        self.assertEqual(sched.strip_cost(res), sched.strip_cost(ref))
        for k in done_at_kill:
            self.assertEqual(res[k], s0.jobs[k].result())     # unchanged by the resume
        self.assertEqual(ex.violations, [])

    def test_sigterm_stops_cleanly(self):
        d = os.path.join(self.tmp, "c")
        make_campaign(d)
        proc, marker = _spawn(self.tmp, d, 2)
        try:
            _wait_marker(self, proc, marker)
            self.assertEqual(int(rd(os.path.join(d, "runs", "e2_run.pid"))), proc.pid)
            proc.terminate()                                  # SIGTERM to our own child
            rc = proc.wait(timeout=60)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)
        self.assertEqual(rc, 3)
        doc = json.loads(rd(os.path.join(d, "runs", "results.json")))
        self.assertEqual(doc["stopped"], "SIGTERM")
        self.assertLess(doc["finished"], doc["jobs"])
        recs = [json.loads(x) for x in rd(os.path.join(d, "runs", "journal.jsonl"),
                                          True).splitlines()]
        # the blocked 7th check (and any other running one) finished and was journaled
        self.assertGreaterEqual(len({r["obs"]["check"] for r in recs if r["type"] == "obs"}), 7)
        self.assertIn("stopped: SIGTERM", rd(os.path.join(self.tmp, "child.out")))
        rc = e2_run.run_campaign(d, resume=True, trusted_regress=False,
                                 executor=FakeExecutor(_truth_of(d)), grid=G, gate=gate_ok(),
                                 out=lambda s: None, install_signals=False)
        self.assertEqual(rc, 0)


class RealExec(Tmp):
    """RealExecutor paths that need no build and no run (tmp PCG_HOME, read-only origin)."""

    def setUp(self):
        super().setUp()
        from pg_claim_gate import builds, verify
        self.builds, self.verify = builds, verify
        saved = builds._miss
        self.addCleanup(setattr, builds, "_miss", saved)
        home = os.path.join(self.tmp, "home")
        os.makedirs(os.path.join(home, "inst"))
        p = mock.patch.dict(os.environ, {"PCG_HOME": home})
        p.start()
        self.addCleanup(p.stop)
        self.claim_path = os.path.join(ROOT, "calib", "k1e2", "cases", "44890442398c.json")
        self.claim = json.loads(rd(self.claim_path))
        self.cs = hashlib.sha256(rd(self.claim_path, True)).hexdigest()
        self.sha = self.claim["claimed"]["fixed_by"]
        if len(self.sha) != 40:
            self.sha = builds.resolve(self.sha)

    def _ex(self, trusted_regress, cached_only=True):
        return e2_run.RealExecutor({self.cs: self.claim}, contrib=("amcheck",),
                                   regress_assets=True, timeout_s=30,
                                   trusted_regress=trusted_regress, cached_only=cached_only)

    def test_cached_only_never_builds(self):
        ex = self._ex(True)
        n = sched.Need(kind="trusted", sha=self.sha, claim_sha256=self.cs)
        with mock.patch.object(self.builds, "_build",
                               side_effect=AssertionError("a build started")):
            out = ex.build(n, "rg-master-cassert")
            self.assertFalse(out.ok)
            self.assertEqual(out.error_class, "build_infra")
            with self.assertRaises(self.builds.BuildInfraError):   # the lock-path miss too
                with self.builds.acquire_sha(self.sha, contrib=("amcheck",), timeout_s=30):
                    pass
        # the failed build becomes verify.measure's own entry; nothing runs
        with mock.patch.object(self.verify, "_default_run_one",
                               return_value=lambda *a: self.fail("a run started")):
            e = ex.check(n, out)
        self.assertEqual((e["build_error_class"], e["verdict"]),
                         ("build_infra", "INCONCLUSIVE(build_infra)"))
        self.assertEqual(bisect.classify(e), "INFRA")
        err = self.builds.BuildError("make", "real log tail", "", self.sha, cached=True)
        e = ex.check(n, sched.BuildOutcome(ok=False, error=err, error_class="build_failed"))
        self.assertEqual((bisect.classify(e), e["cached_negative"]), ("SKIP", True))
        out = ex.build(n, "rg-master-cassert-b")                  # tree B is not wired
        self.assertEqual(out.error_class, "build_infra")

    def test_precheck_refuses_without_flag(self):
        n = sched.Need(kind="trusted", sha=self.sha, claim_sha256=self.cs)
        e = self._ex(False).precheck(n)
        self.assertEqual(e["build_error_class"], "claim_refused")
        self.assertEqual(bisect.classify(e), "REFUSED")
        self.assertIsNone(self._ex(True).precheck(n))
        # through the scheduler: the refused need never reaches build
        ex = self._ex(False)
        with mock.patch.object(ex, "build", side_effect=AssertionError("built")):
            job = sched.MatrixJob("r", [self.sha], claim_sha256=self.cs)
            j = self.journal()
            r = self.sched_([job], ex, j).run(threaded=False)
            j.close()
        self.assertEqual(r["r"]["points"][0]["obs"], "REFUSED")

    def test_contrib_union(self):
        d = os.path.join(self.tmp, "c")
        make_campaign(d)
        seen = {}
        real = e2_run.RealExecutor.__init__

        def spy(obj, claims, **kw):
            seen.update(kw)
            real(obj, claims, **kw)
        with mock.patch.object(e2_run.RealExecutor, "__init__", spy), \
                mock.patch.object(sched.Scheduler, "run", return_value={}):
            e2_run.run_campaign(d, resume=False, trusted_regress=True, grid=G,
                                gate=gate_ok(), out=lambda s: None, cached_only=True,
                                install_signals=False)
        want = set()
        for p in CLAIMS:
            want |= set(self.verify.contrib_for(json.loads(rd(p))))
        self.assertTrue(want <= set(seen["contrib"]))
        self.assertTrue({"amcheck", "pg_visibility"} <= set(seen["contrib"]))


if __name__ == "__main__":
    unittest.main()
