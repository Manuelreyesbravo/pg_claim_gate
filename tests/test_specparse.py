# SPDX-License-Identifier: PostgreSQL
"""Isolation spec parser (WP6). Run: python3 -m unittest tests.test_specparse

Every spec and expected file is a fixture copied by tests/fixtures/specparse/capture.py with
`git show <sha>:<path>` from the origin (index.json: sha, path, blob, sha256). Outputs are
those expected files with the step names renamed as render(spec, nonce) renames them, which
is what isolationtester prints for a nonce-rendered spec; a forged output changes exactly one
line of such an output and says which.
"""
import hashlib
import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pg_claim_gate import specparse as sp  # noqa: E402

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "specparse")
TIP = "31f89191ff7b"
ISO = os.path.join(FIX, TIP, "src", "test", "isolation")
ORIGIN = os.path.expanduser("~/Proyectos/postgresql")
NONCE = "k7Qz19"

with open(os.path.join(FIX, "index.json"), encoding="utf-8") as _f:
    INDEX = json.load(_f)


def _read(rel: str) -> str:
    with open(os.path.join(FIX, rel), encoding="utf-8") as f:
        return f.read()


def rows(set_: str) -> list[dict]:
    return [r for r in INDEX["files"] if r["set"] == set_]


def spec_of(test: str) -> sp.Spec:
    with open(os.path.join(ISO, "specs", test + ".spec"), encoding="utf-8") as f:
        return sp.parse(f.read())


def expected_of(name: str) -> str:
    with open(os.path.join(ISO, "expected", name), encoding="utf-8") as f:
        return f.read()


def nonced(expected: str, spec: sp.Spec, nonce: str) -> str:
    """The expected text with every structure line's step names renamed <name>__<nonce>
    (independent of split_blocks: plain prefix rewriting)."""
    names = {st.name for st in spec.steps()}
    out = []
    for line in expected.split("\n"):
        if line.startswith("starting permutation: "):
            ns = line[len("starting permutation: "):].split(" ")
            assert all(n in names for n in ns), line
            line = "starting permutation: " + " ".join(f"{n}__{nonce}" for n in ns)
        elif line.startswith("step "):
            for n in names:
                if line.startswith(f"step {n}: "):
                    line = f"step {n}__{nonce}: " + line[len(f"step {n}: "):]
                    break
        out.append(line)
    return "\n".join(out)


# Measured on the fixtures at 31f89191ff7b (this pass): every refusal of check(), by mode.
# Steps limit 512 since the lead decision of 2026-11-08 (round r17e2): alter-table-2 (432) and
# eval-plan-qual-trigger (469) are no longer limit refusals; stats (606) still is.
LIMIT_REFUSALS = {
    "alter-table-1.spec": "137 permutations (limit 64)",
    "prepared-transactions.spec": "1432 permutations (limit 64)",
    "receipt-report.spec": "210 permutations (limit 64)",
    "stats.spec": "606 steps over all permutations (limit 512)",
    "two-ids.spec": "90 permutations (limit 64)",
}
INJECTION_SPECS = {   # src/test/modules/*/specs and contrib/*/specs refused in default mode
    "basic", "heap_lock_update", "inplace", "multixact-aborted-updater",
    "on_conflict_probe_window", "reindex_concurrently_deferred", "reindex_concurrently_toast",
    "repack", "repack_commit_race", "repack_decode", "repack_dropped", "repack_missingval",
    "repack_temporal", "repack_temporal_multirange", "repack_toast", "ri_fastpath_reindex",
    "ri_fastpath_snapshot", "syscache-update-pruned", "wait_cleanup",
    "backwards-scan-concurrent-splits", "predicate-empty-index"}


class Fixtures(unittest.TestCase):
    def test_fixture_bytes_match_index(self):
        for r in INDEX["files"]:
            with open(os.path.join(FIX, r["file"]), "rb") as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), r["sha256"], r["file"])

    @unittest.skipUnless(os.path.isdir(os.path.join(ORIGIN, ".git")), "origin not readable")
    def test_fixture_blobs_match_origin(self):
        out = subprocess.run(["git", "-C", ORIGIN, "cat-file", "--batch-check"],
                             input="".join(f"{r['sha']}:{r['path']}\n" for r in INDEX["files"]),
                             capture_output=True, text=True, check=True).stdout.split("\n")
        for r, line in zip(INDEX["files"], out):
            self.assertEqual(line.split(" ")[0], r["blob"], r["file"])


# master specs default mode refuses since round 13 (hard/r13/fix-r13.md): each can catch an
# error inside the server, so a gate limit it caught would leave no record
# (eval-plan-qual-trigger is listed since round r17e2: at the 400 limit its steps refusal came
# first; at 512 the round-13 rule is the first default-mode refusal it meets)
R13_CATCH_SPECS = {"eval_plan_qual", "subxact_without_top", "deadlock-parallel", "eval-plan-qual",
                   "eval-plan-qual-trigger", "horizons", "intra-grant-inplace", "merge-update",
                   "reindex-concurrently-toast", "subxid-overflow",
                   "tablespace-dependency-locking", "temp-schema-cleanup"}


class Roundtrip(unittest.TestCase):
    def _roundtrip(self, r):
        text = _read(r["file"])
        spec = sp.parse(text)
        self.assertEqual(sp.parse(sp.render(spec, "")), spec, r["file"])
        ren = sp.parse(sp.render(spec, NONCE))
        self.assertEqual([st.name for st in ren.steps()],
                         [f"{st.name}__{NONCE}" for st in spec.steps()])
        self.assertEqual([st.sql for st in ren.steps()], [st.sql for st in spec.steps()])
        return spec

    def test_roundtrip_all_master_specs(self):
        core, extra = rows("master_core"), rows("master_extra")
        self.assertEqual((len(core), len(extra)), (136, 45))
        self.assertEqual({r["sha"][:12] for r in core + extra}, {TIP})
        refused = {"default": {}, "regress": {}}
        for r in core + extra:
            spec = self._roundtrip(r)
            for mode in refused:
                g = sp.check(spec, mode=mode)
                if not g.ok:
                    refused[mode][r["path"]] = g.reason
        for mode, got in refused.items():     # the report: every refusal, with its reason
            for path, why in sorted(got.items()):
                print(f"REFUSED {mode:7s} {path}: {why}", file=sys.stderr)
        reg = {os.path.basename(p): w for p, w in refused["regress"].items()}
        self.assertEqual(reg, LIMIT_REFUSALS)
        dflt = {os.path.basename(p): w for p, w in refused["default"].items()}
        self.assertEqual({k: v for k, v in dflt.items() if k in LIMIT_REFUSALS},
                         LIMIT_REFUSALS)
        inj = {k[:-5] for k, v in dflt.items() if "injection_point" in v}
        self.assertEqual(inj, INJECTION_SPECS)
        # round 13 (NEW-R12-1): default mode also refuses a spec that can catch an error inside
        # the server (PL/pgSQL handler, another language, EXECUTE of built text)
        catch = {k[:-5] for k, v in dflt.items() if "can catch an error inside the server" in v}
        self.assertEqual(catch, R13_CATCH_SPECS)
        self.assertEqual(len(dflt), len(LIMIT_REFUSALS) + len(INJECTION_SPECS)
                         + len(R13_CATCH_SPECS))
        # no real spec needs a '}' in SQL or a client COPY
        self.assertFalse([w for w in dflt.values() if "COPY" in w or "'}'" in w])

    def test_render_roundtrip_17_k1_specs(self):
        k1 = rows("k1_isolation")
        self.assertEqual(INDEX["k1_isolation_only_commits"], 17)
        self.assertEqual(len({r["sha"] for r in k1}), 17)
        self.assertEqual(len(k1), 19)       # fb60892f4034 and 8e0c252753ba touch two specs
        for r in k1:
            spec = self._roundtrip(r)
            g = sp.check(spec, mode="regress")
            # round r17e2: steps limit 512, so eval-plan-qual-trigger (469 steps) passes too
            self.assertTrue(g.ok, (r["file"], g.reason))
            if r["path"].endswith("eval-plan-qual-trigger.spec"):
                self.assertEqual(sp.steps_executed(spec), 469)


class Refusals(unittest.TestCase):
    BASE = _read(os.path.join(TIP, "src/test/isolation/specs/nowait-4.spec"))

    def _with_step(self, old: str, new: str) -> str:
        self.assertEqual(self.BASE.count(old), 1)
        return self.BASE.replace(old, new)

    def test_brace_refused(self):
        old = "{ UPDATE foo SET data = data; }\nstep s2c"
        # the first '}' ends the block: what follows is not spec syntax
        for sql in ("SELECT '}';", "SELECT '{}'::jsonb;", "SELECT 1 /* } */;"):
            with self.assertRaises(sp.SpecError, msg=sql):
                sp.parse(self._with_step(old, "{ " + sql + " }\nstep s2c"))
        # the cut lands inside a literal: parses, refused by check (both readings)
        for sql, ctx in (("SELECT $$", "dollar quote"), ("SELECT 'a", "string literal"),
                         ('SELECT "a', "quoted identifier"), ("SELECT 1 /* a", "comment"),
                         ("SELECT 'a\\'", "string literal")):
            spec = sp.parse(self._with_step(old, "{ " + sql + " }\nstep s2c"))
            g = sp.check(spec, mode="regress")
            self.assertFalse(g.ok, sql)
            self.assertIn(ctx, g.reason)
            self.assertIn("'}'", g.reason)
        self.assertTrue(sp.check(sp.parse(self.BASE), mode="default").ok)

    def test_perm_bomb_refused(self):
        sess = "".join(f"session q{i}\n" + "".join(f"step q{i}s{j} {{ SELECT {j}; }}\n"
                                                  for j in range(6)) for i in range(3))
        bomb = sp.parse(sess)                 # 3 sessions x 6 steps, implicit permutations
        self.assertEqual(sp.permutation_count(bomb), 17153136)    # 18! / (6!)^3
        g = sp.check(bomb, mode="regress")
        self.assertFalse(g.ok)
        self.assertIn("17153136 permutations", g.reason)
        with self.assertRaises(ValueError):
            sp.permutations(bomb)
        # 65 named one-step permutations: 65 steps, under the step cap; the permutation cap
        many = sp.parse(sess + "".join("permutation q0s0\n" for _ in range(65)))
        g = sp.check(many, mode="regress")
        self.assertFalse(g.ok)
        self.assertEqual(g.reason, "65 permutations (limit 64)")
        self.assertTrue(sp.check(sp.parse(sess + "permutation q0s0\n" * 64),
                                 mode="regress").ok)
        # one named permutation 513 steps long: the step cap (512 since round r17e2)
        long_ = sp.parse(sess + "permutation" + " q0s0" * 513 + "\n")
        self.assertIn("513 steps", sp.check(long_, mode="regress").reason)
        self.assertTrue(sp.check(sp.parse(sess + "permutation" + " q0s0" * 512 + "\n"),
                                 mode="regress").ok)

    def test_sessions_cap(self):
        def spec(n):
            body = "".join(f"session c{i}\nstep c{i} {{ SELECT 1; }}\n" for i in range(n))
            return sp.parse(body + "permutation" + "".join(f" c{i}" for i in range(n)) + "\n")
        self.assertTrue(sp.check(spec(30), mode="regress").ok)
        g = sp.check(spec(31), mode="regress")
        self.assertEqual((g.ok, g.reason), (False, "31 sessions (limit 30)"))
        big = sp.parse(self.BASE.replace("COMMIT; }", "COMMIT; }\n" + "#" * (256 << 10), 1))
        self.assertIn("bytes (limit 262144)", sp.check(big, mode="regress").reason)

    def test_copy_stdin_refused(self):
        old = "{ UPDATE foo SET data = data; }\nstep s2c"
        for sql in ("COPY foo FROM STDIN;", "copy foo (id, data) from stdin;",
                    "SELECT 1; COPY foo FROM stdin", "COPY foo TO STDOUT;",
                    "COPY (SELECT * FROM foo) TO STDOUT WITH (FORMAT csv);",
                    "BEGIN; copy foo from STDIN with (format text); COMMIT;"):
            spec = sp.parse(self._with_step(old, "{ " + sql + " }\nstep s2c"))
            for mode in ("default", "regress"):
                g = sp.check(spec, mode=mode)
                self.assertFalse(g.ok, sql)
                self.assertIn("COPY FROM STDIN / TO STDOUT", g.reason)
        for sql in ("SELECT 'COPY foo FROM STDIN';", "SELECT 1 AS stdin;",
                    "DO $$ BEGIN RAISE NOTICE 'copy x from stdin'; END $$;",
                    "COPY foo TO '/dev/null';", "-- COPY foo FROM STDIN\nSELECT 1;"):
            spec = sp.parse(self._with_step(old, "{ " + sql + " }\nstep s2c"))
            self.assertTrue(sp.check(spec, mode="default").ok, sql)

    def test_injection_points_refused_default_mode(self):
        r = [x for x in rows("master_extra")
             if x["path"] == "src/test/modules/injection_points/specs/basic.spec"][0]
        spec = sp.parse(_read(r["file"]))
        g = sp.check(spec, mode="default")
        self.assertFalse(g.ok)
        self.assertIn("injection_point is refused in default mode", g.reason)
        self.assertTrue(sp.check(spec, mode="regress").ok)
        old = "{ UPDATE foo SET data = data; }\nstep s2c"
        for sql in ("SELECT pg_isolation_test_session_is_blocked(1, ARRAY[2]);",
                    "SELECT Injection_Points_Attach('x', 'wait');"):
            spec = sp.parse(self._with_step(old, "{ " + sql + " }\nstep s2c"))
            self.assertFalse(sp.check(spec, mode="default").ok, sql)
            self.assertTrue(sp.check(spec, mode="regress").ok, sql)

    def test_judge_permutations_field(self):
        spec = spec_of("fk-deadlock2")
        self.assertTrue(sp.check_judge(None, spec).ok)
        self.assertTrue(sp.check_judge([0, 10], spec).ok)
        for bad in ([], [11], [-1], [1, 1], [True], ["0"], 3):
            self.assertFalse(sp.check_judge(bad, spec).ok, bad)
        # claim.schema.json belongs to WP10: the field ships as a fragment to merge
        with open(os.path.join(FIX, "schema.json"), encoding="utf-8") as f:
            frag = json.load(f)
        self.assertEqual(frag["schema"], sp.JUDGE_PERMUTATIONS_SCHEMA)
        from pg_claim_gate import verify
        validate = verify.load_validator()
        root = os.path.join(FIX, "..", "..", "..")
        with open(os.path.join(root, "claim.schema.json"), encoding="utf-8") as f:
            schema = json.load(f)
        node = schema
        for k in frag["path"][:-1]:
            node = node[k]
        node[frag["path"][-1]] = frag["schema"]
        with open(os.path.join(root, "examples", "differential-same-multiset.json"),
                  encoding="utf-8") as f:
            claim = json.load(f)
        claim["reproducer"]["judge_permutations"] = [0, 2]
        self.assertEqual(validate(claim, schema), [])
        for bad in ([-1], [], ["0"]):
            claim["reproducer"]["judge_permutations"] = bad
            self.assertTrue(validate(claim, schema), bad)


class Output(unittest.TestCase):
    def test_nonce_rename(self):
        spec = spec_of("timeouts")
        text = sp.render(spec, NONCE)
        ren = sp.parse(text)
        self.assertEqual([s.name for s in ren.sessions], [s.name for s in spec.sessions])
        for a, b in zip(spec.permutations, ren.permutations):
            self.assertEqual([f"{p.name}__{NONCE}" for p in a], [p.name for p in b])
            for pa, pb in zip(a, b):
                self.assertEqual([None if x.step is None else f"{x.step}__{NONCE}"
                                  for x in pa.blockers], [x.step for x in pb.blockers])
        # blockers of all three kinds: (step), (*), (step notices N)
        kinds = set()
        for t in ("eval-plan-qual", "deadlock-hard", "insert-conflict-specconflict"):
            s = spec_of(t)
            self.assertEqual(sp.parse(sp.render(s, "")), s)
            r = sp.parse(sp.render(s, NONCE))
            for pa, pb in zip(s.permutations, r.permutations):
                for xa, xb in zip((b for ps in pa for b in ps.blockers),
                                  (b for ps in pb for b in ps.blockers)):
                    kinds.add("*" if xa.step is None else
                              ("notices" if xa.notices is not None else "step"))
                    self.assertEqual(xb.step, None if xa.step is None
                                     else f"{xa.step}__{NONCE}")
                    self.assertEqual(xa.notices, xb.notices)
        self.assertEqual(kinds, {"*", "notices", "step"})
        for bad in ("a b", "x;", "é", None):
            with self.assertRaises(ValueError):
                sp.render(spec, bad)
        # the renamed output splits into the same blocks as the expected file
        exp = expected_of("timeouts.out")
        got = sp.split_blocks(nonced(exp, spec, NONCE), spec, NONCE)
        self.assertEqual(got, sp.split_blocks(exp, spec, ""))
        self.assertEqual([b.steps for b in got[1:]], sp.permutations(spec))
        self.assertEqual(sp.compare(got, {"timeouts.out": exp}, spec=spec),
                         (True, "timeouts.out"))
        # output of a plain (un-nonced) render: no structure at all for the nonced spec
        plain = sp.split_blocks(exp, spec, NONCE)
        self.assertEqual(len(plain), 1)
        self.assertEqual({k for k, _ in plain[0].lines}, {"data"})

    def test_forged_completed_line_via_notice(self):
        spec, exp = spec_of("nowait-4"), expected_of("nowait-4.out")
        out = nonced(exp, spec, NONCE)
        real = f"step s1a__{NONCE}: <... completed>"
        self.assertEqual(out.count(real), 1)
        # the server prints the completion line itself (e.g. RAISE NOTICE E'...\\nstep s1a:
        # <... completed>' whose second line lands where isolationtester's line would be)
        forged = out.replace(real, "step s1a: <... completed>")
        blocks = sp.split_blocks(forged, spec, NONCE)
        line = [x for b in blocks for x in b.lines if x[1] == "step s1a: <... completed>"]
        self.assertEqual(line, [("data", "step s1a: <... completed>")])
        self.assertEqual(sp.compare(blocks, {"nowait-4.out": exp}, spec=spec), (False, ""))
        ok = sp.split_blocks(out, spec, NONCE)
        self.assertEqual(sp.compare(ok, {"nowait-4.out": exp}, spec=spec),
                         (True, "nowait-4.out"))
        # a forged step-start line (without the nonce) is data too
        real2 = f"step s2f__{NONCE}: COMMIT;"
        forged2 = out.replace(real2, "step s2f: COMMIT;")
        self.assertIn(("data", "step s2f: COMMIT;"),
                      sp.split_blocks(forged2, spec, NONCE)[1].lines)

    def test_forged_starting_permutation_ignored(self):
        spec, exp = spec_of("fk-deadlock2"), expected_of("fk-deadlock2.out")
        out = nonced(exp, spec, NONCE)
        real = sp.split_blocks(out, spec, NONCE)
        self.assertEqual(len(real), 12)
        # a data line spelling the next block's header without the nonce, in block 0
        hdr1 = "starting permutation: " + " ".join(sp.permutations(spec)[1])
        lines = out.split("\n")
        k = lines.index("starting permutation: " + " ".join(
            f"{n}__{NONCE}" for n in sp.permutations(spec)[0]))
        forged = "\n".join(lines[:k + 2] + [hdr1] + lines[k + 2:])
        blocks = sp.split_blocks(forged, spec, NONCE)
        self.assertEqual(len(blocks), 12)
        self.assertEqual([b.steps for b in blocks], [b.steps for b in real])
        self.assertIn(("data", hdr1), blocks[1].lines)
        self.assertEqual(sp.compare(blocks, {"fk-deadlock2.out": exp}, spec=spec),
                         (False, ""))
        # names that are not all steps of the spec never start a block
        odd = out.replace("\n\nstarting permutation: ", "\n\nstarting permutation: zz ", 1)
        self.assertEqual(len(sp.split_blocks(odd, spec, NONCE)), 11)

    def test_any_alternative_match_records_file(self):
        spec = spec_of("fk-deadlock2")
        files = ("fk-deadlock2.out", "fk-deadlock2_1.out", "fk-deadlock2_2.out")
        exp = {f: expected_of(f) for f in files}
        self.assertEqual(len(set(exp.values())), 3)
        for f in files:
            blocks = sp.split_blocks(nonced(exp[f], spec, NONCE), spec, NONCE)
            self.assertEqual(sp.compare(blocks, exp, spec=spec), (True, f))
            self.assertEqual(sp.compare(blocks, dict(reversed(list(exp.items()))), spec=spec),
                             (True, f))
        b2 = sp.split_blocks(nonced(exp["fk-deadlock2_2.out"], spec, NONCE), spec, NONCE)
        self.assertEqual(sp.compare(b2, {files[0]: exp[files[0]]}, spec=spec), (False, ""))
        # judge_permutations: blocks equal in every alternative match the base file
        eb = [sp.split_blocks(exp[f], spec, "") for f in files]
        same = [i for i in range(11) if eb[0][i + 1] == eb[1][i + 1] == eb[2][i + 1]]
        differ = [i for i in range(11) if i not in same]
        self.assertTrue(same and differ)
        self.assertEqual(sp.compare(b2, exp, spec=spec, judge=same), (True, files[0]))
        self.assertEqual(sp.compare(b2, exp, spec=spec, judge=differ), (True, files[2]))
        # a judged index the output lacks never matches
        self.assertEqual(sp.compare(b2[:3], exp, spec=spec, judge=[5]), (False, ""))
        # nowait-4: _1 differs from the base in data lines only
        s4 = spec_of("nowait-4")
        e4 = {f: expected_of(f) for f in ("nowait-4.out", "nowait-4_1.out")}
        b4 = sp.split_blocks(nonced(e4["nowait-4_1.out"], s4, NONCE), s4, NONCE)
        self.assertEqual(sp.compare(b4, e4, spec=s4), (True, "nowait-4_1.out"))

    def test_implicit_permutation_order(self):
        for t in ("nowait", "simple-write-skew"):
            spec = spec_of(t)
            self.assertIsNone(spec.permutations)
            blocks = sp.split_blocks(expected_of(t + ".out"), spec, "")
            self.assertEqual([b.steps for b in blocks[1:]], sp.permutations(spec))
            self.assertEqual(len(blocks) - 1, sp.permutation_count(spec))


class Env(unittest.TestCase):
    def test_timeout_env_per_major(self):
        for m in (14, 15):
            self.assertEqual(sp.timeout_env(m, 30), {"PGISOLATIONTIMEOUT": "30"})
            self.assertEqual(sp.timeout_env(m, 7.2), {"PGISOLATIONTIMEOUT": "8"})
        for m in (16, 17, 18, 19):
            self.assertEqual(sp.timeout_env(m, 30), {"PG_TEST_TIMEOUT_DEFAULT": "15"})
            self.assertEqual(sp.timeout_env(m, 7), {"PG_TEST_TIMEOUT_DEFAULT": "4"})
            self.assertEqual(sp.timeout_env(m, 0.4), {"PG_TEST_TIMEOUT_DEFAULT": "1"})
        for bad in ((13, 30), (16, 0), (16, -1), ("16", 30)):
            with self.assertRaises(ValueError):
                sp.timeout_env(*bad)

    def test_limits(self):
        self.assertEqual(sp.LIMITS, {"sessions": 30, "permutations": 64, "steps": 512,
                                     "bytes": 256 << 10})


if __name__ == "__main__":
    unittest.main()
