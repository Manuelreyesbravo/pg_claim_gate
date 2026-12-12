# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Tests for pg_claim_gate.patches (design-e2 6.1, 6.2, 6.4, 6.7, 6.8).

Fixtures (tests/fixtures/patches/index.json lists each with its command and sha256): the
`git diff --binary --full-index F^ F` of the 44 K1 fixed_by CONFIRMED cases and of a few
other real commits, base-tree layouts from `git ls-tree`, and the per-rep outcomes of the real
K1 runs. Hostile inputs are those real diffs with one named substitution. No mail fixture:
under D6 only sent, public mails may be one; mbox input is `git format-patch` of a published
commit, made at test time from the origin.

Apply tests need host git on the origin (read-only) and a scratch directory on a file system
with reflink copies: PCG_PATCH_TMP (default: the system tmp dir; tmpfs has no reflink, so
the apply tests skip there with that reason)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from pg_claim_gate import builds
from pg_claim_gate import patches as P
from pg_claim_gate import suites as S

HERE = os.path.dirname(os.path.abspath(__file__))
FX = os.path.join(HERE, "fixtures", "patches")
ORIGIN = os.path.expanduser(os.environ.get("PCG_PG_ORIGIN", "~/Proyectos/postgresql"))
HAVE_ORIGIN = os.path.isdir(os.path.join(ORIGIN, ".git"))
from tests import _scratch as scratch_dirs  # noqa: E402

# round 13 (E2 suite gate): the first directory with reflink copies (PCG_PATCH_TMP first)
TMP_ROOT = (scratch_dirs.reflink_root() or os.environ.get("PCG_PATCH_TMP")
            or tempfile.gettempdir())


def _idx():
    with open(os.path.join(FX, "index.json")) as f:
        return json.load(f)


def _fx(name: str) -> bytes:
    with open(os.path.join(FX, name), "rb") as f:
        return f.read()


def _entry(file: str) -> dict:
    return next(d for d in _idx()["diffs"] if d["file"] == file)


def _k1():
    return [d for d in _idx()["diffs"] if d["file"].startswith("k1/")]


def _patch(body: bytes, *, fmt="diff", trust="upstream", prov=None, bodies=None) -> P.Patch:
    return P.Patch("p0", "master", None, fmt, trust, bodies or (body,), prov or {})


def _reflink_ok() -> bool:
    d = tempfile.mkdtemp(dir=TMP_ROOT)
    try:
        a = os.path.join(d, "a")
        with open(a, "wb") as f:
            f.write(b"x")
        return subprocess.run(["cp", "--reflink=always", a, a + "2"],
                              capture_output=True).returncode == 0
    finally:
        shutil.rmtree(d, ignore_errors=True)


HAVE_REFLINK = _reflink_ok()


def _git(repo, *args, env=None, data=None):
    e = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    e.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", **(env or {}))
    r = subprocess.run(["git", "-C", repo, *args], capture_output=True, env=e, input=data)
    if r.returncode != 0:
        raise AssertionError(f"git {args}: {r.stderr.decode(errors='replace')}")
    return r.stdout


class FixtureIntegrity(unittest.TestCase):

    def test_fixture_hashes(self):
        idx = _idx()
        self.assertEqual(len(_k1()), 44)
        for d in idx["diffs"] + idx["layouts"]:
            self.assertEqual(hashlib.sha256(_fx(d["file"])).hexdigest(), d["sha256"], d["file"])
        self.assertEqual(hashlib.sha256(_fx("k1_reps.json")).hexdigest(),
                         idx["runs"]["sha256"])


class Load(unittest.TestCase):

    def test_body_shapes_and_legacy_defaults(self):
        body = _fx("k1/81f72115cf18.diff")
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "x.diff"), "wb") as f:
                f.write(body)
            sha = hashlib.sha256(body).hexdigest()
            claim = {"patches": [
                {"branch": "master", "base": "abc", "body": body.decode()},
                {"id": "b", "branch": "master", "format": "diff", "trust": "local",
                 "body_b64": base64.b64encode(body).decode()},
                {"id": "c", "branch": "master", "trust": "upstream",
                 "file": {"path": "x.diff", "sha256": sha}},
                {"id": "d", "branch": "master", "series": [{"body": body.decode()},
                                                           {"file": {"path": "x.diff",
                                                                     "sha256": sha}}]}]}
            ps = P.load_patches(claim, d)
            self.assertEqual([p.bodies[0] for p in ps], [body] * 4)
            self.assertEqual((ps[0].id, ps[0].format, ps[0].trust), ("p0", "diff", "external"))
            self.assertEqual(len(ps[3].bodies), 2)
            for bad in ({"branch": "m", "file": {"path": "x.diff", "sha256": "0" * 64}},
                        {"branch": "m", "file": {"path": "../x.diff", "sha256": sha}},
                        {"branch": "m", "body": "x", "body_b64": "eA=="},
                        {"branch": "m", "body": "x", "trust": "upstreamish"},
                        {"body": "x"}):
                with self.assertRaises(P.PatchLoadError, msg=bad):
                    P.load_patches({"patches": [bad]}, d)
            os.symlink(os.path.join(d, "x.diff"), os.path.join(d, "l.diff"))
            with self.assertRaises(P.PatchLoadError):
                P.load_patches({"patches": [{"branch": "m", "file": {"path": "l.diff",
                                                                      "sha256": sha}}]}, d)


class SchemaFragment(unittest.TestCase):

    def test_schema_fragment_matches_loader(self):
        with open(os.path.join(FX, "schema.json")) as f:
            frag = json.load(f)
        props = frag["patches"]["items"]["properties"]
        self.assertEqual(set(props), set(P.ENTRY_KEYS))
        self.assertEqual(set(props["provenance"]["properties"]), set(P.PROVENANCE_KEYS))
        self.assertEqual(props["trust"]["enum"], list(P.TRUSTS))
        self.assertEqual(props["format"]["enum"], list(P.FORMATS))
        with self.assertRaises(P.PatchLoadError):
            P.load_patches({"patches": [{"branch": "m", "body": "x", "trust_me": True}]}, "/")
        with self.assertRaises(P.PatchLoadError):
            P.load_patches({"patches": [{"branch": "m", "body": "x",
                                         "provenance": {"trusted": True}}]}, "/")


class Admit(unittest.TestCase):

    def _why(self, body: bytes, **kw):
        a = P.admit(_patch(body, **kw))
        return a.why if isinstance(a, P.Refused) else None

    def test_admit_rejects_dotdot_dotgit_symlink_gitlink_binary_size(self):
        real = _fx("k1/81f72115cf18.diff")
        a = P.admit(_patch(real))
        self.assertIsInstance(a, P.Admitted)
        path = a.files.touched[0]
        self.assertIn(b" 100644", real)
        cases = {
            "dotdot": real.replace(path.encode(), b"src/../../../evil.c"),
            "dotgit": real.replace(path.encode(), b".git/hooks/pre-commit"),
            "absolute_path": real.replace(path.encode(), b"/etc/cron.d/x"),
            "symlink_mode": real.replace(b" 100644", b" 120000"),
            "gitlink_mode": real.replace(b" 100644", b" 160000"),
            "binary": _fx("extra/1358801b7a7a.diff"),
            "size": real * ((P.MAX_TOTAL // len(real)) + 1),
            "nul": real.replace(b"\n", b"\n\0", 1),
        }
        upper = real.replace(path.encode(), b"src/.GIT/config")
        for why, body in cases.items():
            self.assertEqual(self._why(body), why, why)
        self.assertEqual(self._why(upper), "dotgit")
        # a header after a hunk is still a header (git apply would act on it)
        hidden = real + b"--- a/x\n+++ b/.git/config\n@@ -0,0 +1 @@\n+[core]\n"
        self.assertEqual(self._why(hidden), "dotgit")
        # a rename to a hostile name, with no ---/+++ line at all (100% similarity)
        ren = (b"diff --git a/README b/.git/hooks/post-checkout\nsimilarity index 100%\n"
               b"rename from README\nrename to .git/hooks/post-checkout\n")
        self.assertEqual(self._why(ren), "dotgit")
        # a series is admitted as a whole: one hostile part refuses the patch
        self.assertEqual(P.admit(_patch(b"", bodies=(real, cases["dotdot"]))).why, "dotdot")
        # size counts every part of a series
        half = real * ((P.MAX_TOTAL // len(real)) // 2 + 1)
        self.assertEqual(P.admit(_patch(b"", bodies=(half, half))).why, "size")

    def test_plus_line_inside_hunk_is_content(self):
        real = _fx("k1/81f72115cf18.diff")
        lines = real.split(b"\n")
        k = next(i for i, ln in enumerate(lines) if ln.startswith(b"+") and
                 not ln.startswith(b"+++"))
        lines[k] = b"+++ b/.git/config"
        a = P.admit(_patch(b"\n".join(lines)))
        self.assertIsInstance(a, P.Admitted)
        self.assertNotIn(".git/config", a.files.touched)

    def test_touched_includes_deletes_renames(self):
        a = P.admit(_patch(_fx("extra/65dfe9d167e9.diff")))
        self.assertIsInstance(a, P.Admitted)
        # `git diff --name-status -M 65dfe9d167e^ 65dfe9d167e` on the origin
        deleted = ("src/test/libpq_encryption/Makefile", "src/test/libpq_encryption/README",
                   "src/test/libpq_encryption/meson.build")
        old = "src/test/libpq_encryption/t/001_negotiate_encryption.pl"
        new = "src/interfaces/libpq/t/005_negotiate_encryption.pl"
        self.assertEqual(a.files.deleted, deleted)
        self.assertEqual(a.files.renamed, ((old, new),))
        for p in deleted + (old, new, "src/interfaces/libpq/Makefile",
                            "src/interfaces/libpq/meson.build", "src/test/meson.build"):
            self.assertIn(p, a.files.touched)
        self.assertEqual(len(a.files.touched), 8)

    def test_mail_refusals(self):
        msg = (b"From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001\n"
               b"From: x <x@example.invalid>\nSubject: [PATCH] y\n")
        diff = _fx("k1/81f72115cf18.diff")
        self.assertEqual(self._why(msg + b"Content-Type: multipart/mixed; boundary=z\n\n" + diff,
                                   fmt="mbox"), "mime_multipart")
        self.assertEqual(self._why(msg + b"Content-Transfer-Encoding: base64\n\n" + diff,
                                   fmt="mbox"), "mail_encoding")
        self.assertEqual(self._why(diff, fmt="mbox"), "not_mbox")
        self.assertIsNone(self._why(msg + b"\n" + diff, fmt="mbox"))


@unittest.skipUnless(HAVE_ORIGIN, "no PostgreSQL origin repository")
class Mail(unittest.TestCase):

    def _fp(self, commit):
        return _git(ORIGIN, "format-patch", "-1", "--stdout", "--full-index", "--binary",
                    commit)

    def test_digest_ignores_mail_headers(self):
        e = _entry("k1/81f72115cf18.diff")
        mbox = self._fp(e["commit"])
        diff = _fx(e["file"])
        a_m, a_d = P.admit(_patch(mbox, fmt="mbox")), P.admit(_patch(diff))
        self.assertEqual(a_m.parts, (diff,))
        self.assertEqual(a_m.digest, a_d.digest)
        lines = mbox.split(b"\n")
        hdr_end = lines.index(b"")
        other = lines[:1] + [b"From: Someone Else <s@example.invalid>",
                             b"Message-Id: <other@example.invalid>",
                             b"Subject: [PATCH v7 3/9] reworded"] + lines[hdr_end:hdr_end + 1] \
            + [b"A different commit message.", b"", b"---"] + lines[lines.index(b"---") + 1:]
        self.assertEqual(P.admit(_patch(b"\n".join(other), fmt="mbox")).digest, a_d.digest)
        changed = diff.replace(b"\n+", b"\n+ ", 1)
        self.assertNotEqual(P.patch_digest([changed]), a_d.digest)
        # the digest is over parts, in order
        self.assertNotEqual(P.patch_digest([diff, changed]), P.patch_digest([changed, diff]))


def _scratch(testcase) -> str:
    d = tempfile.mkdtemp(prefix="pcg-patch-", dir=TMP_ROOT)
    testcase.addCleanup(shutil.rmtree, d, True)
    return d


@unittest.skipUnless(HAVE_ORIGIN, "no PostgreSQL origin repository")
@unittest.skipUnless(HAVE_REFLINK, scratch_dirs.NOT_RUN_REFLINK)
class ApplyReal(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._d = tempfile.mkdtemp(prefix="pcg-patch-", dir=TMP_ROOT)
        cls.pstate = os.path.join(cls._d, "pstate")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls._d, ignore_errors=True)

    def _apply(self, e, body=None, fmt="diff"):
        a = P.admit(_patch(body if body is not None else _fx(e["file"]), fmt=fmt))
        self.assertIsInstance(a, P.Admitted, e["file"])
        return a, P.apply_to_tree(e["parent"], a.parts, pstate=self.pstate, origin=ORIGIN)

    def test_apply_cached_tree_equals_F(self):
        k = 0
        bad = []
        for e in _k1():
            _a, t = self._apply(e)
            want = P.tree_of(e["commit"], ORIGIN)
            self.assertEqual(want, e["tree"])
            if t.ok and t.tree == want:
                k += 1
            else:
                bad.append((e["file"], t.tree, t.rejected))
        print(f"\nK1-patch tree check: {k}/44 (P == tree(F))")
        self.assertEqual(bad, [])
        self.assertEqual(k, 44)

    def test_does_not_apply_names_rejected_files(self):
        e = _entry("k1/81f72115cf18.diff")
        a = P.admit(_patch(_fx(e["file"])))
        # F's own diff on F: every hunk is already there
        t = P.apply_to_tree(e["commit"], a.parts, pstate=self.pstate, origin=ORIGIN)
        self.assertFalse(t.ok)
        self.assertEqual(t.failed_part, 0)
        self.assertTrue(set(t.rejected) <= set(a.files.touched) and t.rejected, t.rejected)

    def test_same_diff_same_tree_key(self):
        e = _entry("k1/81f72115cf18.diff")
        mbox = _git(ORIGIN, "format-patch", "-1", "--stdout", e["commit"])  # short index
        a1, t1 = self._apply(e)
        a2, t2 = self._apply(e, mbox, fmt="mbox")
        self.assertNotEqual(a1.digest, a2.digest)          # different diff text...
        self.assertEqual(t1.tree, t2.tree)                  # ...same tree P
        fd = builds.flags_digest(P.flags_for_patch(e["parent"])[0])
        k1, k2 = (P.untrusted_key(e["parent"], fd, t.tree) for t in (t1, t2))
        self.assertEqual(k1, k2)
        self.assertEqual(k1, f"p{e['parent'][:12]}-{fd[:8]}-{e['tree'][:12]}")

    def test_gnu17_rule_from_base(self):
        e = _entry("extra/bc5a4dfcf739.diff")
        _a, t = self._apply(e)
        self.assertEqual(t.tree, e["tree"])
        conf = P.blob_at(t.tree, "configure", pstate=self.pstate, origin=ORIGIN)
        self.assertIsNotNone(conf)
        self.assertNotIn(builds.STDBOOL_CHECK, conf)        # P no longer needs gnu17...
        flags, rule = P.flags_for_patch(e["parent"])
        self.assertTrue(rule.startswith("gnu17"))           # ...the base does, and wins
        self.assertIn("-std=gnu17", flags[-1])

    def test_upstream_is_checked_not_believed(self):
        e = _entry("k1/81f72115cf18.diff")
        _a, t = self._apply(e)
        ok = _patch(b"", prov={"commit": e["commit"]})
        self.assertIsNone(P.upstream_gate(ok, t, origin=ORIGIN))
        lie = _patch(b"", prov={"commit": e["parent"]})
        self.assertEqual(P.upstream_gate(lie, t, origin=ORIGIN),
                         "UNTESTED(upstream_tree_not_published)")
        self.assertEqual(P.upstream_gate(_patch(b""), t, origin=ORIGIN),
                         "UNTESTED(upstream_without_commit)")


def _snapshot(gitdir: str, hashes: bool) -> dict:
    out = {}
    for d, _dirs, files in os.walk(gitdir):
        for f in files:
            full = os.path.join(d, f)
            st = os.lstat(full)
            row = (st.st_size, st.st_mtime_ns, st.st_mode)
            if hashes:
                with open(full, "rb") as fh:
                    row += (hashlib.sha256(fh.read()).hexdigest(),)
            out[os.path.relpath(full, gitdir)] = row
    return out


@unittest.skipUnless(HAVE_REFLINK, scratch_dirs.NOT_RUN_REFLINK)
class NeverWritesOrigin(unittest.TestCase):

    def test_apply_never_writes_origin_synthetic(self):
        """A tmp origin: one patch whose result is new (objects must land in pstate) and one
        whose result already exists there (git must not freshen the origin's files)."""
        d = _scratch(self)
        org = os.path.join(d, "origin")
        os.makedirs(org)
        _git(org, "init", "-q")
        with open(os.path.join(org, "a.c"), "w") as f:
            f.write("int a;\n")
        _git(org, "add", "a.c")
        _git(org, "-c", "user.name=t", "-c", "user.email=t@t.invalid", "commit", "-qm", "1")
        c1 = _git(org, "rev-parse", "HEAD").decode().strip()
        with open(os.path.join(org, "a.c"), "w") as f:
            f.write("int a;\nint b;\n")
        _git(org, "-c", "user.name=t", "-c", "user.email=t@t.invalid", "commit", "-qam", "2")
        c2 = _git(org, "rev-parse", "HEAD").decode().strip()
        existing = _git(org, "diff", "--full-index", c1, c2)
        with open(os.path.join(org, "a.c"), "w") as f:
            f.write("int a;\nint b;\nint c;\n")
        new = _git(org, "diff", "--full-index")              # result exists nowhere
        _git(org, "checkout", "-q", "--", "a.c")
        _git(org, "gc", "-q")                                # packs, like the real origin
        for dd, _ds, fs in os.walk(os.path.join(org, ".git")):
            for f in fs:
                os.utime(os.path.join(dd, f), (1_000_000_000, 1_000_000_000))
        before = _snapshot(os.path.join(org, ".git"), hashes=True)
        ps = os.path.join(d, "pstate")
        t_new = P.apply_to_tree(c2, [new], pstate=ps, origin=org)
        t_old = P.apply_to_tree(c1, [existing], pstate=ps, origin=org)
        t_bad = P.apply_to_tree(c1, [new], pstate=ps, origin=org)
        self.assertTrue(t_new.ok and t_old.ok and not t_bad.ok)
        self.assertEqual(t_old.tree, _git(org, "rev-parse", c2 + "^{tree}").decode().strip())
        self.assertEqual(_snapshot(os.path.join(org, ".git"), hashes=True), before)
        # the new tree is in pstate only
        r = subprocess.run(["git", "-C", org, "cat-file", "-e", t_new.tree],
                           capture_output=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIsNotNone(P.blob_at(t_new.tree, "a.c", pstate=ps, origin=org))

    @unittest.skipUnless(HAVE_ORIGIN, "no PostgreSQL origin repository")
    def test_apply_never_writes_origin(self):
        """The real origin: index, refs, HEAD and every object file (size, mtime, mode) are
        unchanged after successful and failing applies."""
        gitdir = os.path.join(ORIGIN, ".git")
        before = _snapshot(gitdir, hashes=False)
        ps = os.path.join(_scratch(self), "pstate")
        n_ok = 0
        for e in _k1()[:6] + [_entry("extra/65dfe9d167e9.diff")]:
            a = P.admit(_patch(_fx(e["file"])))
            n_ok += P.apply_to_tree(e["parent"], a.parts, pstate=ps, origin=ORIGIN).ok
            self.assertFalse(P.apply_to_tree(e["commit"], a.parts, pstate=ps,
                                             origin=ORIGIN).ok)
        self.assertEqual(n_ok, 7)
        after = _snapshot(gitdir, hashes=False)
        changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
        self.assertEqual(changed, [])

    def test_pstate_inside_origin_refused(self):
        d = _scratch(self)
        org = os.path.join(d, "origin")
        os.makedirs(org)
        _git(org, "init", "-q")
        with self.assertRaises(ValueError):
            P.apply_to_tree("0" * 40, [b""], pstate=os.path.join(org, ".git", "x"), origin=org)
        with self.assertRaises(ValueError):
            P.apply_to_tree("master", [b""], pstate=os.path.join(d, "ps"), origin=org)


class Identity(unittest.TestCase):

    def test_untrusted_key_outside_inst(self):
        with tempfile.TemporaryDirectory() as home, mock.patch.dict(os.environ,
                                                                     {"PCG_HOME": home}):
            base, tree = "a" * 40, "b" * 40
            key = P.untrusted_key(base, "f" * 64, tree)
            self.assertEqual(key, f"p{'a' * 12}-ffffffff-{'b' * 12}")
            d = P.untrusted_dir(key)
            self.assertFalse(d.startswith(builds._p("inst") + os.sep))
            self.assertTrue(d.startswith(builds._p(P.UNTRUSTED_DIR) + os.sep))
            meta = {"schema": P.UNTRUSTED_SCHEMA, "sha": base, "flags_digest": "f" * 64,
                    "contrib": [], "regress_dir": "x"}
            self.assertFalse(builds._hit(meta, base, "f" * 64, [], True))
            os.makedirs(d)
            with open(os.path.join(d, "big"), "wb") as f:
                f.write(b"x" * 4096)
            os.makedirs(builds._p("inst"), exist_ok=True)
            builds.lru_gc(cap_bytes=0)
            self.assertTrue(os.path.exists(os.path.join(d, "big")))
            with self.assertRaises(ValueError):
                P.untrusted_dir("31f89191ff7b-fea428f9")


def _item(**over) -> dict:
    """A fully measured FIXES item; `over` sets dotted paths."""
    it = {"gate": None,
          "apply": {"ok": True, "tree": "b" * 40, "rejected": [], "refused": None},
          "build": {"ok": True, "class": "ok", "base_built": True},
          "reproducer": {"base_verdict": "REPRODUCED", "patched_verdict": "NOT_REPRODUCED"},
          "tests": {"selection": [{"dir": "src/test/regress", "reason": "x"}], "not_run": [],
                    "new_failures": [], "patch_test_failures": []}}
    for k, v in over.items():
        cur = it
        path = k.split("__")
        for p in path[:-1]:
            cur = cur[p]
        cur[path[-1]] = v
    return it


# One realisation of each row's condition (row index -> item overrides). Rows 3, 4 and 7
# have a second realisation on a different field, used when the first collides.
ROW = [
    {"apply__ok": False},
    {"build__ok": False, "build__class": "build_failed"},
    {"build__ok": False, "build__class": "timeout"},
    {"reproducer__base_verdict": "NOT_REPRODUCED"},
    {"tests__new_failures": ["alter_table"]},
    {"reproducer__patched_verdict": "REPRODUCED"},
    {"reproducer__patched_verdict": "INCONCLUSIVE(feature_absent)"},
    {"tests__not_run": [{"dir": "src/bin/pg_dump", "why": "no_loopback_profile"}]},
    {},
]
ALT = {2: {"reproducer__base_verdict": "INCONCLUSIVE(timeout)"},
       4: {"tests__patch_test_failures": ["new_test"]}}
STATUS = ["DOES_NOT_APPLY", "DOES_NOT_BUILD", "INCONCLUSIVE(timeout)",
          "UNTESTED(base_not_reproduced)", "BREAKS(tests)", "DOES_NOT_FIX",
          "INCONCLUSIVE(feature_absent)", "INCONCLUSIVE(tests_not_run)", "FIXES"]
# pairs that cannot hold together: both rows are a value of reproducer.patched_verdict
EXCLUSIVE = {(5, 6), (5, 7), (5, 8), (6, 7), (6, 8)}


class Precedence(unittest.TestCase):

    def test_precedence_table(self):
        self.assertEqual(P.PRECEDENCE, (
            "DOES_NOT_APPLY", "DOES_NOT_BUILD", "INCONCLUSIVE(infra|timeout|resource)",
            "UNTESTED(base_not_reproduced)", "BREAKS(tests)", "DOES_NOT_FIX",
            "INCONCLUSIVE(feature_absent|not_run)", "INCONCLUSIVE(tests_not_run)", "FIXES"))
        for i in range(9):
            self.assertEqual(P.patch_verdict(_item(**ROW[i])), STATUS[i], f"row {i} alone")
            self.assertEqual(P.precedence_row(STATUS[i]), i)
        pairs = 0
        for i in range(9):
            for j in range(i + 1, 9):
                if (i, j) in EXCLUSIVE:
                    continue
                over = None
                for ri in (ROW[i], ALT.get(i)):
                    for rj in (ROW[j], ALT.get(j)):
                        if ri is not None and rj is not None and not set(ri) & set(rj):
                            over = {**rj, **ri}
                            break
                    if over is not None:
                        break
                self.assertIsNotNone(over, f"rows {i} and {j} have no joint realisation")
                got = P.patch_verdict(_item(**over))
                self.assertEqual(got, STATUS[i], f"rows {i} and {j}: {over}")
                pairs += 1
        for i, alt in ALT.items():
            self.assertEqual(P.patch_verdict(_item(**alt)), STATUS[i], f"row {i} alt")
        self.assertEqual(pairs, 36 - len(EXCLUSIVE))
        # gates and the refused form
        self.assertEqual(P.patch_verdict(_item(apply__ok=False, apply__refused="dotgit")),
                         "DOES_NOT_APPLY(refused:dotgit)")
        self.assertEqual(P.patch_verdict(_item(build__class="build_failed",
                                               build__base_built=False)),
                         "UNTESTED(base_not_built)")
        g = _item(apply__ok=False)
        g["gate"] = "UNTESTED(untrusted_patch_requires_isolated_backend)"
        self.assertEqual(P.patch_verdict(g), g["gate"])
        self.assertEqual(P.patch_verdict(_item(reproducer__patched_verdict="FLAKY(1/3)")),
                         "DOES_NOT_FIX")
        self.assertEqual(P.aggregate_status([{"status": "FIXES"},
                                             {"status": "BREAKS(tests)"},
                                             {"status": "INCONCLUSIVE(tests_not_run)"}]),
                         "BREAKS(tests)")

    def test_base_not_reproduced_untested(self):
        for b in ("NOT_REPRODUCED", "FLAKY(2/3)", "INCONCLUSIVE(feature_absent)"):
            it = _item(reproducer__base_verdict=b)
            self.assertEqual(P.patch_verdict(it), "UNTESTED(base_not_reproduced)", b)
            self.assertFalse(P.fixes_reproducer(it))
        self.assertTrue(P.fixes_reproducer(_item()))


def _layout(base12: str) -> S.Layout:
    return S.Layout.from_lines(_fx(f"layout/{base12}.txt").decode())


class TestsNotRun(unittest.TestCase):

    def test_tap_selected_gives_tests_not_run(self):
        e = _entry("extra/65dfe9d167e9.diff")
        a = P.admit(_patch(_fx(e["file"])))
        f = a.files
        sel = S.select(f.touched, f.added, f.deleted, f.renamed, layout=_layout(e["parent"][:12]))
        run, not_run = S.plan(sel)
        self.assertIn({"dir": "src/interfaces/libpq", "kind": "tap",
                       "why": "no_loopback_profile"}, not_run)
        it = _item(tests__selection=[s.to_dict() for s in sel], tests__not_run=not_run)
        self.assertEqual(P.patch_verdict(it), "INCONCLUSIVE(tests_not_run)")

    def test_tests_not_run_blocks_fixes(self):
        """D4 strict over the 44 K1 cases with their real reproducer verdicts (F^ base, F
        patched, from the K1 runs): any NOT RUN selection (TAP, harness_unsupported) or no
        test section at all gives INCONCLUSIVE(tests_not_run), never FIXES."""
        with open(os.path.join(FX, "k1_reps.json")) as fh:
            reps = {c["sha12"]: c for c in json.load(fh)["cases"]}
        n_tap = n_fix = 0
        for e in _k1():
            r = reps[e["file"][3:15]]
            a = P.admit(_patch(_fx(e["file"])))
            f = a.files
            sel = S.select(f.touched, f.added, f.deleted, f.renamed,
                           layout=_layout(e["parent"][:12]))
            run, not_run = S.plan(sel)
            it = _item(reproducer__base_verdict=r["sides"]["F^"]["verdict"],
                       reproducer__patched_verdict=r["sides"]["F"]["verdict"],
                       tests__selection=[s.to_dict() for s in sel], tests__not_run=not_run)
            want = "INCONCLUSIVE(tests_not_run)" if not_run else "FIXES"
            self.assertEqual(P.patch_verdict(it), want, e["file"])
            n_tap += bool(not_run)
            n_fix += want == "FIXES"
            if not not_run:
                tdir = r["test_file"].rsplit("/sql/", 1)[0]
                unsup = {tdir: [r["test_file"].rsplit("/", 1)[1][:-4]]}
                _run, nr2 = S.plan(sel, unsupported=unsup)
                if any(s.dir == tdir for s in run):
                    it2 = _item(reproducer__patched_verdict="NOT_REPRODUCED",
                                tests__selection=[s.to_dict() for s in sel],
                                tests__not_run=nr2)
                    self.assertEqual(P.patch_verdict(it2), "INCONCLUSIVE(tests_not_run)")
        print(f"\nK1 44: TAP or other NOT RUN selected in {n_tap}, FIXES possible in {n_fix}")
        self.assertGreater(n_tap, 0)
        it = _item()
        it["tests"] = None
        self.assertEqual(P.patch_verdict(it), "INCONCLUSIVE(tests_not_run)")


class Trust(unittest.TestCase):

    def test_external_trust_untested(self):
        body = _fx("k1/81f72115cf18.diff")
        boom = mock.Mock(side_effect=AssertionError("apply must not run"))
        for backend in (None, "local", "podman", "upstream"):
            p = _patch(body, trust="external")
            it, adm = P.prepare_item(p, "a" * 40, pstate="/nonexistent", backend=backend,
                                     apply=boom)
            self.assertEqual(it["status"], "UNTESTED(untrusted_patch_requires_isolated_backend)")
            self.assertIsNone(adm)
        p = _patch(body, trust="local")
        it, _ = P.prepare_item(p, "a" * 40, pstate="/nonexistent", backend=None, apply=boom)
        self.assertEqual(it["status"], "UNTESTED(local_patch_requires_patch_backend_local)")
        boom.assert_not_called()
        # a refused patch stops before the trust gate too, and before any git
        it, _ = P.prepare_item(_patch(_fx("extra/1358801b7a7a.diff"), trust="local"),
                               "a" * 40, pstate="/nonexistent", backend="local", apply=boom)
        self.assertEqual(it["status"], "DOES_NOT_APPLY(refused:binary)")
        boom.assert_not_called()

    def test_local_with_backend_applies(self):
        body = _fx("k1/81f72115cf18.diff")
        fake = mock.Mock(return_value=P.AppliedTree("a" * 40, "c" * 40))
        it, adm = P.prepare_item(_patch(body, trust="local"), "a" * 40, pstate="/x",
                                 backend="local", apply=fake)
        fake.assert_called_once()
        self.assertIsNone(it["status"])
        self.assertTrue(it["apply"]["ok"])
        self.assertEqual(it["patch_digest"], adm.digest)
        self.assertTrue(it["patch_controlled_text"])


if __name__ == "__main__":
    unittest.main()
