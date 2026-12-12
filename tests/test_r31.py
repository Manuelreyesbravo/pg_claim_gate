# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round r31: the E3 results as published (results/e3).

S1: results/e3/e3.sha256 lists every published file of results/e3 and each sha256 matches.
S2: the exported campaigns (claim paths made relative, REWRITES.json) are read as the campaigns
their runs name: the journal and results.json check passes for all five, and a campaign changed
in any other byte is refused.
S3: export_rewrites.rewrite only rewrites claim paths and refuses anything it cannot undo.
S4: table-e3.md is what gen_table_e3.py writes from the published files, byte for byte.
S5: no absolute home path in what is published."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
E3 = os.path.join(ROOT, "results", "e3")
sys.path.insert(0, os.path.join(ROOT, "calib"))

import e2_inverse_report as IR  # noqa: E402
import e2_report as base  # noqa: E402
import export_rewrites as XR  # noqa: E402

CAMPAIGNS = ("partc/blame", "partc/rerun", "partd/blame", "partd/flip", "partd/rerun")


def published():
    out = []
    for d, _s, names in os.walk(E3):
        if "__pycache__" in d:
            continue
        for n in names:
            if n.endswith((".pid", ".lock")) or n == "e3.sha256":
                continue
            out.append(os.path.relpath(os.path.join(d, n), E3))
    return sorted(out)


class S1Manifest(unittest.TestCase):

    def test_manifest_lists_every_file_and_verifies(self):
        with open(os.path.join(E3, "e3.sha256")) as f:
            lines = [ln.split("  ", 1) for ln in f.read().splitlines() if ln.strip()]
        listed = {p: h for h, p in lines}
        self.assertEqual(sorted(listed), published())
        for p, h in listed.items():
            with open(os.path.join(E3, p), "rb") as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), h, p)


class S2ExportedCampaigns(unittest.TestCase):

    def test_all_five_read_as_sealed(self):
        with open(os.path.join(E3, "REWRITES.json")) as f:
            rw = json.load(f)["files"]
        for c in CAMPAIGNS:
            L = IR.load_runs(os.path.join(E3, c))
            self.assertEqual(L["campaign_sha256"], rw[f"{c}/campaign.json"]["sealed_sha256"], c)
            for j in L["campaign"]["jobs"]:
                self.assertTrue(j["claim"].startswith("claims/"), c)

    def test_other_byte_changed_is_refused(self):
        tmp = tempfile.mkdtemp()
        try:
            shutil.copy(os.path.join(E3, "REWRITES.json"), tmp)
            dst = os.path.join(tmp, "partd", "blame")
            shutil.copytree(os.path.join(E3, "partd", "blame"), dst,
                            ignore=shutil.ignore_patterns("*.pid", "*.lock"))
            p = os.path.join(dst, "campaign.json")
            raw = open(p, "rb").read()
            self.assertIn(b'"reps": 3', raw)
            open(p, "wb").write(raw.replace(b'"reps": 3', b'"reps": 4', 1))
            with self.assertRaises(base.Refused):
                IR.load_runs(dst)
        finally:
            shutil.rmtree(tmp)


class S3Rewrite(unittest.TestCase):

    def camp(self, d, extra=""):
        return json.dumps({"jobs": [{"claim": f"{d}/claims/a.json"}], "note": extra},
                          sort_keys=True).encode()

    def test_rewrite_is_relative_and_reversible(self):
        out = XR.rewrite(self.camp("/w/x/blame"), "/w/x/blame")
        self.assertEqual(json.loads(out)["jobs"][0]["claim"], "claims/a.json")

    def test_prefix_elsewhere_is_refused(self):
        with self.assertRaises(ValueError):
            XR.rewrite(self.camp("/w/x/blame", "/w/x/blame/other"), "/w/x/blame")

    def test_unlisted_copy_is_its_plain_sha(self):
        tmp = tempfile.mkdtemp()
        try:
            p = os.path.join(tmp, "campaign.json")
            open(p, "wb").write(b"{}")
            self.assertEqual(XR.campaign_sha256(p), hashlib.sha256(b"{}").hexdigest())
        finally:
            shutil.rmtree(tmp)


class S4Table(unittest.TestCase):

    def test_table_is_generated(self):
        tmp = tempfile.mkdtemp()
        try:
            out = os.path.join(tmp, "t.md")
            subprocess.run([sys.executable, "-I", "-B", os.path.join(E3, "gen_table_e3.py"), out],
                           check=True, capture_output=True)
            with open(out, "rb") as a, open(os.path.join(E3, "table-e3.md"), "rb") as b:
                self.assertEqual(a.read(), b.read())
        finally:
            shutil.rmtree(tmp)


class S5Clean(unittest.TestCase):

    def test_no_absolute_home_path(self):
        # the export rewrote the runs' absolute claim paths (REWRITES.json); nothing published
        # names a home directory
        hits = []
        for p in published():
            with open(os.path.join(E3, p), "rb") as f:
                if b"/home/" in f.read():
                    hits.append(p)
        self.assertEqual(hits, [])
