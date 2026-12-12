# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round 11 (hard/r11/fix-r11-e1.md): the round-10 verifier's findings. Every test marked
"fails before" FAILS (or errors) on freeze-e1.1f and passes after; the rest are controls or
kill a mutant (NEW-V3) of code freeze-e1.1f already had.

  CapOrigin      NEW-V1 / D11-CAP: a cap hit counts only from a server record (csvlog or the
                 verbose server log) with a C location that is not PL, and a disk errno only
                 in a file-access message template. Text no such record backs is
                 INCONCLUSIVE(uncorroborated cap text), and never blames the gate's cap.
  DiffSides      NEW-V2: the differential sides' errors are a cap-hit source.
  CapMutants     NEW-V3: the '; disk_bytes N' suffix (vm06) and NOTICE records (vm11).
  K1NegativeOk   NEW-V5: a K1 negative target with runs but none ok is refused (exit 3).
  KerrorDiag     D11-KERR: registered post-hoc diagnoses printed next to the unchanged 9/30.
  LineWidth      NEW-V6: contract.md and the round-10/11 tests keep lines <= 100.
The kit summary tests (D11-SKIP, interrupted-step failures) are hard-run/test_kit.py SealR11.
No sandbox and no PostgreSQL install are needed."""
from __future__ import annotations

import contextlib
import csv
import io
import json
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from pg_claim_gate import oracles, run, runner_inner, sandbox, verify  # noqa: E402

UNC = "INCONCLUSIVE(uncorroborated cap text)"
PL_LOC = "exec_stmt_raise, pl_exec.c:3911"
MD_LOC = "mdzeroextend, md.c:626"          # the outside capture's own psql LOCATION line
ENOSPC = 'could not extend file "base/5/16384" with FileFallocate(): No space left on device'
HEAD = "2026-11-06 14:37:26.588 -03 [30] "
# words that put the cause on the gate's own disk cap (P2: never for printed text)
BLAME = ("cap hit", "work dir", "disk_bytes", "ENOSPC in", "address-space cap",
         "as_bytes")


def csv_record(severity: str, sqlstate: str, message: str, location: str,
               pid: int = 30) -> str:
    """One csvlog row in runner_inner.CSV_COLUMNS order (the runner's own parser reads it)."""
    row = dict.fromkeys(runner_inner.CSV_COLUMNS, "")
    row.update(log_time="2026-11-06 14:37:26.588 -03", pid=str(pid), severity=severity,
               sqlstate=sqlstate, message=message, location=location,
               backend_type="client backend")
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerow([row[c] for c in runner_inner.CSV_COLUMNS])
    return buf.getvalue()


def log_entry(severity: str, sqlstate: str, message: str, location: str = "") -> str:
    """A verbose server-log entry (log_line_prefix '%m [%p] ', log_error_verbosity=verbose)."""
    s = f"{HEAD}{severity}:  " + (f"{sqlstate}: " if sqlstate else "") + message + "\n"
    return s + (f"{HEAD}LOCATION:  {location}\n" if location else "")


def result(psql: str = "", log: str = "", csvtext: str = "", variants: dict | None = None,
           pids: tuple = (30,), token: str = "") -> "run.RunResult":
    """run._parse over a run directory holding what the runner writes for one step."""
    d = tempfile.mkdtemp(prefix="pcg-r11-", dir="/dev/shm")
    try:
        lb, cb = log.encode(), csvtext.encode()
        res = {"status": "ok", "detail": "", "setup_errors": [],
               "steps": [{"index": 0, "text": "select 1;", "output": psql,
                          "errors": runner_inner.parse_errors(psql),
                          "lost_connection": False, "executed": True, "sqlstate": ""}],
               "variants": variants or {}, "plan_guard": {"ran": False},
               "corruption": {"ran": False}, "server_version": "19beta2",
               "log_offsets": [0, len(lb)], "csv_offsets": [0, len(cb)],
               "report_backend_pids": list(pids), "anchor_token": token}
        for p, b in (("result.json", json.dumps(res).encode()),
                     (f"{runner_inner.LOG_DIR}/{runner_inner.LOG_FILE}", lb),
                     (f"{runner_inner.LOG_DIR}/{runner_inner.CSV_FILE}", cb),
                     ("steps.out", psql.encode())):
            os.makedirs(os.path.dirname(os.path.join(d, p)), exist_ok=True)
            with open(os.path.join(d, p), "wb") as f:
                f.write(b)
        sb = sandbox.SandboxResult(0, "ok", f"@@pcg-result {os.path.join(d, 'result.json')}\n",
                                   False, 1.0, "test")
        return run._parse(sb, d, {"mode": "default", "flavor": "cassert"})
    finally:
        shutil.rmtree(d, ignore_errors=True)


ORACLES = {
    "output": {"kind": "output", "compare": "exact", "match": "bug", "step": 0, "expected": "1"},
    "error_present": {"kind": "error_present", "sqlstate": "22012"},
    "error_absent": {"kind": "error_absent"},
    "crash": {"kind": "crash"},
    "differential": {"kind": "differential", "q1": "select 1", "q2": "select 1"},
}


def verdicts(r) -> dict:
    out = {}
    for name, orc in ORACLES.items():
        claim = {"reproducer": {"kind": "sql", "steps": ["select 1;"]}, "oracle": dict(orc)}
        out[name] = verify.build_verdict([oracles.evaluate(claim, r)])[0]
    return out


def outside_capture() -> tuple[str, str]:
    """(psql output, server log) of Manu's outside disk-fill run (the R9-D fixture): a server
    log written without verbose locations, no csvlog."""
    from tests.test_r10 import disk_fill_output, split_sandbox_output
    psql, log, _stmt = split_sandbox_output(disk_fill_output())
    return psql, log


# ------------------------------------------------------------------ NEW-V1 / D11-CAP
class CapOrigin(unittest.TestCase):
    def assert_uncorroborated(self, r):
        self.assertEqual(r.status, "uncorroborated_cap", r.detail)
        self.assertTrue(r.detail.startswith("uncorroborated cap text in "), r.detail)
        for w in BLAME:
            self.assertNotIn(w, r.detail)
        self.assertNotIn("cap_hit", r.evidence)
        lim = sandbox.Limits(disk_bytes=200 << 20)
        self.assertIsNone(run.cap_limit(r, sandbox.SandboxResult(0, "ok", "", False, 1.0, "t"),
                                        lim))
        for name, v in verdicts(r).items():
            self.assertEqual(v, UNC, name)

    def test_printed_disk_text_alone_is_not_a_cap(self):
        # fails before (r10: resource). Probe A of verify-r10: a tuple the report printed.
        r = result("ERROR:  No space left on device\n")
        self.assertEqual(r.status, "ok", r.detail)
        self.assertNotIn("uncorroborated_cap", r.evidence)

    def test_printed_53100_with_no_server_record_is_uncorroborated(self):
        # fails before. Probe A2: a dropped psql error with SQLSTATE 53100.
        self.assert_uncorroborated(result("ERROR:  53100: anything\n"))

    def test_dropped_template_text_is_uncorroborated(self):
        # fails before: the real message as a psql line, no record behind it (a lost log)
        self.assert_uncorroborated(result(f"ERROR:  53100: {ENOSPC}\n"))

    def test_pl_raise_53100_is_the_reports_own_error(self):
        # fails before. Probe B: RAISE ... USING ERRCODE '53100'; csvlog location pl_exec.c
        r = result(f"ERROR:  53100: forged\nLOCATION:  {PL_LOC}\n",
                   csvtext=csv_record("ERROR", "53100", "forged", PL_LOC))
        self.assertEqual(r.status, "ok", r.detail)
        self.assertNotIn("cap_hit", r.evidence)
        self.assertNotIn("uncorroborated_cap", r.evidence)
        (e,) = r.steps[0].errors
        self.assertTrue(e["reporter_made"])

    def test_pl_raise_in_the_server_log_is_not_a_cap(self):
        # fails before: the verbose server-log entry of the same RAISE
        r = result(log=log_entry("ERROR", "53100", ENOSPC, PL_LOC))
        self.assertEqual(r.status, "ok", r.detail)

    def test_echoed_identifier_is_not_a_cap(self):
        # fails before. Probe C: 42P01 echoing a reporter-chosen name, server origin, non-PL
        msg = 'relation "No space left on device" does not exist'
        r = result(f"ERROR:  42P01: {msg}\n",
                   csvtext=csv_record("ERROR", "42P01", msg, "parserOpenTable, "
                                                             "parse_relation.c:1452"))
        self.assertEqual(r.status, "ok", r.detail)
        # a reporter path inside a real file-access template: the errno at the end is real
        msg = 'could not open file "x: No space left on device": No such file or directory'
        r = result(f"ERROR:  58P01: {msg}\n",
                   csvtext=csv_record("ERROR", "58P01", msg, "pg_read_file, genfile.c:274"))
        self.assertEqual(r.status, "ok", r.detail)

    def test_server_record_without_location_is_uncorroborated(self):
        # fails before: the outside capture as written (no csvlog, no LOCATION in its log)
        psql, log = outside_capture()
        self.assertIn("No space left on device", log)
        self.assert_uncorroborated(result(psql, log))

    def test_server_records_with_c_location_are_cap_hits(self):
        # control (resource before and after): csvlog, then the verbose server log
        # (round 12: the XX000 "Disk quota exceeded" case is no cap hit, test_r12)
        # round 16b (NEW-R16-L2): only the csvlog record names the cap; the same entry in the
        # stderr log alone is uncorroborated (test_r16b.CapBlameCsvlogOnly)
        r = result(f"ERROR:  53100: {ENOSPC}\n", log=log_entry("ERROR", "53100", ENOSPC, MD_LOC))
        self.assertEqual(r.status, run.UNCORROBORATED_CAP, r.detail)
        for kw in ({"csvtext": csv_record("ERROR", "53100", ENOSPC, MD_LOC)},
                   {"csvtext": csv_record("ERROR", "53100", ENOSPC, MD_LOC),
                    "log": log_entry("ERROR", "53100", ENOSPC, MD_LOC)}):
            r = result(f"ERROR:  53100: {ENOSPC}\n", **kw)
            self.assertEqual(r.status, "resource", (kw, r.detail))
            self.assertTrue(r.detail.startswith(
                "work dir cap (bytes or inodes) hit: ENOSPC in step 0"), r.detail)
            self.assertEqual(r.evidence["cap_hit"]["location"], MD_LOC)

    def test_a_continuation_line_never_starts_a_server_log_entry(self):
        # control: a message's own newline is logged with a leading tab (append_with_tabs)
        log = log_entry("ERROR", "P0001", "x") + "\t" + log_entry("ERROR", "53100", ENOSPC,
                                                                    MD_LOC).replace("\n", "\n\t")
        self.assertEqual(result(log=log).status, "ok")

    def test_server_entries_take_their_own_location(self):
        # the LOCATION line belongs to its entry; another pid's entry is not read
        log = (log_entry("ERROR", "53100", ENOSPC) + "2026-11-06 14:37:26.588 -03 [31] "
               f"LOCATION:  {MD_LOC}\n")
        ents = run.server_log_entries(log)
        self.assertEqual([e["location"] for e in ents], [""])
        ents = run.server_log_entries(log_entry("ERROR", "53100", ENOSPC, MD_LOC)
                                      .replace("LOCATION", "HINT:  Check free disk space.\n"
                                               + HEAD + "LOCATION", 1))
        self.assertEqual(ents[0]["location"], MD_LOC)


# ------------------------------------------------------------------ NEW-V2
SIDE_ERR = {"ran": True, "value": None, "error": "ERR:53100",
            "raw": f"ERROR:  53100: {ENOSPC}\n", "value2": None, "error2": "ERR:53100",
            "nondeterministic": False}
SIDE_OK = {"ran": True, "value": "3", "error": None, "raw": "3\n", "value2": "3",
           "error2": None, "nondeterministic": False}
DIFF = {"reproducer": {"kind": "sql", "steps": ["select 1;"]},
        "oracle": {"kind": "differential", "q1": "select count(*) from t",
                   "q2": "select count(*) from t2"}}


class DiffSides(unittest.TestCase):
    def judge(self, r) -> str:
        return verify.build_verdict([oracles.evaluate(DIFF, r)])[0]

    def test_side_53100_with_lost_logs_is_inconclusive(self):
        # fails before (NOT_REPRODUCED: "an error is not a wrong answer", decided)
        r = result("1\n", variants={"q1": SIDE_ERR, "q2": SIDE_OK})
        self.assertEqual(r.status, "uncorroborated_cap", r.detail)
        self.assertIn("differential side q1", r.detail)
        self.assertEqual(self.judge(r), UNC)

    def test_side_sqlstate_only_counts(self):
        # fails before: the side's error field alone (raw cut by the 2000-byte tail)
        side = dict(SIDE_ERR, raw="")
        self.assertEqual(result("1\n", variants={"q1": SIDE_OK, "q2": side}).status,
                         "uncorroborated_cap")

    def test_side_with_its_server_record_is_resource(self):
        # control: the record is there, so the server says the cap was hit
        r = result("1\n", csvtext=csv_record("ERROR", "53100", ENOSPC, MD_LOC),
                   variants={"q1": SIDE_ERR, "q2": SIDE_OK})
        self.assertEqual(r.status, "resource", r.detail)
        self.assertEqual(self.judge(r), "INCONCLUSIVE(resource)")

    def test_side_raised_by_pl_is_the_reports_error(self):
        # fails before (resource): a side function's RAISE ... USING ERRCODE '53100'
        # round 12 (F3): by record identity, each repetition's RAISE in its own anchor window
        side = dict(SIDE_ERR, raw="ERROR:  53100: forged\n")
        tok = "4f42ecd43265bd11"

        def anc(label):
            return csv_record("LOG", "00000", f"statement: {runner_inner.anchor_query(tok, label)}",
                              "exec_simple_query, postgres.c:1087")
        rec = csv_record("ERROR", "53100", "forged", PL_LOC)
        r = result("1\n", csvtext=anc("vq1") + rec + anc("vq1.2") + rec,
                   variants={"q1": side, "q2": SIDE_OK}, token=tok)
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual(self.judge(r), "NOT_REPRODUCED")


# ------------------------------------------------------------------ NEW-V3
class CapMutants(unittest.TestCase):
    def test_resource_detail_ends_with_the_configured_disk_bytes(self):
        # kills vm06 (the '; disk_bytes N' suffix removed): run_claim end to end, the sandbox
        # replaced by one that leaves the runner's files of a disk-full step
        lim = sandbox.Limits(disk_bytes=200 << 20)

        def fake_run(argv, workdir, **kw):
            res = {"status": "ok", "detail": "", "setup_errors": [],
                   "steps": [{"index": 0, "text": "select 1;", "output": "",
                              "errors": [], "lost_connection": False, "executed": True,
                              "sqlstate": ""}],
                   "variants": {}, "plan_guard": {"ran": False}, "corruption": {"ran": False},
                   "server_version": "19beta2", "log_offsets": [0, 0], "csv_offsets": [0, 0]}
            cb = csv_record("ERROR", "53100", ENOSPC, MD_LOC).encode()
            res["csv_offsets"] = [0, len(cb)]
            for p, b in (("result.json", json.dumps(res).encode()),
                         (f"{runner_inner.LOG_DIR}/{runner_inner.LOG_FILE}", b""),
                         (f"{runner_inner.LOG_DIR}/{runner_inner.CSV_FILE}", cb),
                         ("steps.out", b"")):
                os.makedirs(os.path.dirname(os.path.join(workdir, p)), exist_ok=True)
                with open(os.path.join(workdir, p), "wb") as f:
                    f.write(b)
            return sandbox.SandboxResult(0, "ok", f"@@pcg-result {workdir}/result.json\n",
                                         False, 1.0, "fake")
        claim = {"reproducer": {"kind": "sql", "steps": ["select 1;"]},
                 "oracle": {"kind": "error_absent"}}
        with mock.patch.object(run.sandbox, "run", fake_run):
            r = run.run_claim(claim, run.LocalInstall("/nonexistent/bin"), limits=lim)
        self.assertEqual(r.status, "resource", r.detail)
        self.assertTrue(r.detail.endswith(f"; disk_bytes {200 << 20}"), r.detail)
        self.assertEqual(r.sandbox["limit"]["configured"], 200 << 20)
        self.assertTrue(r.sandbox["limit"]["observed"]["reported_by"]
                        .startswith("server error in the steps: 53100 could not extend"))

    def test_notice_and_warning_records_are_never_cap_hits(self):
        # kills vm11 (NOTICE added to the severities): a C-located NOTICE / WARNING record
        # round 15 (wide net): a C-located WARNING / LOG resource record makes the run
        # undecided without blaming a cap; a NOTICE is never read
        for sev in ("NOTICE", "WARNING", "LOG"):
            r = result(csvtext=csv_record(sev, "53100", ENOSPC, MD_LOC))
            self.assertEqual(r.status, "ok" if sev == "NOTICE" else "possible_resource", sev)
            self.assertNotIn("uncorroborated_cap", r.evidence)
            self.assertNotIn("cap_hit", r.evidence)
        self.assertEqual(result("NOTICE:  No space left on device\n").status, "ok")


# ------------------------------------------------------------------ NEW-V5
class K1NegativeOk(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, os.path.join(ROOT, "calib", "negatives"))
        import k1_oracle
        self.k = k1_oracle
        self.out = tempfile.mkdtemp(prefix="pcg-r11-neg-", dir="/dev/shm")
        self.addCleanup(shutil.rmtree, self.out, True)
        for p in (mock.patch.object(self.k, "OUT", self.out),
                  mock.patch.object(self.k.variant, "make_variant", lambda *a, **k: None),
                  mock.patch.object(self.k, "_load_oracles", lambda n: oracles)):
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def measured(statuses: dict):
        m = verify.Measured()
        for i, (lab, sts) in enumerate(statuses.items()):
            sha = f"{i:040x}"
            m.builds.append({"labels": [lab], "sha": sha, "verdict": "INCONCLUSIVE(not_run)",
                             "reason": "not_run", "build_error_class": "", "build_error": "",
                             "install": object()})
            m.runs[sha] = [types.SimpleNamespace(status=s, detail="x") for s in sts]
        return m

    def test_target_with_runs_but_none_ok_is_refused(self):
        # round 16 (decision of 2026-11-07): such a case is NOT EVALUABLE, never judged; here
        # every case of the selection measures this way, so the vacuity guard refuses the
        # negative (K1Refused, never SystemExit)
        m = self.measured({"fixed_by": ["ok"] * 3, "fixed_by^": ["infra_error"] * 3})
        with mock.patch.object(self.k.verify, "measure", lambda c, o, **kw: m), \
                contextlib.redirect_stdout(io.StringIO()) as buf:
            with self.assertRaises(self.k.K1Refused) as cm:
                self.k.run()
        self.assertIn("vacuity guard", str(cm.exception))
        self.assertIn("NOT EVALUABLE", buf.getvalue())
        self.assertEqual(self.k.refusal(m), "")
        self.assertIn("fixed_by^: no ok run (3 runs, statuses infra_error)",
                      self.k.not_evaluable(m))

    def test_one_ok_run_is_enough(self):
        # control
        m = self.measured({"fixed_by": ["ok", "timeout"], "fixed_by^": ["ok"]})
        self.assertEqual(self.k.refusal(m), "")


# ------------------------------------------------------------------ D11-KERR
KERROR_SEL = "ec78cb674d0ef7c56d36bfbebe13caa131819d8155c4912ff6b0d36f6bfe0850"


def _calib(mod: str):
    sys.path.insert(0, os.path.join(ROOT, "calib"))
    return __import__(mod)


class KerrorDiag(unittest.TestCase):
    def test_diagnoses_registered_selection_unchanged(self):
        # fails before (no registry.load_diagnoses, no diagnoses.json)
        reg = _calib("registry")
        doc, why = reg.load_diagnoses("kerror")
        self.assertEqual(why, "")
        self.assertEqual(doc["selection_sha256"], KERROR_SEL)
        self.assertTrue(doc["made_after_results"])
        by: dict = {}
        for d in doc["diagnoses"]:
            by.setdefault(d["class"], set()).add(d["id"])
        self.assertEqual({k: len(v) for k, v in by.items()},
                         {"same-message": 5, "same-sqlstate-other-message": 4})
        self.assertIn("0a27c3d0f733", by["same-sqlstate-other-message"])
        self.assertEqual(doc["source"]["scan"], "hard/side/kerror-scan.json")
        # the selection and its registration did not move (P7)
        self.assertEqual(reg.sha256_file(os.path.join(ROOT, "calib", "kerror",
                                                      "selection.json")), KERROR_SEL)
        self.assertEqual(reg.last_registration(os.path.join(
            ROOT, "calib", "kerror", "registrations.log"))["sha256"], KERROR_SEL)
        sel, rows = reg.load("kerror")
        self.assertEqual(len(rows), 30)

    def test_printed_next_to_the_unchanged_headline(self):
        # fails before: the HYBRID kerror results (9 WRONG) through results_txt
        rt = _calib("results_txt")
        with open(os.path.join(ROOT, "tests", "fixtures", "r4_calib",
                               "kerror_hybrid_r3_results.json")) as f:
            doc = json.load(f)
        txt = "\n".join(rt._set("kerror", doc))
        self.assertIn("recall over all cases      9/30 = 0.300", txt)
        self.assertIn("recall over decided cases  9/18 = 0.500", txt)
        flat = " ".join(txt.split())
        self.assertIn("9 of the 9 WRONG rows are label errors of the set", flat)
        self.assertIn("5 identical message at F^, 4 another message at F^", flat)
        self.assertIn("made after seeing results, not a calibration figure", flat)
        self.assertIn("The figures above are unchanged.", flat)
        self.assertTrue(all(len(ln) <= 100 for ln in txt.splitlines()
                            if "post-hoc" in ln or "WRONG rows" in ln))
        # another set prints nothing of it
        self.assertNotIn("post-hoc", "\n".join(rt._set("kcrash", dict(doc, rows=[]))))

    def test_a_changed_diagnosis_file_is_refused(self):
        # fails before (no loader): an edit without a new registration row prints nothing
        reg = _calib("registry")
        with tempfile.TemporaryDirectory(dir="/dev/shm") as t:
            shutil.copytree(os.path.join(ROOT, "calib", "kerror"), os.path.join(t, "kerror"))
            p = os.path.join(t, "kerror", "diagnoses.json")
            with open(p) as f:
                d = json.load(f)
            d["diagnoses"].pop()
            with open(p, "w") as f:
                json.dump(d, f)
            doc, why = reg.load_diagnoses("kerror", base=t)
            self.assertIsNone(doc)
            self.assertIn("is not its last registration", why)


# ------------------------------------------------------------------ NEW-V6
def _long(rel: str) -> list[tuple[int, str]]:
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return [(i, ln) for i, ln in enumerate(f, 1) if len(ln.rstrip("\n")) > 100]


class LineWidth(unittest.TestCase):
    def test_no_line_over_100(self):
        # fails before (test_r10.py line 536)
        for rel in ("tests/test_r10.py", "tests/test_r11.py", "hard-run/MANU.md",
                    "hard-run/test_kit.py", "hard-run/kit.py", "pg_claim_gate/run.py",
                    "calib/results_txt.py", "calib/registry.py", "calib/negatives/k1_oracle.py"):
            self.assertEqual([i for i, _ in _long(rel)], [], rel)

    def test_contract_long_lines_are_only_the_old_table_rows(self):
        # fails before (the round-10 INCONCLUSIVE(resource) row, 502 characters): what is left
        # over 100 are the 13 table rows freeze-e1.1e already had (a row cannot wrap)
        long = _long("contract.md")
        self.assertEqual([i for i, ln in long if not ln.startswith("|")], [])
        self.assertLessEqual(len(long), 13)
        self.assertEqual([i for i, ln in long if "D10-" in ln or "D11-" in ln
                          or "INCONCLUSIVE(resource)" in ln], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
