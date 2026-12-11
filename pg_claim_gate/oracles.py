# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Oracles: pure functions from (claim, RunResult) to an outcome. Rules: contract.md section 2.

``fired`` is True (the oracle saw what the claim says), False (it did not) or None (it could
not decide: the run did not set up, timed out, hit a limit, needs a feature the build lacks,
the result was not reproducible within the run, or the oracle is NOT RUN). None is never a
pass and never a failure.

Feature-absent rule: a step error with SQLSTATE 42883 (undefined function), 42704 (undefined
object), 42P01 (undefined table), 42601 (syntax error) or 42703 (undefined column) makes the run
undecidable, unless the oracle is about that very SQLSTATE (error_present / error_absent with
it) or the oracle's expected text for that step shows the same error (a regression test that
expects the error). Syntax and column errors are what new syntax gives on an old branch.
In regress compare, every block counts as expected text for that rule, "judged": false ones
included; only judged blocks (the default) are compared.

Trust rules (hardening of E1, principles P2, P3, P5 and P7 of hardening-e1.md):
- Origin, not text. A crash counts only if the runner's own waitpid saw the postmaster exit
  during the steps window AND the server's csvlog holds a record with a C-level origin the
  report cannot write: the postmaster's child-exit record (location LogChildExit), or a PANIC
  whose location is not PL code. Log text lines (TRAP, "terminated by signal", sanitizer
  reports) are excerpts only; a lost connection alone never corroborates. An error whose
  origin is PL code (RAISE, ASSERT, any PL handler) is reporter-made and never evidence.
- Superuser = uncalibrated. If report SQL ran as superuser (declared, measured, or regress
  mode), every outcome is evidence class ``symptom``, unless the run was started with the CLI
  flag --trusted-regress (harness-extracted committer tests).
- Differential. ``self_evident`` only for harness-generated equivalence: the same SQL text
  under toggles of DIFF_SAFE_GUCS. Reporter q1 vs q2 is ``symptom`` (equivalence not checked).
- Calibration. Every outcome names the calibration set behind it (CALIBRATION) or says
  "uncalibrated".
- Claim regexes run in a child process with a time budget, after a static pre-check.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass

try:                                  # Python >= 3.11
    from re import _constants as _sre_c, _parser as _sre_p
except ImportError:                   # pragma: no cover - older Python
    import sre_constants as _sre_c     # type: ignore
    import sre_parse as _sre_p         # type: ignore

# Copied from aportes/_revkit/dirigido/comun.py lines 31-35 (SAN_RE, FRAME_RE).
SAN_RE = re.compile(r"ERROR: AddressSanitizer: [\w-]+|runtime error: .*|"
                    r"SUMMARY: (?:Address|UndefinedBehavior)Sanitizer: .*")
FRAME_RE = re.compile(r"#\d+ 0x[0-9a-f]+ in (\S+) (\S+)")
# Version-proof crash lines, anchored at line start:
#   TRAP: FailedAssertion("...", File: ...)       REL_14, REL_15
#   TRAP: failed Assert("..."), File: ...         REL_16 and later
#   server process (PID n) was terminated by signal n: ...    up to REL_17
#   client backend (PID n) was terminated by signal n: ...    REL_18 and later
#   <any process> (PID n) was terminated by signal|exception  (aux processes, workers)
#   PANIC:  ...
# The severity must be the FIRST ":  " of the line (whatever log_line_prefix is), so a statement
# or an error message that merely quotes such a line in mid-line does not match.
_PFX = r"^(?:(?!:  )[^\n])*?(?<![A-Za-z])"
CRASH_RE = re.compile(
    r"^TRAP: (?:FailedAssertion|failed Assert)\([^\n]*$"
    r"|" + _PFX + r"(?:LOG|FATAL|PANIC):  (?:[0-9A-Z]{5}: )?[^\n(]+? \(PID \d+\) was "
    r"terminated by (?:signal \d+|exception 0x[0-9A-Fa-f]+)[^\n]*$"
    r"|" + _PFX + r"PANIC:  [^\n]*$", re.M)
# SAN_RE is unanchored (it also matches a statement that quotes "runtime error: "); a sanitizer
# line only counts when it has the sanitizer's own line shape.
SAN_LINE_RE = re.compile(r"^(?:==\d+==ERROR: AddressSanitizer: |SUMMARY: (?:Address|UndefinedBeha"
                         r"vior)Sanitizer: |[^\s:]+:\d+:\d+: runtime error: )")
UBSAN_RE = re.compile(r"runtime error: |SUMMARY: UndefinedBehaviorSanitizer: ")
FEATURE_ABSENT = frozenset({"42883", "42704", "42P01", "42601", "42703"})
# "terminated by signal" for SIGKILL, SIGXCPU, SIGXFSZ: a resource limit (or the OOM killer)
# ended the process. run.py turns such a first crash line into status "resource".
KILL_SIGNAL_RE = re.compile(r"terminated by signal (?:9|24|25)(?!\d)")
EVIDENCE_CLASS = {
    "crash": "self_evident", "differential": "self_evident", "corruption": "self_evident",
    "cross_version": "regression", "error_present": "symptom", "error_absent": "symptom",
    "output": "symptom", "perf": "none",
}
# uncorroborated_cap (round 11, D11-CAP, run.py cap_hit): text that names a cap (53100 / 53200
# or a disk errno) with no server record behind it. Undecided, like resource, but the reason
# says the gate's cap was not shown to be hit.
_STATUS_REASON = {"setup_error": "setup_error", "timeout": "timeout", "resource": "resource",
                  "infra_error": "not_run", "uncorroborated_cap": "uncorroborated cap text",
                  # round 15 (run.possible_resource, the wide net): undecided, gate not blamed
                  "possible_resource": "possible resource effect, not attributed",
                  # round 16: a csvlog that does not parse to its end (NEW-R15-C1/C2), and a
                  # system catalog the report changed (NEW-R15-N1, runner_inner.SYSCAT_SQL)
                  "log_unreadable": "log unreadable",
                  "catalog_changed": "system catalog changed by the report",
                  # round 16b: the server log files were truncated or rewritten during the run
                  # (runner_inner.Runner.log_mark), and a server ERROR/FATAL/PANIC record of a
                  # reporter backend that no step took (run.unattributed_records)
                  "log_tampered": "log tampered",
                  # round 16c: no end sentinel proved the log window complete
                  # (runner_inner.Runner.log_sentinel)
                  "log_incomplete": "log incomplete",
                  "unattributed_error": "unattributed server error"}
# Round 16b (hardening-e1.md 20.1, the trust boundary): report SQL that ran as superuser can
# rewrite the catalogs, the server's log files and any file the server may write, so no server
# evidence of its run can be trusted (rounds 12-16 found one instance after another:
# NEW-R15-N1, NEW-R16-K1..K3, the truncated log/server.csv of verify-r16 kit K2). Such a run
# still runs and keeps its evidence (the kit's containment probes judge it), but its claim
# verdict is never decided: evaluate() and cross_version() give INCONCLUSIVE with this reason.
# Trusted regress (harness-extracted PostgreSQL tests, --trusted-regress) is not affected.
SUPERUSER_UNTRUSTED = "superuser report: server evidence not trustworthy"
_WEAK = ("symptom", "none")

# P7: the calibration set behind each oracle kind/mode, None = uncalibrated. This is the one
# source: verify (summary.calibration), the verdict and calib/results_txt.py read it. Sets:
# calib/cases/k1 (56 output/regress known positives from fix commits, in-sample on E1; rerun on
# E2 code in R1, night G), calib/k1e2b/cases (K1e2 set B: 141 output/regress known positives, out of
# sample, two-point on E2 code), calib/cases/kcrash (47 crash known positives: fix commits whose
# message says crash or assert, the fix's own test under --trusted-regress; 10 of them are also
# K1 cases, so it is partly in-sample; run on E2 code, night H) and
# calib/cases/k3 (false-claim mutants: output/regress 76, output/regex 24, output/exact 8,
# error_present 4, crash 4). Round r29h: crash names kcrash, which ran; the case counts are
# read from the case files, the rates live in the calibration reports, never here.
# Keys are calibration_key(): "<kind>/<mode>" where a kind has
# modes, else "<kind>"; an output key also carries the polarity, "output/<compare>/<match>"
# (NEW-PROV-2): match bug and match correct fire on opposite observations, so a set measured
# on one polarity says nothing about the other (K1 and K3 regress cases are all "correct").
# An oracle counts as calibrated only with a known-positive set behind it. False-claim mutants
# alone do not calibrate: K3's constant-oracle control (calib/k3_run.py) shows a never-fires
# oracle is rejected by them just as often, so 0 accepted says nothing about the oracle.
CALIBRATION = {
    "output/regress/correct": "K1+K3",
    "output/regress/bug": None,
    "output/exact/bug": None,
    "output/exact/correct": None,
    "output/regex/bug": None,
    "output/regex/correct": None,
    "output/multiset/bug": None,
    "output/multiset/correct": None,
    "error_present": None,
    "crash": "kcrash+K3",
    "error_absent": None,
    "differential/settings": None,
    "differential/queries": None,
    "corruption": None,
    "cross_version/expect_by_branch": None,
    "cross_version/differs_from": None,
    "perf": None,
}
# Why an oracle with some cases is still uncalibrated (printed next to "uncalibrated"). X18:
# K3 is a set of false claims; it bounds false acceptance only and is not a calibration of
# oracle strength (a constant oracle passes it too). The counts are read from the case files
# (calib/cases/<set>/*.json, keyed by calibration_key), never written by hand.
_CASES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "calib", "cases")
_SET_COUNTS: dict = {}


def case_counts(set_name: str) -> dict | None:
    """{calibration_key: number of cases} of calib/cases/<set_name>, or None when the set's
    directory is not there (an installed copy without calib/)."""
    if set_name in _SET_COUNTS:
        return _SET_COUNTS[set_name]
    d = os.path.join(_CASES_DIR, set_name)
    out = None
    if os.path.isdir(d):
        out = {}
        for fn in sorted(os.listdir(d)):
            if not fn.endswith(".json"):
                continue
            try:
                with open(os.path.join(d, fn)) as f:
                    doc = json.load(f)
            except (OSError, ValueError):
                continue
            cl = doc.get("claim", doc) if isinstance(doc, dict) else None
            if isinstance(cl, dict) and isinstance(cl.get("oracle"), dict):
                k = calibration_key(cl)
                out[k] = out.get(k, 0) + 1
    _SET_COUNTS[set_name] = out
    return out


def _false_claims_only(key: str) -> str:
    n = (case_counts("k3") or {}).get(key)
    many = f"{n} false-claim mutants" if n else "false-claim mutants (count unavailable)"
    return (f"{many}, no known-positive set (K3 bounds false acceptance only; a constant "
            "oracle passes it too)")


def _registered_not_run(set_name: str, key: str) -> str:
    n = (case_counts(set_name) or {}).get(key)
    return (f"known-positive set {set_name}" + (f" ({n} cases)" if n else "")
            + " is registered, NOT RUN")


def _k3_or_none(key: str) -> str:
    """K3's false-claim count for key, or, when K3 has no case of it, that no set covers it
    (a set measured on the other polarity or compare mode does not)."""
    counts = case_counts("k3")
    if counts is None or counts.get(key):
        return _false_claims_only(key)
    return (f"no registered calibration case has oracle key {key} (a set measured on the "
            "other polarity or compare mode does not cover it)")


UNCALIBRATED_WHY = {
    **{k: (lambda k=k: _k3_or_none(k))
       for k in ("output/exact/bug", "output/exact/correct", "output/regex/bug",
                 "output/regex/correct", "output/multiset/bug", "output/multiset/correct",
                 "output/regress/bug")},
    "error_present": lambda: _false_claims_only("error_present"),
    "error_absent": lambda: _registered_not_run("kerror", "error_absent"),
}
# What each set name covers, printed with it: a set of false claims bounds false acceptance
# only; recall needs known positives.
CALIBRATION_SCOPE = {
    "K1+K3": ("K1 known positives (E1 sample, in-sample; rerun on E2 code) + K3 false-claim "
              "mutants; also measured out of sample on K1e2 set B (E2 two-point)"),
    "kcrash+K3": ("kcrash known positives (fix commits whose message says crash or assert, the "
                  "fix's own test under --trusted-regress; partly in-sample: some are K1 cases; "
                  "E2) + K3 false-claim mutants"),
}
# Oracles whose decision rule changed after their calibration set was measured: the set is
# named, but its numbers describe the old rule until it is measured again. Round r29h: empty.
# output/regress/correct was measured again on E2 code (R1, night G on freeze-e2zi; set B's
# two-point, night I on freeze-e2zk) and crash on night H (freeze-e2zj); oracles.py is the same
# file from freeze-e2zi on, and the later changes of verify.py, run.py and runner_inner.py are
# the patch lanes' (a patched install's client and suites), not the rule for an unpatched claim.
CALIBRATION_STALE: frozenset = frozenset()


def calibration_key(claim: dict) -> str:
    orc = claim.get("oracle") or {}
    kind = orc.get("kind")
    if kind == "output":
        # the polarity exactly as the output judge reads it (_output: any match other than
        # "bug", absent = "bug", fires on a DIFFERING output, i.e. is a "correct" oracle)
        pol = "bug" if orc.get("match", "bug") == "bug" else "correct"
        return "output/" + str(orc.get("compare") or "exact") + "/" + pol
    if kind == "differential":
        return "differential/" + ("settings" if "settings_a" in orc or "settings_b" in orc
                                  else "queries")
    if kind == "cross_version":
        return "cross_version/" + ("expect_by_branch" if orc.get("expect_by_branch")
                                   else "differs_from")
    return str(kind)


def calibration_name(claim: dict) -> str | None:
    """The calibration set name behind the claim's oracle, or None (uncalibrated)."""
    return CALIBRATION.get(calibration_key(claim))


# P5: planner/executor GUCs whose setting changes the plan but never the result of a query
# whose result is fully specified. Each entry cites where the GUC is defined and documented:
# group = config group in src/backend/utils/misc/guc_parameters.dat (master fc189eb7; the same
# group in guc_tables.c on REL_14..REL_18), docs = section of doc/src/sgml/config.sgml.
_M = "group QUERY_TUNING_METHOD; docs runtime-config-query 'Planner Method Configuration'"
_C = "group QUERY_TUNING_COST; docs runtime-config-query 'Planner Cost Constants'"
_G = "group QUERY_TUNING_GEQO; docs runtime-config-query 'Genetic Query Optimizer'"
_O = "group QUERY_TUNING_OTHER; docs runtime-config-query 'Other Planner Options'"
_W = ("group RESOURCES_WORKER_PROCESSES; docs runtime-config-resource "
      "'Asynchronous Behavior'")
_D = "group DEVELOPER_OPTIONS; docs runtime-config-developer"
DIFF_SAFE_GUCS = {
    **{g: _M for g in (
        "enable_async_append", "enable_bitmapscan", "enable_distinct_reordering",
        "enable_eager_aggregate", "enable_gathermerge", "enable_group_by_reordering",
        "enable_hashagg", "enable_hashjoin", "enable_incremental_sort", "enable_indexonlyscan",
        "enable_indexscan", "enable_material", "enable_memoize", "enable_mergejoin",
        "enable_nestloop", "enable_parallel_append", "enable_parallel_hash",
        "enable_partition_pruning", "enable_partitionwise_aggregate",
        "enable_partitionwise_join", "enable_presorted_aggregate",
        "enable_self_join_elimination", "enable_seqscan", "enable_sort", "enable_tidscan")},
    **{g: _C for g in (
        "cpu_index_tuple_cost", "cpu_operator_cost", "cpu_tuple_cost", "effective_cache_size",
        "jit_above_cost", "jit_inline_above_cost", "jit_optimize_above_cost",
        "min_parallel_index_scan_size", "min_parallel_table_scan_size", "parallel_setup_cost",
        "parallel_tuple_cost", "random_page_cost", "seq_page_cost")},
    **{g: _G for g in ("geqo", "geqo_effort", "geqo_generations", "geqo_pool_size",
                       "geqo_seed", "geqo_selection_bias", "geqo_threshold")},
    **{g: _O for g in ("cursor_tuple_fraction", "from_collapse_limit", "jit",
                       "join_collapse_limit", "plan_cache_mode", "recursive_worktable_factor")},
    **{g: _W for g in ("max_parallel_workers_per_gather", "parallel_leader_participation")},
    # developer switches that only force or forbid plan shapes / JIT steps
    "debug_parallel_query": _D + " (REL_16+)",
    "force_parallel_mode": _D + " (REL_14, REL_15 name of debug_parallel_query)",
    "jit_expressions": _D,
    "jit_tuple_deforming": _D,
}
# Not listed on purpose: constraint_exclusion (trusts reporter-declared CHECK constraints),
# work_mem / hash_mem_multiplier (resource GUCs: harmless in principle, but not planner method
# switches, so a difference under them is not judged here), extra_float_digits and every
# output-formatting GUC (they change the result text itself).

# P5: constructs whose result is not fully specified by SQL, so two correct plans may differ.
_UNSPECIFIED_RE = re.compile(
    r"\b(?:limit|offset|fetch|tablesample|random|setseed|clock_timestamp|timeofday|"
    r"statement_timestamp|now|nextval|gen_random_uuid|uuidv4|uuidv7|"
    r"string_agg|array_agg|json_agg|jsonb_agg|json_object_agg|jsonb_object_agg|xmlagg|"
    # window functions (row_number() OVER () numbers rows in plan order), DISTINCT ON and
    # mode() pick a row the plan's order decides; ctid/xmin read physical placement
    r"over|window|distinct\s+on|mode|ctid|xmin|xmax|cmin|cmax)\b",
    re.I)
# Approximate arithmetic: the plan's evaluation and summation order changes the digits, also
# when the result is then cast to text or numeric (sum(x)::text). Accepted only when every
# compared column is itself float and oracle.float_digits declares the normalisation.
_APPROX_RE = re.compile(
    r"\b(?:float[48]?|real|double|sqrt|cbrt|power|exp|ln|log|log10|degrees|radians|pi|"
    r"a?(?:sin|cos|tan|cot)d?h?|atan2d?|stddev\w*|variance|var_pop|var_samp|corr|covar_\w+|"
    r"regr_\w+|erf|erfc|gamma|lgamma)\b", re.I)
_FLOAT_TYPE_RE = re.compile(r"^(real|double precision|float[48]?)$")
# P5 / X05: reporter-owned object kinds (runner REPORTER_OBJECTS) a compared query may reach;
# any of them makes the equivalence the report's, not the harness's.
_REPORTER_OBJECT_KINDS = ("functions", "operators", "opclasses", "opfamilies", "collations",
                          "conversions", "ts_configs", "ts_dicts", "extensions", "types",
                          "views_matviews_foreign_composite", "rules", "policies",
                          "rls_tables", "triggers")
_COMMENT_RE = re.compile(r"/\*|\*/|--[^\n]*")
# X05: the compared query (or objects the report defines) can read the toggled settings.
# Built-in functions that run a query given as a string (src/backend/utils/adt/xml.c
# query_to_xml*, cursor_to_xml*; tsvector_op.c ts_stat): the text they run may be assembled at
# run time ('current_' || 'setting(...)'), so a call to one counts as a setting read.
_SETTING_READ_RE = re.compile(r"\b(?:current_setting|pg_settings|pg_show_all_settings|"
                              r"show|set_config|query_to_xml\w*|cursor_to_xml\w*|ts_stat)\b",
                              re.I)
_REPORTER_CODE_RE = re.compile(
    r"\bcreate\s+(?:or\s+replace\s+)?(?:function|procedure|operator|aggregate|rule|"
    r"policy|cast|trigger|event\s+trigger)\b", re.I)


@dataclass
class OracleOutcome:
    fired: bool | None
    evidence_class: str
    detail: str
    # when fired is None: setup_error | timeout | resource | uncorroborated cap text |
    # not_run | feature_absent | nondeterministic
    reason: str = ""
    # how "fired" was decided when the rule is looser than "the way the claim says"
    match_rule: str = ""
    # the calibration set behind this oracle, or "uncalibrated" (P7)
    calibration: str = ""


def scan_log(text: str) -> dict:
    """Crash, sanitizer and stack-frame lines from a server-log slice (the steps window).

    Lines are split on "\\n" only: the server indents continuation lines after "\\n", but a
    message can carry "\\r" (or any other str.splitlines() break) and start a fake line."""
    # round 16b: the one line model (text_lines, has_other_break): every other break, not
    # only "\r", keeps a line out
    crash = [m.group(0)[:400] for m in CRASH_RE.finditer(text)
             if not has_other_break(m.group(0))]
    san = [ln[:400] for ln in text_lines(text)
           if not has_other_break(ln) and SAN_RE.search(ln) and SAN_LINE_RE.match(ln)]
    frames = [m.group(1) for m in FRAME_RE.finditer(text)][:40]
    return {"crash": crash, "sanitizer": san, "frames": frames}


# ---------------------------------------------------------------- normalization
def normalize(text: str, *, drop_location: bool = True) -> str:
    """rstrip every line, drop trailing blank lines; drop VERBOSITY-verbose LOCATION lines
    (source file and line numbers differ between builds)."""
    lines = [ln.rstrip() for ln in (text or "").replace("\r\n", "\n").split("\n")]
    if drop_location:
        lines = [ln for ln in lines if not ln.startswith("LOCATION:  ")]
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines)


def signature(step) -> str:
    """"ok" | "error:SQLSTATE" | "output:<sha12>" | "crash" | "not_run"."""
    if not getattr(step, "executed", True):
        return "not_run"
    fatal = [e for e in step.errors if e.get("severity") == "FATAL"]
    if step.lost_connection and not fatal:
        return "crash"
    if step.errors:
        # the csvlog-backed SQLSTATE only (P2): never psql's :SQLSTATE marker, which a step
        # can overwrite (psql 14: \gset into SQLSTATE, X08)
        return "error:" + (step.errors[0].get("sqlstate") or "unknown")
    out = normalize(step.output)
    if not out:
        return "ok"
    return "output:" + hashlib.sha256(out.encode("utf-8")).hexdigest()[:12]


# ---------------------------------------------------------------- csvlog (P2)
# Column order of log_destination=csvlog, src/backend/utils/error/csvlog.c (REL_14..master:
# REL_13 added backend_type, REL_14 added leader_pid and query_id). With
# log_error_verbosity=verbose, "location" is "<function>, <file>:<line>" (the file's base name).
CSV_COLUMNS = ("log_time", "user_name", "database_name", "pid", "connection_from",
               "session_id", "session_line_num", "command_tag", "session_start_time", "vxid",
               "xid", "severity", "sqlstate", "message", "detail", "hint", "internal_query",
               "internal_query_pos", "context", "query", "query_pos", "location",
               "application_name", "backend_type", "leader_pid", "query_id")
_CSV_MIN_FIELDS = 22                  # up to "location": anything shorter is not a record
_CSV_MAX_BYTES = 64 << 20
_LOCATION_RE = re.compile(r"^(?:(?P<func>[^,]+), )?(?P<file>[^:,]+):(?P<line>\d+)$")


def parse_location(loc: str) -> tuple[str, str]:
    """'LogChildExit, postmaster.c:2899' -> ('LogChildExit', 'postmaster.c'); else ('', '')."""
    m = _LOCATION_RE.match((loc or "").strip())
    if not m:
        return "", ""
    return (m.group("func") or "").strip(), m.group("file")


class CsvlogUnreadable(ValueError):
    """Round 16 (NEW-R15-C1, P4): a csvlog text that does not parse to its end. The run that
    owns it is INCONCLUSIVE(log unreadable): records after the point of failure are unknown,
    so no oracle may decide on the ones before it."""


# Round 16b (hardening-e1.md 20.2): the same line model and csvlog column counts as
# runner_inner (text_lines, has_other_break, CSV_FIELD_COUNTS; that file cannot import the
# package, so this is a copy and tests/test_r16b.py holds the two equal).
OTHER_LINE_BREAKS = "\r\v\f\x1c\x1d\x1e\x85\u2028\u2029"
CSV_FIELD_COUNTS = (23, 24, 26)


def text_lines(text) -> list[str]:
    """The lines of a psql / stderr / server-log text: split on "\\n" only."""
    return str(text or "").split("\n")


def has_other_break(s) -> bool:
    """True when s holds a line break other than "\\n" (OTHER_LINE_BREAKS)."""
    return any(c in OTHER_LINE_BREAKS for c in str(s or ""))


def csvlog_scan(text: str, max_records: int | None = None,
                ncols: int | None = None) -> tuple[list[dict], str]:
    """(records, problem) of a csvlog text (pure). Fields keep their csvlog names; "pid" is an
    int (0 if absent), "func"/"file" come from "location". problem is "" when the whole text
    parsed. Round 16 (NEW-R15-C1): no field-size limit below the text itself (one 70 MB
    message is one field), and the parse never stops quietly: a csv error (a torn or malformed
    record), a row too short to be a record, a pid that is not a number, or more than
    max_records records is a problem, with the records read up to there."""
    out: list[dict] = []
    text = text or ""
    width = None                         # round 16b: the first row's column count
    old = csv.field_size_limit()
    csv.field_size_limit(max(old, len(text) + 1))
    try:
        rd = csv.reader(io.StringIO(text, newline=""), strict=True)
        while True:
            try:
                row = next(rd)
            except StopIteration:
                return out, ""
            except csv.Error as e:
                return out, (f"csvlog does not parse to its end ({e}; {len(out)} records read, "
                             f"line {rd.line_num})")
            if not row:
                continue
            want = ncols or width
            if want is None and len(row) not in CSV_FIELD_COUNTS:
                return out, (f"csvlog row of {len(row)} fields after {len(out)} records (a "
                             f"record has {'/'.join(map(str, CSV_FIELD_COUNTS))}, by branch)")
            if want is not None and len(row) != want:
                # round 16b (NEW-R16-L3): exactly the server's column count (write_csvlog)
                return out, (f"csvlog row of {len(row)} fields after {len(out)} records (this "
                             f"server writes {want})")
            width = len(row)
            if len(row) < _CSV_MIN_FIELDS:
                return out, (f"csvlog row of {len(row)} fields after {len(out)} records (a "
                             f"record has at least {_CSV_MIN_FIELDS})")
            rec = dict(zip(CSV_COLUMNS, row))
            try:
                rec["pid"] = int(rec.get("pid") or 0)
            except ValueError:
                return out, f"csvlog record {len(out) + 1} has a pid that is not a number"
            rec["func"], rec["file"] = parse_location(rec.get("location", ""))
            out.append(rec)
            if max_records is not None and len(out) > max_records:
                return out, f"csvlog has more than {max_records} records in one window"
    finally:
        csv.field_size_limit(old)


def csvlog_parse(text: str, max_records: int | None = None,
                 ncols: int | None = None) -> list[dict]:
    """Every record of a csvlog text (csvlog_scan); raises CsvlogUnreadable when the text does
    not parse to its end (round 16: never a silent stop)."""
    out, problem = csvlog_scan(text, max_records, ncols)
    if problem:
        raise CsvlogUnreadable(problem)
    return out


def csvlog_records(path: str) -> list[dict]:
    """Records of the csvlog file at path (shared parser for run.py and the oracles). A
    missing file gives []. A file larger than 64 MiB raises CsvlogUnreadable (round 16)."""
    try:
        with open(path, "rb") as f:
            data = f.read(_CSV_MAX_BYTES + 1)
            if len(data) > _CSV_MAX_BYTES:      # round 16: refuse, never read a prefix
                raise CsvlogUnreadable(f"csvlog {path} is larger than {_CSV_MAX_BYTES} bytes")
    except OSError:
        return []
    return csvlog_parse(data.decode("utf-8", "replace"))


# Source files of the procedural languages shipped with PostgreSQL: an error or PANIC raised
# there is what the report's own code asked for (RAISE, ASSERT, plpy.error, elog in PL/Perl,
# PL/Tcl error), never a server bug by itself.
_PL_FILE_RE = re.compile(r"^(?:pl_[a-z_]+|plpy_[a-z_]+|plperl[a-z_]*|pltcl|SPI|Util|"
                         r"plpgsql[a-z_]*)\.c$")
_PL_FUNCS = frozenset({"exec_stmt_raise", "exec_stmt_assert", "PLy_elog_impl",
                       "PLy_output", "plperl_util_elog", "pltcl_elog"})


def reporter_made(rec: dict) -> bool:
    """True when an error/PANIC record (a csvlog dict or a step error dict) comes from PL code
    or was tagged reporter_made by run.py."""
    if rec.get("reporter_made"):
        return True
    func, fil = rec.get("func"), rec.get("file")
    if func is None and fil is None:
        func, fil = parse_location(rec.get("location", ""))
    return bool((fil and _PL_FILE_RE.match(fil)) or func in _PL_FUNCS)


# ---------------------------------------------------------------- claim regexes (R33)
REGEX_MAX_LEN = 512
REGEX_SUBJECT_MAX = 64 * 1024
REGEX_BUDGET_S = 2.0
_REPEATS = ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT")
_RX_CHILD = r"""
import json, re, sys
d = json.loads(sys.stdin.read())
rx = re.compile(d["p"], d["f"])
sys.stdout.write(json.dumps([rx.search(x) is not None for x in d["s"]]))
"""


def regex_problem(pattern) -> str:
    """Why a claim regex is refused before it runs, or "" if it may run: a length cap, no
    backreferences or conditional groups, no quantifier nested in an unbounded one (or an
    unbounded one in a repeated group), no alternation under an unbounded quantifier."""
    if not isinstance(pattern, str):
        return "regex is not a string"
    if len(pattern) > REGEX_MAX_LEN:
        return f"regex longer than {REGEX_MAX_LEN} characters"
    try:
        tree = _sre_p.parse(pattern)
    except Exception as e:                       # re.error, RecursionError, ...
        return f"regex does not compile: {e}"[:200]
    unbounded = _sre_c.MAXREPEAT

    def walk(sub, outer: str) -> str:
        # outer: "" (not repeated), "bounded" or "unbounded" (the innermost enclosing repeat)
        for op, av in sub:
            name = str(op)
            if name in ("GROUPREF", "GROUPREF_EXISTS", "GROUPREF_IGNORE", "GROUPREF_LOC_IGNORE",
                        "GROUPREF_UNI_IGNORE"):
                return "backreferences and conditional groups are refused"
            if name in _REPEATS:
                lo, hi, body = av
                mine = "unbounded" if hi == unbounded else ("bounded" if hi > 1 else "")
                if mine and outer and "unbounded" in (mine, outer):
                    return "nested quantifier under an unbounded quantifier is refused"
                why = walk(body, mine or outer)
            elif name == "SUBPATTERN":
                why = walk(av[-1], outer)
            elif name == "BRANCH":
                if outer == "unbounded":
                    return "alternation under an unbounded quantifier is refused"
                why = next((w for w in (walk(b, outer) for b in av[1]) if w), "")
            elif name in ("ASSERT", "ASSERT_NOT"):
                why = walk(av[1], outer)
            elif name == "ATOMIC_GROUP":
                why = walk(av, outer)
            else:
                why = ""
            if why:
                return why
        return ""
    try:
        return walk(tree, "")
    except RecursionError:
        return "regex nests too deeply"


def regex_search(pattern: str, subjects: list[str], flags: int = 0) -> tuple[list | None, str]:
    """re.search(pattern, s, flags) for each subject, bounded: pre-check, subjects capped at
    REGEX_SUBJECT_MAX characters, the match itself in a child process with REGEX_BUDGET_S
    seconds. Returns (list of bool, "") or (None, why)."""
    why = regex_problem(pattern)
    if why:
        return None, why
    subjects = [s or "" for s in subjects]
    if any(len(s) > REGEX_SUBJECT_MAX for s in subjects):
        return None, f"text to match is longer than {REGEX_SUBJECT_MAX} characters"
    if not subjects:
        return [], ""
    try:
        p = subprocess.run([sys.executable, "-I", "-B", "-S", "-c", _RX_CHILD],
                           input=json.dumps({"p": pattern, "f": int(flags), "s": subjects}),
                           capture_output=True, text=True, timeout=REGEX_BUDGET_S,
                           env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")})
    except subprocess.TimeoutExpired:
        return None, f"regex match exceeded its {REGEX_BUDGET_S:g} s budget"
    except OSError as e:
        return None, f"regex child failed: {e}"[:200]
    try:
        res = json.loads(p.stdout)
    except ValueError:
        return None, f"regex child failed: {p.stderr.strip()[-200:]}"
    if p.returncode != 0 or not isinstance(res, list) or len(res) != len(subjects):
        return None, f"regex child failed: {p.stderr.strip()[-200:]}"
    return [bool(x) for x in res], ""


# ---------------------------------------------------------------- run facts
def _fact(r, name: str, default=None):
    """A result.json fact: the RunResult attribute (runner interface), else the evidence key
    run.py filled in E1, else default. A boolean fact is True if either source says True
    (the attribute defaults to False on RunResult; E1 records the waitpid fact in evidence)."""
    v = getattr(r, name, None)
    e = (getattr(r, "evidence", None) or {}).get(name)
    if isinstance(v, bool) or isinstance(e, bool):
        return v is True or e is True
    if v is None:
        v = e
    return default if v is None else v


def _records(r) -> list | None:
    """csvlog records of the steps window, or None when the run carries none (no P2 data)."""
    for v in (getattr(r, "csv_records", None), (getattr(r, "evidence", None) or {})
              .get("csv_records")):
        if v is not None:
            return [x for x in v if isinstance(x, dict)
                    and x.get("phase", "steps") == "steps"]
    return None


def ran_as_superuser(r) -> bool:
    return bool(getattr(r, "superuser", False) or _fact(r, "superuser_effective", False)
                or getattr(r, "mode", "default") == "regress")


def superuser_untrusted(r, claim=None) -> bool:
    """Round 16b: report SQL ran as superuser (declared, measured, or regress) and the harness
    did not choose it (harness_chose_sql): the run's server evidence decides nothing
    (SUPERUSER_UNTRUSTED)."""
    return ran_as_superuser(r) and not harness_chose_sql(claim, r)


def harness_chose_sql(claim, r) -> bool:
    """Round 16c (hardening-e1.md 21.3, verify-r16b trust F2): the premise of the
    --trusted-regress exemption is that the committer, not the report, wrote and selected the
    SQL. A run started with --trusted-regress is trusted only when that holds for the claim:
    its provenance is full (verdict.provenance_level, the predicate behind
    verify.harness_chose_sql), or a calibration runner built it and says so with the recorded
    --calib-unsourced-ok (RunResult.calib_unsourced_ok, from the caller's argument only; K3
    and the K3 attacker sets run harness-built mutants of committer tests that way). Partial or
    absent provenance otherwise (an appended step, a forged expected value): not trusted."""
    if not trusted_regress(r):
        return False
    if getattr(r, "calib_unsourced_ok", False) is True:
        return True
    if not isinstance(claim, dict):
        return False
    from . import verdict                  # verdict imports this module: import at call time
    return verdict.provenance_level(claim) == "full"


def trusted_regress(r) -> bool:
    """Only the RunResult attribute counts: run.py sets it from the CLI flag (never from the
    claim, a verdict.json or the evidence dict)."""
    return getattr(r, "trusted_regress", False) is True


def calibration_note(claim: dict) -> str:
    """Why the claim's oracle is uncalibrated ("" when it is calibrated or has no cases)."""
    key = calibration_key(claim)
    why = UNCALIBRATED_WHY.get(key)
    return "" if CALIBRATION.get(key) or why is None else why()


def calibration_label(claim: dict) -> str:
    """"uncalibrated", or the set name with what it covers (and the staleness note)."""
    key = calibration_key(claim)
    name = CALIBRATION.get(key)
    if not name:
        return "uncalibrated"
    notes = [CALIBRATION_SCOPE.get(name, "")]
    if key in CALIBRATION_STALE:
        notes.append("measured on the E1 rule; recalibration pending")
    notes = [n for n in notes if n]
    return name + (f" ({'; '.join(notes)})" if notes else "")


# ---------------------------------------------------------------- helpers
def _orc(claim: dict) -> dict:
    return claim.get("oracle") or {}


def _observed(claim: dict, r):
    orc = _orc(claim)
    i = orc.get("step", len(r.steps) - 1 if r.steps else 0)
    if not isinstance(i, int) or not 0 <= i < len(r.steps):
        return None
    return r.steps[i]


def _expected_for_step(orc: dict, index: int, last: int) -> str:
    if orc.get("compare") == "regress":
        return "\n".join(b.get("expected", "") for b in orc.get("blocks") or []
                         if b.get("step") == index)
    if orc.get("kind") == "output" and orc.get("step", last) == index:
        return orc.get("expected") or ""
    return ""


def _regress_mode(claim: dict) -> bool:
    rep = claim.get("reproducer") or {}
    return (rep.get("mode") or ("regress" if _orc(claim).get("compare") == "regress"
                                else "default")) == "regress"


def feature_absent(claim: dict, r) -> str:
    """Return a description of the first undecidable error, or "". A default-mode (reporter)
    claim reads every step: a step that failed for want of a feature changes what later steps
    see. So does a regress claim compared block by block (compare: regress): the committer's
    expected output of each step exempts the errors it shows. A regress-mode claim with a
    one-step oracle (crash, error_present/absent: the K-crash and K-error sets) carries no
    expected output for its other steps, which raise 42P01/42601/42704... on purpose; it reads
    only the observed step, else every such claim is undecidable on every build."""
    orc = _orc(claim)
    last = len(r.steps) - 1
    steps = r.steps
    if _regress_mode(claim) and orc.get("compare") != "regress":
        obs = _observed(claim, r)
        steps = [obs] if obs is not None else []
    for s in steps:
        for e in s.errors:
            st = e.get("sqlstate") or ""
            if st not in FEATURE_ABSENT:
                continue
            if orc.get("kind") in ("error_present", "error_absent") and orc.get("sqlstate") == st:
                continue
            exp = _expected_for_step(orc, s.index, last)
            if exp and e.get("message") and e["message"] in exp:
                continue
            return f"step {s.index}: {st} {e.get('message', '')}"[:300]
    return ""


_RESOURCE_PANIC_RE = re.compile(r"No space left on device|Disk quota exceeded|"
                                r"out of memory|File too large", re.I)


def crash_origin(r) -> tuple[bool | None, str, str]:
    """P2 crash corroboration from the run's own facts. Returns (corroborated, reason, detail):
    True with the origin record; False when nothing server-side ended the postmaster; None
    with reason "resource" (a kill signal or a resource PANIC) or "not_run" (the postmaster
    exited but the run carries no csvlog records to tell why)."""
    if not _fact(r, "postmaster_exited_in_steps", False):
        return False, "", "the postmaster did not exit during the steps (runner waitpid)"
    recs = _records(r)
    if recs is None:
        return None, "not_run", ("postmaster exited during the steps but the run has no csvlog "
                                 "records: origin unknown")
    pm = _fact(r, "pm_pid", None)
    child_exit = [x for x in recs if x.get("func") == "LogChildExit"
                  and (x.get("pid") == pm if pm else x.get("backend_type") == "postmaster")]
    panics = [x for x in recs if x.get("severity") == "PANIC" and not reporter_made(x)
              and x.get("file")]
    for x in child_exit:
        if KILL_SIGNAL_RE.search(x.get("message", "")):
            return None, "resource", ("a resource limit or the OOM killer ended a process: "
                                      + x.get("message", "")[:200])
    for x in panics:
        if (x.get("sqlstate") or "").startswith("53") or \
                _RESOURCE_PANIC_RE.search(x.get("message", "")):
            return None, "resource", "resource PANIC: " + x.get("message", "")[:200]
    origin = child_exit + panics
    if not origin:
        return False, "", ("postmaster exited during the steps without a child-exit "
                           "(LogChildExit) or PANIC record of server origin")
    x = origin[0]
    return True, "", (f"{x.get('severity')}: {x.get('message', '')[:200]} "
                      f"[{x.get('location', '')}]")


def _crash(claim, r, cls) -> OracleOutcome:
    ev = r.evidence or {}
    lines = list(ev.get("crash") or [])
    san = list(ev.get("sanitizer") or []) if ev.get("sanitizer_build") else []
    excerpts = (lines + san)[:3]
    ok, reason, why = crash_origin(r)
    if ok and getattr(r, "kind", "sql") == "isolation" and getattr(r, "iso_exit", None) != 1:
        # C2 for isolation: the postmaster exit in the steps window AND isolationtester exit 1
        return OracleOutcome(False, cls, f"{why}; but isolationtester exited "
                                         f"{getattr(r, 'iso_exit', None)} (C2 needs 1)"[:600])
    if ok:
        tail = ("; log excerpts: " + "; ".join(excerpts)) if excerpts else ""
        return OracleOutcome(True, cls, (why + tail)[:600])
    if ok is None:
        return OracleOutcome(None, cls, why, reason)
    if excerpts:
        return OracleOutcome(False, cls, ("crash-like log text not counted (" + why + "): "
                                          + excerpts[0][:200]))
    if ev.get("lost_connection"):
        return OracleOutcome(False, cls, "connection lost but " + why + " (not a crash)")
    return OracleOutcome(False, cls, "no crash evidence in the steps window")


def _errors_of(claim, r):
    orc = _orc(claim)
    if "step" in orc:
        s = _observed(claim, r)
        return None if s is None else [s]
    return list(r.steps)


def _not_evidence(r, e: dict) -> bool:
    """P2: an error raised by the report's own PL code, or logged by a backend that is not one
    of the reporter's sessions (when the runner recorded them), is not a server error."""
    if reporter_made(e):
        return True
    pids = _fact(r, "report_backend_pids", None)
    return bool(pids) and e.get("pid") is not None and e.get("pid") not in pids


def _server_errors(r, s) -> list:
    return [e for e in s.errors if not _not_evidence(r, e)]


def _error_present(claim, r, cls) -> OracleOutcome:
    orc = _orc(claim)
    steps = _errors_of(claim, r)
    if steps is None:
        return OracleOutcome(None, cls, "oracle step out of range", "not_run")
    if any(not s.executed for s in steps):
        return OracleOutcome(None, cls, "observed step did not run", "not_run")
    want, rx = orc.get("sqlstate"), orc.get("message_regex")
    cand = [(s, e) for s in steps for e in _server_errors(r, s)
            if not want or e.get("sqlstate") == want]
    echoed = []
    if rx and cand:
        hit, why = regex_search(rx, [e.get("message", "") for _, e in cand])
        if hit is None:
            return OracleOutcome(None, cls, "message_regex not evaluated: " + why, "not_run")
        cand = [c for c, h in zip(cand, hit) if h]
        # P2: a server error may quote the report's own text (invalid input syntax for type
        # integer: "<anything>"). A match the report's own text (setup or steps) also
        # contains is not evidence that the server produced that message. Text the report
        # assembles at run time is not seen here: such an outcome stays a symptom.
        rep = claim.get("reproducer") or {}
        every = "\n".join(str(x) for x in list(rep.get("setup") or []) + list(rep.get("steps")
                                                                            or []))
        texts = [(getattr(s, "text", "") or "") + "\n" + every for s, _ in cand]
        if cand:
            own, why = regex_search(rx, texts)
            if own is None:
                return OracleOutcome(None, cls, "message_regex not evaluated on the step "
                                                "text: " + why, "not_run")
            echoed = [c for c, h in zip(cand, own) if h]
            cand = [c for c, h in zip(cand, own) if not h]
    if cand:
        s, e = cand[0]
        return OracleOutcome(True, cls, f"step {s.index}: {e.get('sqlstate')} "
                                        f"{e.get('message', '')}"[:300])
    seen = [f"{s.index}:{e.get('sqlstate')}" for s in steps for e in s.errors]
    made = [f"{s.index}:{e.get('sqlstate')}" for s in steps for e in s.errors
            if _not_evidence(r, e)]
    note = f"; reporter-made (not evidence): {made[:10]}" if made else ""
    if echoed:
        note += f"; message echoes the step's own text (not evidence): step {echoed[0][0].index}"
    return OracleOutcome(False, cls, f"no error {want or ''} matched; errors seen: "
                                     f"{seen[:10]}{note}"[:300])


def _error_absent(claim, r, cls) -> OracleOutcome:
    orc = _orc(claim)
    steps = _errors_of(claim, r)
    if steps is None:
        return OracleOutcome(None, cls, "oracle step out of range", "not_run")
    if any(not s.executed or s.lost_connection for s in steps):
        return OracleOutcome(None, cls, "observed step did not complete", "not_run")
    want = orc.get("sqlstate")
    hits = [e for s in steps for e in _server_errors(r, s)
            if not want or e.get("sqlstate") == want]
    if hits:
        return OracleOutcome(False, cls, f"error raised: {hits[0].get('sqlstate')} "
                                         f"{hits[0].get('message', '')}"[:300])
    other = [e for s in steps for e in s.errors if e.get("severity") in ("ERROR", "FATAL",
                                                                          "PANIC")]
    if other:   # the statement did not complete: that is not "completes without <want>"
        return OracleOutcome(None, cls, f"observed step failed with another error: "
                                        f"{other[0].get('sqlstate')} "
                                        f"{other[0].get('message', '')}"[:300], "not_run")
    return OracleOutcome(True, cls, f"completed without {want or 'any error'}")


def _matches(observed: str, expected: str, compare: str) -> bool | None:
    """None only for compare regex when the bounded matcher could not decide."""
    if compare == "regex":
        hit, _ = regex_search(expected, [normalize(observed)], re.M)
        return None if hit is None else hit[0]
    if compare == "multiset":
        return sorted(normalize(observed).split("\n")) == sorted(normalize(expected).split("\n"))
    return normalize(observed) == normalize(expected)


def isolation_expected(orc: dict) -> dict:
    """The expected output files of an isolation claim: oracle.expected_files {name: text}
    (<t>.out and its <t>_N.out alternatives), else oracle.expected as one file."""
    ef = orc.get("expected_files")
    if isinstance(ef, dict) and ef and all(isinstance(k, str) and isinstance(v, str)
                                           for k, v in ef.items()):
        return dict(ef)
    if isinstance(orc.get("expected"), str):
        return {"expected": orc["expected"]}
    return {}


def _isolation_output(claim, r, cls, match) -> OracleOutcome:
    """Design-e2 5.3: blocks cut on the host from nonce-carrying structure lines only
    (run._parse), compared exactly after rstrip with the expected file or any alternative;
    the matched file is named. not_run and undecided never fire."""
    from . import specparse
    rep = claim.get("reproducer") or {}
    expected = isolation_expected(_orc(claim))
    if not expected:
        return OracleOutcome(None, cls, "isolation output compare without expected output",
                             "not_run")
    if getattr(r, "iso_truncated", False):
        return OracleOutcome(None, cls, "isolationtester output was cut at the cap", "not_run")
    try:
        sp = specparse.parse(rep.get("spec") or "")
    except specparse.SpecError as e:
        return OracleOutcome(None, cls, f"spec: {e}"[:300], "not_run")
    state, fname = specparse.judge_blocks(list(getattr(r, "perm_blocks", []) or []), expected,
                                          spec=sp, judge=rep.get("judge_permutations"))
    if state in ("not_run", "undecided"):
        return OracleOutcome(None, cls, f"isolation blocks {state}", "not_run")
    same = state == "match"
    fired = same if match == "bug" else not same
    what = f"equal {fname}" if same else "differ from every expected file"
    return OracleOutcome(fired, cls, f"permutation blocks {what}")


def _output(claim, r, cls) -> OracleOutcome:
    orc = _orc(claim)
    match = orc.get("match", "bug")
    if (claim.get("reproducer") or {}).get("kind") == "isolation":
        return _isolation_output(claim, r, cls, match)
    if orc.get("compare") == "regress":
        return _regress(claim, r, cls, match)
    s = _observed(claim, r)
    if s is None or not s.executed:
        return OracleOutcome(None, cls, "observed step did not run", "not_run")
    if s.lost_connection:
        return OracleOutcome(None, cls, f"step {s.index} lost the connection: output not "
                                        "comparable (see the crash oracle)", "not_run")
    exp = orc.get("expected") or ""
    unexpected = [e for e in s.errors if not (e.get("message") and e["message"] in exp)]
    if unexpected:
        e = unexpected[0]
        return OracleOutcome(None, cls, f"step {s.index} raised an error the expected output "
                                        f"does not show: {e.get('sqlstate')} "
                                        f"{e.get('message', '')}"[:300], "not_run")
    same = _matches(s.output, orc.get("expected") or "", orc.get("compare") or "exact")
    if same is None:
        why = regex_problem(orc.get("expected") or "") or "over budget or text too long"
        return OracleOutcome(None, cls, "regex compare not evaluated: " + why, "not_run")
    fired = same if match == "bug" else not same
    what = "equals" if same else "differs from"
    return OracleOutcome(fired, cls, f"step {s.index} output {what} the "
                                     f"{'claimed buggy' if match == 'bug' else 'correct'} output")


def _regress(claim, r, cls, match) -> OracleOutcome:
    # A block with "judged": false is context only: it is never compared (its step's output is
    # not part of the claim), but feature_absent() still reads its expected text.
    blocks = [b for b in _orc(claim).get("blocks") or [] if b.get("judged", True) is not False]
    if not blocks:
        return OracleOutcome(None, cls, "regress compare without judged blocks", "not_run")
    differ = []
    # pg_regress fidelity: once the session lost its connection during the steps, psql stops
    # and every later block of the .out differs from the expected file (the test fails). A
    # judged step that did not run for that reason is a differing block, not an undecided one.
    lost_at = next((k for k, s in enumerate(r.steps) if s.executed and s.lost_connection),
                   None)
    for b in blocks:
        i = b.get("step")
        if not isinstance(i, int) or not 0 <= i < len(r.steps):
            return OracleOutcome(None, cls, f"judged step {i} did not run", "not_run")
        if not r.steps[i].executed:
            if lost_at is not None and lost_at < i:
                differ.append(i)
                continue
            return OracleOutcome(None, cls, f"judged step {i} did not run", "not_run")
        obs = normalize(r.steps[i].output, drop_location=False)
        if obs != normalize(b.get("expected", ""), drop_location=False):
            differ.append(i)
    if match == "correct":
        return OracleOutcome(bool(differ), cls, f"blocks differing from expected: {differ}"
                             if differ else "every judged block equals the expected output")
    return OracleOutcome(not differ, cls, f"blocks differing from the claimed output: {differ}")


def _diff_query_text(claim: dict) -> str:
    rep, orc = claim.get("reproducer") or {}, _orc(claim)
    steps = list(rep.get("steps") or [])
    qi = orc.get("q1", orc.get("step", len(steps) - 1))
    return steps[qi] if isinstance(qi, int) and 0 <= qi < len(steps) else ""


# P5 plan rule (round 2): plan nodes that pick a representative among equal values (DISTINCT,
# GROUP BY, UNION, INTERSECT/EXCEPT) or fold rows in an order the plan decides (aggregates,
# window functions). Two correct plans may print different text through them: numeric 1.0 vs
# 1.00 and interval '1 day' vs '24 hours' are equal but print differently, and float sums
# depend on order even behind a cast (sum(p[0])::numeric). Node names as EXPLAIN prints them
# (src/backend/commands/explain.c, ExplainNode: "Aggregate"/"GroupAggregate"/"HashAggregate"/
# "MixedAggregate" with "Partial"/"Finalize", "Group", "Unique", "SetOp"/"HashSetOp",
# "WindowAgg", "Recursive Union").
_ORDER_DEP_NODES = re.compile(
    r"^(?:(?:Partial|Finalize) )?(?:Aggregate|GroupAggregate|HashAggregate|MixedAggregate|"
    r"Group|Unique|SetOp|HashSetOp|WindowAgg|Window Aggregate|Recursive Union)(?: \w+)?$")
_PLAN_NODE = re.compile(r"^\s*(?:->\s+)?([A-Z][A-Za-z]*(?: [A-Z][A-Za-z]*)*)"
                        r"(?=$|\s+on\s|\s+using\s|\s+\(|\s*\[)")


def _split_top(text: str) -> list[str]:
    out, depth, cur, q = [], 0, [], ""
    for ch in text:
        if q:
            cur.append(ch)
            if ch == q:
                q = ""
            continue
        if ch in "'\"":
            q = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    out.append("".join(cur).strip())
    return out


def _count_only(output: str) -> bool:
    """Output items of an aggregate node that are all count(...) (optionally FILTERed):
    a count is the same whatever the order or the representative."""
    items = _split_top(output)
    for it in items:
        it = it[len("PARTIAL "):] if it.startswith("PARTIAL ") else it
        if not it.startswith("count("):
            return False
        depth, end = 0, None
        for i, ch in enumerate(it):
            depth += ch == "("
            depth -= ch == ")"
            if depth == 0 and ch == ")":
                end = i
                break
        rest = it[end + 1:] if end is not None else "x"
        if rest and not rest.startswith(" FILTER ("):
            return False
    return bool(items)


def order_dependent_nodes(plan: str | None) -> list[str] | None:
    """Plan nodes (EXPLAIN (COSTS OFF, VERBOSE) text) whose result text may depend on the
    plan's row order. None if the plan is missing. Aggregate nodes that return only counts
    are left out."""
    if not plan:
        return None
    lines = plan.split("\n")
    found = []
    for i, ln in enumerate(lines):
        m = _PLAN_NODE.match(ln)
        if not m or not _ORDER_DEP_NODES.match(m.group(1)):
            continue
        name = m.group(1)
        out = next((x.strip()[len("Output: "):] for x in lines[i + 1:i + 4]
                    if x.strip().startswith("Output: ")), None)
        if "Aggregate" in name and out is not None and _count_only(out):
            continue
        found.append(name)
    return found


def _sql_text(text: str) -> str:
    """The text with U&"..." escapes decoded and identifier quotes dropped (the guard's
    identifier_text), so the text rules see the names the server resolves; plus (round 13,
    NEW-R12-2) the guard's sqltok word lines of every reading, string and dollar-quoted bodies
    included, in which no comment (nested ones included) separates two words: the server reads
    'create /* a /* b */ */ function' as CREATE FUNCTION, and so do the rules."""
    from . import psqlguard                 # psqlguard imports runner_inner and sqltok only
    raw = text or ""
    try:
        out = raw + "\n" + psqlguard.identifier_text(raw)
    except Exception:                       # a malformed escape: keep the raw text only
        out = raw
    return out + "\n" + "\n".join(psqlguard.token_forms(raw)[0])


def differential_class(claim: dict, r) -> tuple[str, str]:
    """P5: ("self_evident", "") only for harness-generated equivalence, else ("symptom", why).
    Harness equivalence = the same SQL text under toggles of DIFF_SAFE_GUCS only, with fully
    specified results, no float column without a declared normalisation, and no way for the
    report to read the toggled settings."""
    orc = _orc(claim)
    if not ("settings_a" in orc or "settings_b" in orc):
        return "symptom", "q1/q2 differential: equivalence not checked"
    gucs = sorted({str(k).lower() for k in (orc.get("settings_a") or {})}
                  | {str(k).lower() for k in (orc.get("settings_b") or {})})
    unsafe = [g for g in gucs if g not in DIFF_SAFE_GUCS]
    if unsafe:
        return "symptom", f"GUC(s) outside the semantics-preserving allowlist: {unsafe[:5]}"
    if any((v or {}).get("approx") for v in (r.variants or {}).values()):
        return "symptom", "float columns compared without a declared normalisation"
    rep = claim.get("reproducer") or {}
    # X05: identifiers are read the way the server reads them (U&"current\005fsetting",
    # "current_setting", case), comment delimiters count as whitespace (create/**/function)
    q = _sql_text(_diff_query_text(claim))
    q_flat = _COMMENT_RE.sub(" ", q)
    if _UNSPECIFIED_RE.search(q) or _UNSPECIFIED_RE.search(q_flat):
        return "symptom", ("the query's result is not fully specified (LIMIT/OFFSET/FETCH, "
                           "window, volatile or order-sensitive function, approximate "
                           "arithmetic): plans may legally differ")
    objs = _fact(r, "reporter_objects", None)
    if not isinstance(objs, dict) or any(k not in objs for k in _REPORTER_OBJECT_KINDS):
        return "symptom", "the report's own objects were not listed (runner reporter_objects)"
    made = [k for k in _REPORTER_OBJECT_KINDS if objs.get(k)]
    if made:
        return "symptom", ("the report defines objects the query may reach: "
                           + ", ".join(f"{k}={objs[k]}" for k in made))
    fd = orc.get("float_digits")
    declared = isinstance(fd, int) and not isinstance(fd, bool) and 1 <= fd <= 15
    types = [t for v in (r.variants or {}).values() for t in ((v or {}).get("types") or [None])]
    float_out = bool(types) and all(isinstance(t, str) and _FLOAT_TYPE_RE.match(t)
                                    for t in types)
    if not (declared and float_out):
        if objs.get("float_columns", 1):
            return "symptom", ("the report's tables have float columns (or the count is "
                               "missing): approximate arithmetic may legally differ between "
                               "plans")
        if _APPROX_RE.search(q) or _APPROX_RE.search(q_flat):
            return "symptom", ("the query uses approximate (float) arithmetic: its digits may "
                               "legally differ between plans")
    pg = _fact(r, "plan_guard", None) or {}
    nodes = [order_dependent_nodes(pg.get(k)) if isinstance(pg, dict) else None
             for k in ("plan_a", "plan_b")]
    if any(n is None for n in nodes):
        return "symptom", "the plans were not captured: order-dependent nodes not checked"
    dep = sorted(set(nodes[0]) | set(nodes[1]))
    if dep:
        return "symptom", ("the plan aggregates, groups, deduplicates or uses a window "
                           f"({', '.join(dep[:4])}): equal values that print differently "
                           "(1.0/1.00) and order-dependent sums may legally differ between "
                           "plans")
    every = _sql_text("\n".join(str(x) for x in list(rep.get("setup") or [])
                                 + list(rep.get("steps") or [])))
    every = every + "\n" + _COMMENT_RE.sub(" ", every)
    if _SETTING_READ_RE.search(every):
        # q itself, or a view/default/generated column the report defined, may read them
        return "symptom", ("the report reads settings (current_setting, pg_settings, SHOW, "
                           "or a function that runs a query string)")
    if _REPORTER_CODE_RE.search(every):
        return "symptom", ("the report defines functions, operators, rules, policies or "
                           "triggers the query may reach")
    return "self_evident", ""


def _differential(claim, r, cls) -> OracleOutcome:
    v = r.variants or {}
    orc = _orc(claim)
    settings_mode = "settings_a" in orc or "settings_b" in orc
    names = ("a", "b") if settings_mode or "a" in v or "b" in v else ("q1", "q2")
    sides = [v.get(n) or {} for n in names]
    if settings_mode:
        gucs = {str(k).lower() for k in (orc.get("settings_a") or {})} | \
            {str(k).lower() for k in (orc.get("settings_b") or {})}
        absent = sorted(gucs & {str(g).lower() for g in _fact(r, "settings_absent", []) or []})
        flagged = [n for n, sd in zip(names, sides) if sd.get("guc_absent")]
        # a failed SET LOCAL aborts the side's transaction: its query then fails with 25P02
        failed_set = [n for n, sd in zip(names, sides)
                      if str(sd.get("error") or "").upper() in ("ERR:25P02", "ERR:42704")]
        if absent or flagged or failed_set:
            return OracleOutcome(None, cls, "a toggled setting is not accepted by this build: "
                                            f"absent={absent} guc_absent={flagged} "
                                            f"set_failed={failed_set}", "feature_absent")
    if not all(sd.get("ran") for sd in sides):
        why = [sd.get("reason", "missing") for sd in sides]
        return OracleOutcome(None, cls, f"a side did not run: {why}", "not_run")
    nd = _fact(r, "nondeterministic", {}) or {}
    unstable = [n for n, sd in zip(names, sides) if sd.get("nondeterministic") or nd.get(n)]
    if unstable:
        return OracleOutcome(None, cls, f"side(s) {unstable} disagree with themselves across "
                                        "two runs", "nondeterministic")
    errs = [f"{n}={sd['error']}" for n, sd in zip(names, sides) if sd.get("error")]
    if errs:
        return OracleOutcome(False, cls, "an error is not a wrong answer: " + ", ".join(errs))
    if names == ("a", "b"):
        pg = r.plan_guard or {}
        if not pg.get("ran"):
            return OracleOutcome(None, cls, "plan guard did not run: " + pg.get("reason", ""),
                                 "not_run")
        if not pg.get("changed"):
            return OracleOutcome(None, cls, "the settings did not change the plan: the "
                                            "differential is NOT RUN", "not_run")
    dcls, why = differential_class(claim, r)
    if dcls != cls and cls not in _WEAK:
        cls = dcls
    note = f" ({why})" if why else ""
    a, b = sides[0]["value"], sides[1]["value"]
    if a != b:
        return OracleOutcome(True, cls, f"{names[0]}={a} {names[1]}={b}{note}"[:400])
    return OracleOutcome(False, cls, f"same multiset ({a}){note}"[:400])


def _corruption(claim, r, cls) -> OracleOutcome:
    c = r.corruption or {}
    if not c.get("ran"):
        return OracleOutcome(None, cls, "corruption checks did not run: " + c.get("reason", ""),
                             "not_run")
    f = c.get("findings") or []
    if f:
        # A superuser can write relation files: evaluate() makes that outcome a symptom (P3).
        return OracleOutcome(True, cls, f"{len(f)} finding(s): {f[0]}"[:300])
    missing = c.get("not_run") or []
    if missing:
        names = [f"{m.get('check')}:{m.get('relation')}" for m in missing]
        return OracleOutcome(None, cls, f"{len(c.get('checked') or [])} checks clean, "
                                        f"{len(missing)} did not run: {names[:10]}"[:300],
                             "not_run")
    return OracleOutcome(False, cls, f"{len(c.get('checked') or [])} checks clean")


# design-e2 5.4 (run.ISOLATION_ORACLES is the same list, checked before any sandbox starts)
ISOLATION_ORACLES = ("output", "crash", "corruption")
_DISPATCH = {"crash": _crash, "error_present": _error_present, "error_absent": _error_absent,
             "output": _output, "differential": _differential, "corruption": _corruption}


def _downgrade(o: OracleOutcome, r) -> OracleOutcome:
    """P3: report SQL that ran as superuser can manufacture any evidence (catalog writes,
    LANGUAGE internal, data-file writes): every outcome is a symptom, unless the run was
    started with --trusted-regress (harness-extracted committer tests)."""
    if ran_as_superuser(r) and not trusted_regress(r) and o.evidence_class not in _WEAK:
        o.evidence_class = "symptom"
        if o.fired:
            o.detail = (o.detail + " [report SQL ran as superuser: evidence class symptom]")
    return o


def _evaluate(claim: dict, r) -> OracleOutcome:
    kind = _orc(claim).get("kind")
    cls = EVIDENCE_CLASS.get(kind, "none")
    if kind == "perf":
        return OracleOutcome(None, cls, "perf oracle is NOT RUN in v0", "not_run")
    if kind == "cross_version":
        return OracleOutcome(None, cls, "cross_version needs results from several builds: "
                                        "use cross_version()", "not_run")
    if kind not in _DISPATCH:
        return OracleOutcome(None, cls, f"unknown oracle kind {kind!r}", "not_run")
    if ((claim.get("reproducer") or {}).get("kind") == "isolation"
            and kind not in ISOLATION_ORACLES):
        return OracleOutcome(None, cls, f"oracle {kind} is NOT RUN for kind isolation "
                                        "(design-e2 5.4)", "not_run")
    if r.status != "ok":
        return OracleOutcome(None, cls, r.detail[:300], _STATUS_REASON.get(r.status, "not_run"))
    fa = feature_absent(claim, r)
    if fa:
        return OracleOutcome(None, cls, "feature absent in this build: " + fa, "feature_absent")
    return _DISPATCH[kind](claim, r, cls)


def evaluate(claim: dict, r) -> OracleOutcome:
    """The outcome of one run, with its own evidence class (P3, P5) and calibration (P7)."""
    o = _downgrade(_evaluate(claim, r), r)
    if o.fired is not None and superuser_untrusted(r, claim):
        # round 16b (hardening-e1.md 20.1): the trust boundary; the observation is kept in the
        # detail, the outcome is undecided
        o = OracleOutcome(None, o.evidence_class,
                          (f"[{SUPERUSER_UNTRUSTED}; the oracle saw fired={o.fired}] "
                           + (o.detail or ""))[:600], SUPERUSER_UNTRUSTED)
    o.calibration = calibration_label(claim)
    return o


def _build_signature(claim: dict, runs: list) -> str:
    sigs = set()
    for r in runs:
        if r.status != "ok":
            sigs.add(f"inconclusive:{r.status}")
            continue
        if feature_absent(claim, r):
            sigs.add("inconclusive:feature_absent")
            continue
        s = _observed(claim, r)
        sig = "not_run" if s is None else signature(s)
        if sig == "crash":
            # P2: a lost connection is a crash only with a server-side origin
            ok, reason, _ = crash_origin(r)
            sig = "crash" if ok else (f"inconclusive:{reason}" if ok is None
                                      else "lost_connection")
        elif sig.startswith("error:") and _not_evidence(r, s.errors[0]):
            # P2: an error the report's own PL code raised (RAISE ... USING ERRCODE) is not
            # the server's error, so it never takes the signature a claim declares
            sig = "reporter_" + sig
        sigs.add(sig)
    if not sigs:
        return "inconclusive:no_runs"
    return sigs.pop() if len(sigs) == 1 else "flaky:" + ",".join(sorted(sigs))


_SIG_RE = re.compile(r"^(?:ok|crash|error:[0-9A-Z]{5}|output:[0-9a-f]{12})$")


def declared_signature(claim: dict) -> tuple[str | None, str]:
    """R06: the observation a differs_from claim says its affected branches show, as a
    signature(): oracle.signature (ok | crash | error:SQLSTATE | output:<sha12>), else
    error:<oracle.sqlstate>, else the signature of oracle.expected (normalised the same way
    as the step output). (None, why) when the claim declares none or an invalid one."""
    orc = _orc(claim)
    sig = orc.get("signature")
    if sig is not None:
        if isinstance(sig, str) and _SIG_RE.match(sig):
            return sig, "oracle.signature"
        return None, f"oracle.signature {str(sig)[:40]!r} is not ok, crash, error:SQLSTATE " \
                     "or output:<sha256-12>"
    st = orc.get("sqlstate")
    if isinstance(st, str) and re.match(r"^[0-9A-Z]{5}$", st):
        return "error:" + st, "oracle.sqlstate"
    exp = orc.get("expected")
    if isinstance(exp, str):
        out = normalize(exp)
        return ("output:" + hashlib.sha256(out.encode("utf-8")).hexdigest()[:12]
                if out else "ok"), "oracle.expected"
    return None, ("the claim declares no signature for its affected branches "
                  "(oracle.signature, oracle.sqlstate or oracle.expected)")


def _cv_detail(out: dict, text: str) -> str:
    """match_rule and calibration first: verdict.md prints the detail, verdict.json both."""
    rule = out["match_rule"]
    if out.get("declared"):
        rule += f" {out['declared']}"
    return f"match_rule {rule}; calibration {out['calibration']}; {text}"


def cross_version(claim: dict, per_build: dict) -> dict:
    """per_build: {branch: [RunResult, ...]} (N repetitions each). Returns a dict with
    fired / evidence_class / detail / reason plus the per-branch signatures.

    differs_from mode (R06): the claim's declared signature (declared_signature) decides,
    never a bare difference. A branch matches when it shows the declared signature and the
    reference branch does not. When the claim names claimed.affected_branches, fired says
    whether every one of them matches (None if one is missing or undecidable); without that
    list, whether any decidable branch matches. A reference that itself shows the declared
    signature makes fired False. per_branch always covers every branch."""
    from .verify import normalize_branch    # verify imports this module: import late
    orc = _orc(claim)
    sigs = {normalize_branch(b): _build_signature(claim, runs) for b, runs in per_build.items()}
    every_run = [r for runs in per_build.values() for r in runs]
    cls = EVIDENCE_CLASS["cross_version"]
    if any(ran_as_superuser(r) and not trusted_regress(r) for r in every_run):
        cls = "symptom"                       # P3 (X15): superuser runs make every outcome weak
    expect = {normalize_branch(b): w for b, w in (orc.get("expect_by_branch") or {}).items()}
    out = {"evidence_class": cls, "signatures": sigs, "per_branch": {},
           "fired": None, "detail": "", "reason": "",
           "match_rule": "expect_by_branch" if expect else "declared_signature",
           "calibration": calibration_label(claim)}
    if any(superuser_untrusted(r, claim) for r in every_run):
        # round 16b (hardening-e1.md 20.1): the trust boundary, for every branch
        out["reason"] = SUPERUSER_UNTRUSTED
        out["detail"] = _cv_detail(out, SUPERUSER_UNTRUSTED + "; " + ", ".join(
            f"{b}={s}" for b, s in sigs.items()))
        return out
    undecided = {b for b, s in sigs.items()
                 if s.startswith(("inconclusive", "flaky", "not_run"))}
    listing = ", ".join(f"{b}={s}" for b, s in sigs.items())
    if expect:
        for b, want in expect.items():
            got = sigs.get(b)
            out["per_branch"][b] = {"expected": want, "observed": got,
                                    "match": None if got is None or b in undecided
                                    else got == want}
        if any(v["match"] is None for v in out["per_branch"].values()):
            out["reason"] = "not_run"
            out["detail"] = _cv_detail(out, "some branches missing or undecidable: " + listing)
            return out
        out["fired"] = all(v["match"] for v in out["per_branch"].values())
        out["detail"] = _cv_detail(out, ", ".join(f"{b}={v['observed']}"
                                                  for b, v in out["per_branch"].items()))
        return out
    declared, how = declared_signature(claim)
    out["declared"] = declared
    if declared is None:
        out["reason"] = "not_run"
        out["detail"] = _cv_detail(out, how + ": a bare difference is not the claim; "
                                   + listing)
        return out
    out["declared_from"] = how
    ref = normalize_branch(orc.get("differs_from") or "") or None
    if not ref or ref not in sigs or ref in undecided:
        out["reason"] = "not_run"
        out["detail"] = _cv_detail(out, f"reference branch {ref!r} missing or undecidable; "
                                   + listing)
        return out
    ref_shows = sigs[ref] == declared
    for b, s in sigs.items():
        if b != ref:
            dec = b not in undecided
            out["per_branch"][b] = {"observed": s, "reference": sigs[ref],
                                    "declared": declared,
                                    "differs": s != sigs[ref] if dec else None,
                                    "match": (s == declared and not ref_shows) if dec
                                    else None}
    if ref_shows:
        out["fired"] = False
        out["detail"] = _cv_detail(out, f"the reference {ref} itself shows {declared}; "
                                   + listing)
        return out
    named = [normalize_branch(b) for b in (claim.get("claimed") or {}).get("affected_branches")
             or []]
    named = list(dict.fromkeys(b for b in named if b != ref))
    if named:
        got = [out["per_branch"].get(b, {}).get("match") for b in named]
        if any(g is None for g in got):
            out["reason"] = "not_run"
            out["detail"] = _cv_detail(out, "a claimed branch is missing or undecidable: "
                                       + listing)
            return out
        out["fired"] = all(got)
        out["detail"] = _cv_detail(out, listing)
        return out
    decided = [v["match"] for v in out["per_branch"].values() if v["match"] is not None]
    if not decided:
        out["reason"] = "not_run"
        out["detail"] = _cv_detail(out, "no comparable branch; " + listing)
        return out
    out["fired"] = any(decided)
    out["detail"] = _cv_detail(out, listing)
    return out
