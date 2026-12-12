# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Trusted runner that executes INSIDE the sandbox (stdlib only, no package imports).

argv: path to run.json in the run directory. It builds a throwaway cluster from a read-only
installation, runs the claim's setup and steps through psql, the differential and corruption
phases when asked, stops the server, writes result.json and prints ``@@pcg-result <path>``.

It never decides anything: it records what happened (outputs, errors, log offsets, whether the
postmaster died). Oracles decide on the host (oracles.py).

run.json keys (written by run.py): nonce, bindir, regress_dir, flavor, mode (default|regress),
setup[], setup_policy (fatal|record), steps[], settings{}, extensions[], timeout_s,
differential (null | {kind: queries, q1, q2} | {kind: settings, q, settings_a, settings_b}),
corruption (bool), env{} (extra environment for the server, e.g. sanitizer options),
superuser (bool), trusted_regress (bool), float_digits (int | null).
E2 (WP3 M2, design-e2 5.2): kind ("sql" | "isolation"); for isolation also spec (the
nonce-rendered spec text, piped to isolationtester's stdin, never argv or a file), isolationtester
(its path beneath the install prefix) and iso_test (the application name's test part).

Evidence channel (P2): the server logs through the logging collector to log/server.log
(stderr format, read by the text scans) and log/server.csv (csvlog, verbose: every record
carries its C-level location). The steps session sends, before each block, an anchor
whose text holds a per-run token the report cannot read; log_statement=all on the steps role
puts it in the csvlog, so every csv record can be tied to the step that produced it. Round
r18d: the anchor is an empty query (anchor_text), and a step that re-sends psql's previous
query (anchor_groups) shares the window of the step before it. r18e: the anchor is sent
with \\g, and a step inside a psql pipeline shares the window of the step that opened it.
result.json carries pm_pid, postmaster_exited_in_steps, csvlog (path relative to the run
directory), csv_offsets,
anchor_token, report_backend_pids (pids of the reporter's sessions: the harness's own
pg_backend_pid() block before step 0, the anchors and every connection made during the steps
window), superuser_effective, trusted_regress, harness_schema,
settings_absent and nondeterministic.

Harness sessions (admin, corruption) pin search_path to pg_catalog (PGOPTIONS and a leading
SET) and call amcheck/pg_visibility only from the schema pcg_harness, owned by postgres with
every privilege revoked from PUBLIC. The database pcg is owned by postgres; the reporter gets
CREATE on it and owns schema public. Round 3:
- X01: the corruption phase lists relations by oid only; no name reaches its SQL.
- X02: a corruption finding is an XX001/XX002 csvlog record of the check's own window whose
  origin is verify_nbtree.c/verify_heapam.c (each check is anchored in the csvlog).
- X04: pg_db_role_setting is snapshotted after the harness's own rows; every harness session
  after report SQL (corruption phase, differential sides) proceeds only if it still equals it.
- X06: each differential side runs in a fresh session as the steps role (search_path pinned
  by the connection), inside the steps window.
- X07: a lost connection is psql's exit status 2 plus a missing end marker plus waitpid,
  never printed text.
- X13: initdb and pg_isready run in nested exec domains too.
- X16: steps.out (hashed into raw_sha256 by run.py) holds the steps session output followed
  by every later judged output: each differential side, the corruption checks and the csvlog
  slice the corruption phase reads.
- X21: setup items and steps must end in psql's neutral state (no open comment, literal or
  \\if; no trailing meta-command but a print or \\endif); a differential query must be one
  statement that closes what it opens, with no meta-command or psql variable.
"""
from __future__ import annotations

import csv
import hashlib
import hashlib
import io
import json
import os
import re
import secrets
import signal
import stat
import subprocess
import sys
import time
import traceback
import ctypes
import struct

REPORT_ROLE = "pcg_reporter"
HARNESS_SCHEMA = "pcg_harness"
HARNESS_EXTENSIONS = ("amcheck", "pg_visibility")
PORT = 5432
LOG_DIR, LOG_FILE, CSV_FILE = "log", "server.log", "server.csv"
# Round 16b (hardening-e1.md 20.3, verify-r16 kit K1): what the runner itself can have written
# in the run directory while report SQL runs, fixed before the run: run.py's run.json and this
# file, the postmaster's stdout, the two log files and one <tag>.out per harness psql session
# (Runner.psql). SESSION_TAGS lists every literal tag and SESSION_TAG_PREFIXES every computed
# one; tests/test_r16b.py checks both against this file's psql/admin/syscat calls, so a new
# session that is not listed fails in the jail.
RUN_DIR_FILES = ("runner_inner.py", "run.json", "postmaster.out", "steps.out", "result.json",
                 "result.json.tmp", f"{LOG_DIR}/{LOG_FILE}", f"{LOG_DIR}/{CSV_FILE}")
SESSION_TAGS = ("drs", "syscat-before", "syscat-after", "version", "createdb", "schema",
                "logstmt", "harness-schema", "harness-ext", "harness-grant", "settings-probe",
                "extensions", "steps", "corr-settings", "corr-list", "corr-checks",
                "suite-ext")                   # round r29e W6: --load-extension of a suite
SESSION_TAG_PREFIXES = ("setup-", "diff-", "end-")


def run_dir_files(spec: dict) -> list[str]:
    """Every regular file (path relative to the run directory) the runner can have written
    there before the steps end, for this spec: RUN_DIR_FILES, one <tag>.out per SESSION_TAGS
    entry and one per setup item (setup-<k>.out). diff-<side>.out is written after the steps
    session ends, so no step can see it. A name listed but never written reads as absent.
    Round 16c: also end-setup.out (Runner.log_sentinel) and .sandbox-spec.json, which
    sandbox.run writes into the work directory and PID 1 copies in with the rest (the sandbox
    layout, limits and target argv: no nonce, no key). This list is a reference only: the
    nonce probe (tests/test_lockdown.py) judges every file it finds, listed or not."""
    names = list(RUN_DIR_FILES) + [f"{t}.out" for t in SESSION_TAGS]
    names += [f"setup-{k}.out" for k in range(len(spec.get("setup") or []))]
    names += ["end-setup.out", ".sandbox-spec.json"]
    return names


# Round 16b (hardening-e1.md 20.2, NEW-R16-L1/L2): the one line model for psql output, psql's
# stderr and the server's stderr log. A line ends at "\n" only: psql and elog.c end their lines
# with "\n". str.splitlines() also breaks at the characters below, which a report can put in
# any message it makes the server echo (SELECT ('x' || chr(13))::int): a line holding one stays
# ONE line, so an error is compared whole with its csvlog record, and a reader that looks for
# an entry at the start of a line never starts one inside it.
OTHER_LINE_BREAKS = "\r\v\f\x1c\x1d\x1e\x85\u2028\u2029"


def text_lines(text) -> list[str]:
    """The lines of a psql / stderr / server-log text: split on "\\n" only."""
    return str(text or "").split("\n")


def has_other_break(s) -> bool:
    """True when s holds a line break other than "\\n" (OTHER_LINE_BREAKS)."""
    return any(c in OTHER_LINE_BREAKS for c in str(s or ""))


# Round 16b (NEW-R16-L3): a csvlog record has exactly the server's column count, written by
# write_csvlog with one ',' per column after the first (REL_10..REL_12: 23 columns, elog.c
# write_csvlog, e.g. REL_12_0 elog.c:2634; REL_13: 24 with backend_type, REL_13_0 elog.c:2648;
# REL_14: 26 with leader_pid and query_id, REL_14_0 elog.c:2762; REL_15..master: 26,
# csvlog.c write_csvlog, REL_15_0 csvlog.c:65, REL_19_BETA2 csvlog.c:63). A longer row is a
# torn tail glued to the next record, a shorter one a torn record: both are unreadable.
CSV_FIELD_COUNTS = (23, 24, 26)


def csv_field_count(server_version) -> int | None:
    """The csvlog column count of a server from its server_version ('19beta2', '13.22'),
    or None when it does not parse."""
    m = re.match(r"\s*(\d+)", str(server_version or ""))
    if not m:
        return None
    major = int(m.group(1))
    return 26 if major >= 14 else 24 if major == 13 else 23


# Round 16c (hardening-e1.md 21.2, verify-r16b errors E1): the end of the setup window and of the
# steps window is proven, not waited for. The runner opens one more session as the steps role
# (the only role pg_hba admits while report SQL runs) and sends a statement holding a fresh
# token; log_statement=all on that role puts it in both log files. The window ends only once
# that record is in log/server.log and log/server.csv. The collector reads one pipe in order and
# writes each file line-buffered, and a backend writes a record to that pipe before psql sees
# the error, so every record of an earlier session is in the files before the sentinel. No
# sentinel within LOG_END_WAIT_S, or the collector's own "could not write to log file" in
# postmaster.out (syslogger.c, REL_14..master; the collector's stderr is the postmaster's), is
# log_incomplete (run.LOG_INCOMPLETE, INCONCLUSIVE(log incomplete)). With the postmaster gone
# no session can be opened: the window then ends as before (settle_log), and the crash rules (P2)
# need the postmaster's exit anyway. Round 16d (hardening-e1.md 21.7): after a lost connection
# the runner first waits for a crashing postmaster to exit; one still alive gets the sentinel.
LOG_END_WAIT_S = 10.0
SYSLOGGER_WRITE_FAILED = b"could not write to log file"


def sentinel_text(tok: str, label: str) -> str:
    """The statement that ends a log window (round 16c, LOG_END_WAIT_S above)."""
    return f"SELECT 'pcg-end-{tok}-{label}';"


def log_fact(path: str, ino: int, upto: int) -> tuple[dict, str]:
    """({size, sha256, prefix_sha256}, problem) of a log file (round 16b, Runner.log_mark):
    the sha256 of [0, upto) and of the whole file, read through one descriptor that must be the
    regular file of inode ino and hold at least upto bytes."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        return {}, f"cannot be opened ({e.strerror})"
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_ino != ino:
            return {}, "is no longer the file the server opened"
        h, n = hashlib.sha256(), 0
        while n < upto:
            chunk = f.read(min(1 << 20, upto - n))
            if not chunk:
                return {}, f"shrank from at least {upto} to {n} bytes"
            h.update(chunk)
            n += len(chunk)
        pre = h.hexdigest()
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            n += len(chunk)
    return {"size": n, "sha256": h.hexdigest(), "prefix_sha256": pre}, ""
# Every harness session runs with this search_path, set by the connection (PGOPTIONS) and
# again by the script's first statement: nothing the report created can be resolved.
# client_min_messages is pinned too: the report's settings land in postgresql.conf, and a
# server-wide debug level would put the checks' own DEBUG lines into the output the corruption
# phase reads (P1: no judgment input from something the report controls).
PINNED_PGOPTIONS = "-c search_path=pg_catalog -c client_min_messages=warning"
PINNED_SET = "SET search_path = pg_catalog;\nSET client_min_messages = warning;\n"
# shared_preload_libraries a claim may ask for (all ship with PostgreSQL contrib).
PRELOAD_ALLOWLIST = frozenset({"pg_stat_statements", "auto_explain", "pg_prewarm",
                               "passwordcheck", "auth_delay", "pg_overexplain"})
# Settings the harness owns: a claim overriding them would blind or break the run.
RESERVED_SETTINGS = frozenset({
    "listen_addresses", "port", "unix_socket_directories", "unix_socket_group",
    "unix_socket_permissions", "data_directory", "config_file", "hba_file", "ident_file",
    "external_pid_file", "logging_collector", "log_destination", "log_directory",
    "log_filename", "restart_after_crash", "dynamic_shared_memory_type", "log_line_prefix",
    "include", "include_dir", "include_if_exists", "session_preload_libraries",
    "local_preload_libraries", "temp_file_limit",
    # The P2 evidence channel: csvlog with verbose locations, the statement anchors, the
    # connection records and English messages are what the host reads.
    "log_error_verbosity", "log_statement", "log_connections", "log_min_error_statement",
    "log_rotation_age", "log_rotation_size", "log_truncate_on_rotation", "log_file_mode",
    "lc_messages", "syslog_facility", "syslog_ident", "event_source",
    # Settings that hide corruption or crashes, or load arbitrary code.
    "zero_damaged_pages", "ignore_checksum_failure", "exit_on_error", "jit_provider",
    # X09: catalog writes for every superuser session; backtraces add text to error records
    "allow_system_table_mods", "backtrace_functions",
    # psql's initial lexing encoding comes from the server default (see psqlguard)
    "client_encoding",
    # psql lexes plain strings by its live value: off would desync psqlguard from psql.
    "standard_conforming_strings",
    # Round 15 (r14 server 2d, 3b; hardening-e1.md 18.3): the process and file-descriptor
    # counts the gate's RLIMIT_NPROC (128) and RLIMIT_NOFILE (1024) were sized for, and the
    # connection cap the gate labels as its own (53300, configured 40). Raising one can make a
    # fork or an open fail under the gate's limit; lowering one makes a claim's own cap look
    # like the gate's. Not reserved because a reserved cap bounds them (harmless):
    # max_parallel_workers, max_parallel_workers_per_gather, max_parallel_maintenance_workers,
    # max_logical_replication_workers, max_sync_workers_per_subscription and
    # max_parallel_apply_workers_per_subscription (all draw from max_worker_processes).
    "max_connections", "superuser_reserved_connections", "reserved_connections",
    "max_worker_processes", "autovacuum_max_workers", "autovacuum_worker_slots",
    "max_wal_senders", "io_workers", "max_files_per_process",
})
# log_min_messages at LOG or above hides ERROR lines (run.py checks every psql error against
# the server log) and, above LOG, the "terminated by signal" lines the crash oracle reads.
_HIDING_LEVELS = frozenset({"log", "fatal", "panic", "error"})
_GUC_NAME = re.compile(r"[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)?")
_EXT_NAME = re.compile(r"[a-z][a-z0-9_]*")
_ERR_RE = re.compile(r"^(?:psql:[^\n]*?:\d+: )?(ERROR|FATAL|PANIC):  (?:([0-9A-Z]{5}): )?(.*)$")
_LOCATION_LINE_RE = re.compile(r"^LOCATION:  (.*)$")
_PID_RE = re.compile(r"^\s*(\d+)\s*$")
# X07: a lost connection is never read from printable text (a step can print any words). It
# is psql's exit status 2 ("the connection to the server went bad"), the step's missing end
# marker and the runner's own waitpid on the postmaster.
PSQL_LOST_RC = 2
# Round r18: pg_regress runs every test as
#   psql -X -a -q -d <db> -v HIDE_TABLEAM=on -v HIDE_TOAST_COMPRESSION=on < sql/<t>.sql
# (pg_regress_main.c psql_start_test, the same from 2023-01 to 2026-11); the expected files are
# written that way, so every regress-mode session uses the same two variables.
REGRESS_PSQL_VARS = ["-v", "HIDE_TABLEAM=on", "-v", "HIDE_TOAST_COMPRESSION=on"]


def regress_psql_args(db: str) -> list[str]:
    return ["-X", "-a", "-q", "-d", db, *REGRESS_PSQL_VARS]


# Round r18: a regress run gets the server pg_regress gives its tests. pg_regress leaves
# autovacuum at its default (on) and writes max_prepared_transactions = 2 (pg_regress.c, both
# grid ends); with autovacuum off, 5 of 93 replayed tests chose other plans (no auto-analyze, no
# visibility map: hard/r18/logs, prefix_conf.py: 87/93 -> 92/93). Default mode keeps it off.
REGRESS_CONF = ["max_prepared_transactions = 2"]

PREFIX_TIMEOUT_S = 180.0      # the whole replay; the full core suite takes 7.6 s (smoke 23:05Z)


def prefix_output_matches(regress_dir: str, test: str, out_path: str) -> bool:
    """pg_regress's comparison of one test's output on Linux: byte-equal (basic_diff_opts is
    "" outside Windows) to expected/<t>.out or to an alternative expected/<t>_N.out, N = 0..9
    (results_differ, the same at both grid ends). resultmap is not read: its entries name
    other platforms."""
    try:
        with open(out_path, "rb") as f:
            got = f.read()
    except OSError:
        return False
    exp = os.path.join(regress_dir, "expected")
    for name in [f"{test}.out"] + [f"{test}_{n}.out" for n in range(0, 10)]:
        try:
            with open(os.path.join(exp, name), "rb") as f:
                if f.read() == got:
                    return True
        except OSError:
            continue
    return False
# Round 10 (D10-ENOSPC): the work directory is a tmpfs of Limits.disk_bytes (run.py passes it
# in run.json as "disk_bytes"). temp_file_limit is kept strictly below it, at half, so a spill
# stops at PostgreSQL's own limit (ERROR 53400, an ordinary error) before the kernel's cap;
# the other half is left for the data directory, WAL and the logs. Before round 10 it was
# '1GB', equal to the default 1 GiB cap, so a spill could reach the kernel's ENOSPC first.
DEFAULT_DISK_BYTES = 1 << 30


def temp_file_limit_kb(disk_bytes) -> int:
    """temp_file_limit in kB for a work directory capped at disk_bytes (strictly below it)."""
    d = disk_bytes if isinstance(disk_bytes, int) and not isinstance(disk_bytes, bool) \
        and disk_bytes > 0 else DEFAULT_DISK_BYTES
    return max(1, d // 2 // 1024)
_VALUE_RE = re.compile(r"^\d+:(?:[0-9a-f]{32}|-)$")
REGRESS_DB_SETTINGS = [("lc_messages", "C"), ("lc_monetary", "C"), ("lc_numeric", "C"),
                       ("lc_time", "C"), ("bytea_output", "hex"),
                       ("timezone_abbreviations", "Default")]
# Wrapper copied from aportes/_revkit/dirigido/gen_agg.py (correr): count + md5 of sorted rows.
WRAP = ("SELECT count(*) || ':' || coalesce(md5(string_agg(x, '|' ORDER BY x)), '-') "
        "FROM (SELECT r::text x FROM (\n%s\n) r) s;")
# Column types whose text output depends on evaluation order (summation): compared byte for
# byte only after a declared normalisation (oracle.float_digits), else the side is approx.
# X05 / P5: what the report defined that a compared query could reach, counted from the
# catalogs inside the steps session right before the differential (temp objects included, as
# they die with the session). Every name is pg_catalog-qualified and search_path is pinned for
# the block, so no object the report made is resolved. One line "objs:<k>=<n>,...".
_RO = ("(SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname OPERATOR(pg_catalog.=) "
       "CURRENT_USER)")
_REL = (f"(SELECT c.oid FROM pg_catalog.pg_class c WHERE c.relowner OPERATOR(pg_catalog.=) "
        f"{_RO})")
REPORTER_OBJECTS = (
    ("functions", f"pg_catalog.pg_proc WHERE proowner OPERATOR(pg_catalog.=) {_RO}"),
    ("operators", f"pg_catalog.pg_operator WHERE oprowner OPERATOR(pg_catalog.=) {_RO}"),
    ("opclasses", f"pg_catalog.pg_opclass WHERE opcowner OPERATOR(pg_catalog.=) {_RO}"),
    ("opfamilies", f"pg_catalog.pg_opfamily WHERE opfowner OPERATOR(pg_catalog.=) {_RO}"),
    ("collations", f"pg_catalog.pg_collation WHERE collowner OPERATOR(pg_catalog.=) {_RO}"),
    ("conversions", f"pg_catalog.pg_conversion WHERE conowner OPERATOR(pg_catalog.=) {_RO}"),
    ("ts_configs", f"pg_catalog.pg_ts_config WHERE cfgowner OPERATOR(pg_catalog.=) {_RO}"),
    ("ts_dicts", f"pg_catalog.pg_ts_dict WHERE dictowner OPERATOR(pg_catalog.=) {_RO}"),
    ("extensions", f"pg_catalog.pg_extension WHERE extowner OPERATOR(pg_catalog.=) {_RO}"),
    # base, domain, enum, range, multirange and shell types (a table's row type and array
    # types are not the report's code; a standalone composite type is counted as a relation)
    ("types", f"pg_catalog.pg_type WHERE typowner OPERATOR(pg_catalog.=) {_RO} AND typrelid "
              "OPERATOR(pg_catalog.=) 0 AND typelem OPERATOR(pg_catalog.=) 0"),
    ("views_matviews_foreign_composite",
     f"pg_catalog.pg_class WHERE relowner OPERATOR(pg_catalog.=) {_RO} AND relkind "
     "OPERATOR(pg_catalog.=) ANY (ARRAY['v','m','f','c']::pg_catalog.\"char\"[])"),
    ("rules", f"pg_catalog.pg_rewrite WHERE ev_class IN {_REL} AND rulename "
              "OPERATOR(pg_catalog.<>) '_RETURN'"),
    ("policies", f"pg_catalog.pg_policy WHERE polrelid IN {_REL}"),
    ("rls_tables", f"pg_catalog.pg_class WHERE oid IN {_REL} AND relrowsecurity"),
    ("triggers", f"pg_catalog.pg_trigger WHERE tgrelid IN {_REL} AND NOT tgisinternal"),
    # approximate arithmetic the result text may hide (sum(x)::text): float columns of the
    # report's relations, arrays of them included
    ("float_columns", f"pg_catalog.pg_attribute WHERE attrelid IN {_REL} AND attnum "
                      "OPERATOR(pg_catalog.>) 0 AND NOT attisdropped AND atttypid "
                      "OPERATOR(pg_catalog.=) ANY (ARRAY[700, 701, 1021, 1022]::pg_catalog.oid[])"),
)
OBJECTS_SQL = ("SET LOCAL search_path = pg_catalog;\nSELECT 'objs:' OPERATOR(pg_catalog.||) "
               "pg_catalog.concat_ws(',', " + ", ".join(
                   f"'{k}=' OPERATOR(pg_catalog.||) (SELECT pg_catalog.count(*) FROM {w})"
                   for k, w in REPORTER_OBJECTS) + ");")
_OBJS_RE = re.compile(r"^objs:((?:[a-z_]+=\d+,?)+)$")
# X04: pg_db_role_setting as one line (database oid/role oid/hex of the settings, sorted).
# The harness takes it once its own rows exist; a harness session that runs after report SQL
# (corruption phase, each differential side) proceeds only if the table still equals it.
# Every name is pg_catalog-qualified; search_path is pinned wherever it runs.
DRS_SQL = ("SELECT 'drs:' OPERATOR(pg_catalog.||) COALESCE(pg_catalog.string_agg("
           "s.setdatabase::pg_catalog.text OPERATOR(pg_catalog.||) '/' OPERATOR(pg_catalog.||) "
           "s.setrole::pg_catalog.text OPERATOR(pg_catalog.||) '/' OPERATOR(pg_catalog.||) "
           "pg_catalog.encode(pg_catalog.convert_to(pg_catalog.array_to_string(s.setconfig, "
           "pg_catalog.chr(10)), 'UTF8'), 'hex'), ',' ORDER BY s.setdatabase, s.setrole), '') "
           "FROM pg_catalog.pg_db_role_setting s;")
_DRS_RE = re.compile(r"drs:(?:\d+/\d+/[0-9a-f]*(?:,\d+/\d+/[0-9a-f]*)*)?")
# Round 16 (NEW-R15-N1): a digest of the system rows of the catalogs that decide what the
# server runs, taken by a harness session before the report's setup and after its steps (in
# the report's database, default mode only). A system row is one whose oid is below
# FirstNormalObjectId (src/include/access/transam.h: 16384; initdb's objects are all below it,
# GetNewObjectId never hands one out). Read: pg_class (name, schema, kind, owner, ACL, options,
# trigger / rule / RLS flags), pg_proc (name, schema, owner, language, kind, security, strict,
# volatility, types, body, library, settings, ACL), pg_namespace, pg_language, pg_operator and
# pg_type (the names and the functions they call), and the count of triggers, user rules and
# policies on system relations. A difference makes the run INCONCLUSIVE (run.CATALOG_CHANGED);
# psqlguard.catalog_write_refusal refuses such writes before the run, this is the fact after
# it. It cannot see a change the report undid before its steps ended, and a report that can
# rewrite the catalogs could also falsify what this query reads: it is a second layer.
_LOW = "'16384'::pg_catalog.oid"
_SYSCAT_PARTS = (
    ("pg_class", "c.oid, c.relname, c.relnamespace, c.relkind, c.relowner, c.relacl, "
                 "c.reloptions, c.relhastriggers, c.relhasrules, c.relrowsecurity, "
                 "c.relpersistence", "c"),
    ("pg_proc", "p.oid, p.proname, p.pronamespace, p.proowner, p.prolang, p.prokind, "
                "p.prosecdef, p.proisstrict, p.provolatile, p.prorettype, p.proargtypes, "
                "p.prosrc, p.probin, p.proconfig, p.proacl", "p"),
    ("pg_namespace", "n.oid, n.nspname, n.nspowner", "n"),
    ("pg_language", "l.oid, l.lanname, l.lanispl, l.lanpltrusted, l.lanplcallfoid, "
                    "l.laninline, l.lanvalidator", "l"),
    ("pg_operator", "o.oid, o.oprname, o.oprnamespace, o.oprleft, o.oprright, o.oprcode", "o"),
    ("pg_type", "t.oid, t.typname, t.typnamespace, t.typinput, t.typoutput", "t"),
)
SYSCAT_SQL = (
    "SET LOCAL lock_timeout = '5s';\nSET LOCAL statement_timeout = '60s';\n"
    "SELECT 'syscat:' OPERATOR(pg_catalog.||) pg_catalog.concat_ws('/', " + ", ".join(
        f"(SELECT pg_catalog.md5(COALESCE(pg_catalog.string_agg(ROW({cols})::pg_catalog.text, "
        f"',' ORDER BY {a}.oid), '')) FROM pg_catalog.{rel} {a} WHERE {a}.oid "
        f"OPERATOR(pg_catalog.<) {_LOW})" for rel, cols, a in _SYSCAT_PARTS) +
    ", (SELECT pg_catalog.count(*) FROM pg_catalog.pg_trigger g WHERE g.tgrelid "
    f"OPERATOR(pg_catalog.<) {_LOW})"
    ", (SELECT pg_catalog.count(*) FROM pg_catalog.pg_rewrite w WHERE w.ev_class "
    f"OPERATOR(pg_catalog.<) {_LOW} AND w.oid OPERATOR(pg_catalog.>=) {_LOW})"
    ", (SELECT pg_catalog.count(*) FROM pg_catalog.pg_policy y WHERE y.polrelid "
    f"OPERATOR(pg_catalog.<) {_LOW}));")
_SYSCAT_RE = re.compile(r"syscat:[0-9a-f]{32}(?:/[0-9a-f]{32}){5}/\d+/\d+/\d+")
# X02 / P2: a corruption finding is an XX001/XX002 error whose csvlog origin is the check
# itself (amcheck's verify_nbtree.c, verify_heapam.c) or the server's own read-time page
# verification the check's read goes through (bufmgr.c: "invalid page in block", checksum
# failures), never a PL handler or other code the checked relation can reach. bufmgr.c is
# there because a genuinely overwritten page fails at read, before amcheck sees it (the
# corruption positive control, test_oracles EndToEnd); no SQL- or PL-level code raises
# from it.
AMCHECK_ORIGINS = frozenset({"verify_nbtree.c", "verify_heapam.c", "bufmgr.c"})
_APPROX_TYPES = re.compile(r"^(real|double precision|float[48]?)(\[\])*$")
# csvlog columns (REL_13+: backend_type; REL_14+: leader_pid, query_id). Same names as the
# oracles' parser.
CSV_COLUMNS = ("log_time", "user_name", "database_name", "pid", "connection_from",
               "session_id", "session_line_num", "command_tag", "session_start_time", "vxid",
               "xid", "severity", "sqlstate", "message", "detail", "hint", "internal_query",
               "internal_query_pos", "context", "query", "query_pos", "location",
               "application_name", "backend_type", "leader_pid", "query_id")
_CSV_MIN_FIELDS = 22
_LOC_RE = re.compile(r"^(?:(?P<func>[^,]+), )?(?P<file>[^:,]+):(?P<line>\d+)$")
# Procedural-language sources and handlers: an error raised there is the report's own doing.
_PL_FILE_RE = re.compile(r"^(?:pl_[a-z_]+|plpy_[a-z_]+|plperl[a-z_]*|pltcl|SPI|Util|"
                         r"plpgsql[a-z_]*)\.c$")
_PL_FUNCS = frozenset({"exec_stmt_raise", "exec_stmt_assert", "PLy_elog_impl",
                       "PLy_output", "plperl_util_elog", "pltcl_elog"})
_SEVERE = ("ERROR", "FATAL", "PANIC")


class SpecError(ValueError):
    """The claim asks for something the harness refuses (reported as setup_error)."""


# ---------------------------------------------------------------- validation (also used by run.py)
def conf_value(v) -> str:
    if isinstance(v, bool):
        v = "on" if v else "off"
    s = str(v)
    if any(ch in s for ch in "\n\r\0"):
        raise SpecError("setting value contains a newline or NUL")
    return "'" + s.replace("\\", "\\\\").replace("'", "''") + "'"


def validate_settings(settings: dict) -> list[str]:
    """Return postgresql.conf lines for the claim settings, or raise SpecError."""
    lines = []
    for k, v in (settings or {}).items():
        key = str(k).lower()
        if not _GUC_NAME.fullmatch(key):
            raise SpecError(f"setting name not allowed: {k!r}")
        if key in RESERVED_SETTINGS:
            raise SpecError(f"setting reserved by the harness: {key}")
        if key == "shared_preload_libraries":
            libs = [x.strip() for x in str(v).split(",") if x.strip()]
            bad = [x for x in libs if x not in PRELOAD_ALLOWLIST]
            if bad:
                raise SpecError(f"shared_preload_libraries not allowed: {','.join(bad)}")
        if key == "log_min_messages" and any(
                t.rpartition(":")[2] in _HIDING_LEVELS
                for t in re.split(r"[,\s]+", str(v).lower()) if t):
            raise SpecError("log_min_messages at LOG or above would hide error and crash "
                            "evidence")
        lines.append(f"{key} = {conf_value(v)}")
    return lines


def validate_extensions(exts) -> list[str]:
    out = []
    for e in exts or []:
        if not _EXT_NAME.fullmatch(str(e)):
            raise SpecError(f"extension name not allowed: {e!r}")
        out.append(str(e))
    return out


def set_local(settings: dict) -> str:
    parts = []
    for k, v in (settings or {}).items():
        key = str(k).lower()
        if not _GUC_NAME.fullmatch(key):
            raise SpecError(f"setting name not allowed: {k!r}")
        val = ("on" if v else "off") if isinstance(v, bool) else str(v)
        if any(ch in val for ch in "\n\r\0"):
            raise SpecError("setting value contains a newline or NUL")
        parts.append(f"SET LOCAL {key} = '{val.replace(chr(39), chr(39) * 2)}';")
    return "\n".join(parts)


def strip_query(q: str) -> str:
    """Statement text usable inside a subquery: drop trailing comment-only lines and ';'."""
    lines = q.rstrip().split("\n")
    while lines and (not lines[-1].strip() or lines[-1].strip().startswith("--")):
        lines.pop()
    return "\n".join(lines).rstrip().rstrip(";").rstrip()


def parse_errors(text: str) -> list[dict]:
    """psql error lines of an output text. With VERBOSITY=verbose psql prints a LOCATION line
    after the error; it is attached as "location" (text only: the csvlog is the authority)."""
    errs = []
    for line in text_lines(text):           # round 16b: "\n" only (NEW-R16-L1)
        m = _ERR_RE.match(line)
        if m:
            errs.append({"severity": m.group(1), "sqlstate": m.group(2) or "",
                         "message": m.group(3)})
            continue
        m = _LOCATION_LINE_RE.match(line)
        if m and errs and "location" not in errs[-1]:
            errs[-1]["location"] = m.group(1).strip()
    return errs


def parse_location(loc: str) -> tuple[str, str]:
    """'LogChildExit, postmaster.c:2899' -> ('LogChildExit', 'postmaster.c'); else ('', '')."""
    m = _LOC_RE.match((loc or "").strip())
    if not m:
        return "", ""
    return (m.group("func") or "").strip(), m.group("file")


def location_is_pl(loc: str) -> bool:
    """True when an error location is procedural-language code (RAISE, ASSERT, a handler)."""
    func, fil = parse_location(loc)
    return bool((fil and _PL_FILE_RE.match(fil)) or func in _PL_FUNCS)


class CsvlogUnreadable(ValueError):
    """Round 16 (NEW-R15-C1): the csvlog text does not parse to its end (same rule as
    oracles.CsvlogUnreadable; this file cannot import the package)."""


def csvlog_scan(text: str, max_records: int | None = None,
                ncols: int | None = None) -> tuple[list[dict], str]:
    """(records, problem) of a csvlog text (pure, stdlib only: this file runs inside the
    sandbox). Keys are CSV_COLUMNS; "pid" is an int; "func"/"file" come from "location".
    Round 16 (NEW-R15-C1): strict quoting, no field-size limit below the text itself, and no
    silent stop: a csv error, a row too short to be a record, a pid that is not a number or
    more than max_records records is the problem, with the records read up to there."""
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
    """Every record of a csvlog text; raises CsvlogUnreadable when it does not parse to its
    end (round 16: never a silent stop)."""
    out, problem = csvlog_scan(text, max_records, ncols)
    if problem:
        raise CsvlogUnreadable(problem)
    return out


def anchor_query(token: str, label: str) -> str:
    """The query an anchor sends: the server logs "statement: " plus this (round r18e)."""
    return f"/* pcg-a-{token}-{label} */"


def anchor_text(token: str, label: str) -> str:
    """The anchor line the steps session runs before block `label` (logged by log_statement).

    Round r18d: an empty query whose only text is a comment holding the token. With
    log_statement=all the server logs every simple query, an empty one too ("statement:
    /* pcg-a-<token>-<label> */"), but an empty query takes no snapshot, starts no query in
    the reporter's transaction, is not counted by pg_stat_statements and does not fail in an
    aborted transaction (measured on 14.24, 15.19, 16.15, 17.11, 18beta1, 19beta1, 20devel,
    hard/r18c/anchor-test). The anchor before round r18d, SELECT '<token>', was a query of the
    reporter's session: the first query of an open transaction (a later SET TRANSACTION failed
    with 25001), a "SELECT $1" row of pg_stat_statements, an error of its own in an aborted
    transaction, and the query a bare \\g or \\gexec re-sent (night 20261120T050843Z).

    Round r18e: sent with \\g, not ";". psql's lexer since the CVE-2026-6464 fix (3045a25ba81,
    back-patched to 14) counts COPY ... FROM STDIN at each ";" from init_idents[], which a
    statement without identifiers leaves as the previous one set it: after a COPY FROM STDIN
    step, "/* ... */;" counted as one more COPY, the server answered an empty query, and psql
    skipped the script up to the next "\\." (night 20261120T155216Z, k1e2v3 ranks 34 and 54:
    no step after the COPY ran). \\g sends the buffer through SendQuery(query, -1), which
    counts on a fresh scan. Measured on 14.25, 15.20, 16.16, 17.12, 18.7, 19.0 and 20devel
    (hard/r18d/gtest): no skip after COPY, SET TRANSACTION after BEGIN, no error in an aborted
    transaction, logged as "statement: /* pcg-a-<token>-<label> */". \\g is refused in a
    pipeline; anchor_groups puts no anchor there."""
    return anchor_query(token, label) + "\\g"


def anchor_label(rec: dict, token: str) -> str | None:
    """The block label of an anchor record, or None if rec is not one of this run's anchors."""
    head = f"statement: /* pcg-a-{token}-"
    msg = rec.get("message") or ""
    if rec.get("severity") != "LOG" or not token or not msg.startswith(head):
        return None
    rest = msg[len(head):]
    if not rest.endswith(" */"):
        return None
    label = rest[:-3]
    return label if re.fullmatch(r"[a-z]+[0-9a-z.]*", label) else None


# psql meta-commands that, on an empty query buffer, send (or print, write, watch) the query
# psql sent last: every command that returns PSQL_CMD_SEND (exec_command() then calls
# copy_previous_query()), plus \watch, \p and \w (src/bin/psql/command.c, tree 82d31451606).
# An anchor in front of such a step would be "the query psql sent last" (anchor_groups).
REUSES_PREVIOUS_QUERY = frozenset({
    "g", "gx", "gexec", "gset", "gdesc", "crosstabview", "watch", "p", "print", "w", "write",
    "parse", "close_prepared", "flush", "flushrequest", "getresults", "sendpipeline",
    "startpipeline", "syncpipeline", "endpipeline"})
_LEAD_RE = re.compile(r"\s+|--[^\n]*")


def _first_command(text: str) -> str | None:
    """The name of the meta-command a step starts with (after blanks, -- comments and nested
    /* */ comments), or None when it starts with anything else."""
    i, n = 0, len(text)
    while i < n:
        m = _LEAD_RE.match(text, i)
        if m and m.end() > i:
            i = m.end()
            continue
        if text.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif text.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            continue
        break
    m = re.match(r"\\([A-Za-z_]+)", text[i:])
    return m.group(1) if m else None


def reuses_previous_query(text: str) -> bool:
    """True if a step starts with a meta-command that re-sends psql's previous query."""
    return _first_command(text or "") in REUSES_PREVIOUS_QUERY


# Round r18e: psql pipeline mode (\\startpipeline .. \\endpipeline, PG 18) queues queries
# and refuses \\g ("not allowed in pipeline mode"); its queries go by the extended protocol,
# so an anchor there could open no window anyway. Any occurrence counts (one inside a string
# literal only removes anchors: a coarser window, never a wrong one).
_PIPELINE_RE = re.compile(r"\\(startpipeline|endpipeline)(?![A-Za-z_])")


def anchor_groups(steps: list) -> list[int]:
    """Per step, the index of the step whose anchor opens its window. A step that re-sends
    psql's previous query gets no anchor of its own (so psql re-sends the reporter's query, as
    under pg_regress) and shares the window of the step before it; so does a step that starts
    inside a psql pipeline (round r18e). Step 0 always has one: the harness's pid block comes
    first in the session. Run.py recomputes this from run.json's steps; nothing in
    result.json carries it."""
    out: list[int] = []
    in_pipeline = False
    for i, text in enumerate(steps):
        text = str(text)
        out.append(out[i - 1] if i and (in_pipeline or reuses_previous_query(text)) else i)
        for m in _PIPELINE_RE.finditer(text):
            in_pipeline = m.group(1) == "startpipeline"
    return out


def session_facts(records: list[dict], token: str, harness_pid: int | None) -> dict:
    """Reporter sessions of the steps window: the harness-captured backend pid, the pids that
    sent this run's anchors and every client backend that connected in the window (a report
    can open more sessions, e.g. \\c). users maps each such pid to its csvlog user_name."""
    pids = set()
    if harness_pid:
        pids.add(harness_pid)
    users: dict = {}
    for rec in records:
        if rec.get("backend_type", "client backend") != "client backend":
            continue
        pid = rec.get("pid")
        if anchor_label(rec, token) is not None:
            pids.add(pid)
        if (rec.get("message") or "").startswith("connection authorized:"):
            pids.add(pid)
        if pid and rec.get("user_name"):
            users.setdefault(pid, rec["user_name"])
    return {"pids": sorted(p for p in pids if p),
            "users": {p: users[p] for p in sorted(pids) if p in users}}


def needs_terminator(text: str) -> bool:
    """True if a step would leave psql's query buffer open (no ';', no meta-command)."""
    lines = [ln.strip() for ln in text.strip().split("\n")]
    while lines and (not lines[-1] or lines[-1].startswith("--")):
        lines.pop()
    if not lines:
        return False
    last = lines[-1]
    return not (last.endswith(";") or last.startswith("\\") or re.search(r"\\[A-Za-z]", last))


# ---------------------------------------------------------------- X21: lexical end state
_IDENT_CHAR = re.compile(r"[A-Za-z0-9_$\u0080-\U0010ffff]")
_DOLQ = re.compile(r"\$([A-Za-z_\u0080-\U0010ffff][A-Za-z0-9_\u0080-\U0010ffff]*)?\$")
_PSQL_VAR = re.compile(r":(?:[A-Za-z_]|'|\"|\{\?)")
_EOL = re.compile(r"[\n\r]")
_NUM_TOKEN = re.compile(r"[0-9][0-9_.]*(?:[Ee][-+]?[0-9][0-9_]*)?")
_IDENT_WORD = re.compile(r"[A-Za-z_\u0080-\U0010ffff][A-Za-z0-9_$\u0080-\U0010ffff]*")


def lex_summary(text: str) -> dict:
    """What psql's lexer (standard_conforming_strings on, which the harness reserves) sees in
    text: the state at the end ("neutral" or the open construct), the meta-commands outside
    literals and comments, top-level ';' count, the lowest and final parenthesis depth, psql
    variable references, and whether the last thing in the text is a meta-command."""
    st, i, n = "neutral", 0, len(text)
    depth, low, semis, metas, var_refs, last_meta = 0, 0, 0, [], 0, False
    nest, tag = 0, ""
    while i < n:
        ch = text[i]
        if st == "neutral":
            # round 16 (NEW-R15-I2): psqlscan.l / scan.l {space} only ([ \t\n\r\f], '\v' from
            # REL_17, refused by input_layer_problem first), never str.isspace(): U+2028 or
            # U+00A0 is an identifier character to the server (ident_cont takes \200-\377)
            if ch in " \t\n\r\f":
                i += 1
                continue
            if text.startswith("--", i):
                # scan.l / psqlscan.l: "--"{non_newline}*, non_newline [^\n\r] (round 13: a
                # carriage return ends the comment too)
                m = _EOL.search(text, i)
                i = n if m is None else m.end()
                continue
            if text.startswith("/*", i):
                st, nest, i = "comment", 1, i + 2
                continue
            last_meta = False
            if ch.isascii() and ch.isdigit():
                # round 13: a number is one token ("1$$" is 1 then a dollar quote, scan.l)
                i = _NUM_TOKEN.match(text, i).end()
                continue
            m = _IDENT_WORD.match(text, i)
            if m and m.end() - i == 1 and text.startswith("'", m.end()) and ch in "eEbBxXnN":
                # E'..' (backslash escapes); B'..' X'..' N'..' read like '..' here (scan.l)
                st, i = ("estring" if ch in "eE" else "string"), m.end() + 1
                continue
            if m and not (ch in "uU" and text.startswith("&", m.end())):
                # an identifier is one token: '$' inside it never opens a dollar quote
                i = m.end()
                continue
            if ch == "\\":
                j = text.find("\n", i)
                end = n if j < 0 else j
                metas.append(text[i:end].strip()[:80])
                last_meta, i = True, end
                continue
            prev = text[i - 1] if i else ""
            if ch == "'":
                st, i = "string", i + 1
                continue
            if ch == '"':
                st, i = "ident", i + 1
                continue
            if ch == "$":
                m = _DOLQ.match(text, i)
                if m:
                    st, tag, i = "dollar", m.group(0), m.end()
                    continue
            if ch == ":" and _PSQL_VAR.match(text, i) and prev != ":":
                var_refs += 1
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                low = min(low, depth)
            elif ch == ";":
                semis += 1
            i += 1
        elif st == "comment":
            if text.startswith("/*", i):
                nest, i = nest + 1, i + 2
            elif text.startswith("*/", i):
                nest, i = nest - 1, i + 2
                if nest == 0:
                    st = "neutral"
            else:
                i += 1
        elif st in ("string", "ident"):
            q = "'" if st == "string" else '"'
            if ch == q:
                if text.startswith(q, i + 1):
                    i += 2
                    continue
                st = "neutral"
            i += 1
        elif st == "estring":
            if ch == "\\":
                i += 2
                continue
            if ch == "'":
                if text.startswith("'", i + 1):
                    i += 2
                    continue
                st = "neutral"
            i += 1
        else:                                            # dollar-quoted body
            if text.startswith(tag, i):
                st, i = "neutral", i + len(tag)
            else:
                i += 1
    return {"state": st, "metas": metas, "semicolons": semis, "min_depth": low,
            "depth": depth, "var_refs": var_refs, "ends_in_meta": last_meta}


# Round 15 (NEW-R14-P1 / P2): psql's input layer. The runner writes every text psql reads to
# its stdin as UTF-8 (Runner.psql: script.encode("utf-8"), strict), and psql reads it with
# gets_fromFile (src/bin/psql/input.c, REL_14_STABLE .. master): fgets() into a 1024-byte
# buffer, then appendPQExpBufferStr(), which stops at a NUL, so the rest of that line AND its
# newline are lost and psql joins the next line to the cut one; mainloop.c drops a UTF-8 BOM on
# line 1 only. psqlscan.l / scan.l take \v as whitespace from REL_17 on (psqlscan.l 'space'
# [ \t\n\r\f\v]; REL_14..16 [ \t\n\r\f], where \v is an ordinary character), so a \v
# lexes differently by build. Every text that reaches psql or the server is refused, before any
# other rule, when it holds a character the guard cannot read the way psql and the server do.
_INPUT_C0_OK = "\t\n\r\f"


def input_layer_problem(text: str) -> str:
    """"" when every character of text reaches the lexers unchanged (round 15), else why
    not: NUL, a C0 control other than \t \n \r \f, \v, a lone carriage return (\r not
    before \n), a byte-order mark U+FEFF, or a lone surrogate (not UTF-8: the strict encoding
    would fail; the input layer never sees what the guard read)."""
    for i, ch in enumerate(text):
        o = ord(ch)
        if o == 0:
            return ("holds a NUL byte (psql's input.c gets_fromFile drops the rest of the line "
                    f"and its newline; offset {i})")
        if ch == "\v":
            return ("holds a vertical tab (whitespace to psql and the server from REL_17 on, "
                    f"an ordinary character before; offset {i})")
        if o < 0x20 and ch not in _INPUT_C0_OK:
            return f"holds the control character U+{o:04X} (offset {i})"
        if ch == "\r" and text[i + 1:i + 2] != "\n":
            return f"holds a carriage return not followed by a newline (offset {i})"
        if o == 0xFEFF:
            return f"holds a byte-order mark U+FEFF (psql drops one on line 1 only; offset {i})"
        if 0xD800 <= o <= 0xDFFF:
            return f"is not valid UTF-8 (a lone surrogate U+{o:04X} at offset {i})"
    return ""


def query_refusal(q: str) -> str:
    """Why a differential query cannot be pasted into the harness wrapper, or "" (X21). The
    wrapper reads q as one subquery: q must be one statement that closes everything it opens,
    names no psql variable and holds no meta-command, so it can neither leave the subquery nor
    swallow the harness lines that follow it."""
    bad = input_layer_problem(q)
    if bad:
        return f"differential query {bad}"
    s = lex_summary(q)
    if s["state"] != "neutral":
        return (f"differential query ends inside a {_STATE_NAMES.get(s['state'], s['state'])} "
                "(it would swallow harness lines)")
    if s["metas"]:
        return f"differential query holds a psql meta-command: {s['metas'][0]!r}"
    if s["semicolons"]:
        return "differential query holds more than one statement"
    if s["min_depth"] < 0 or s["depth"] != 0:
        return "differential query has unbalanced parentheses (it would leave the wrapper)"
    if s["var_refs"]:
        return "differential query names a psql variable"
    return ""


# Meta-commands that may end a step: the prints (the end marker that follows is printed after
# them; split_blocks handles output without a final newline) and the \endif that closes a
# balanced \if block.
_PRINT_METAS = frozenset({"echo", "qecho", "warn", "endif"})
_STATE_NAMES = {"comment": "block comment", "string": "string literal",
                "estring": "escape string literal", "ident": "quoted identifier",
                "dollar": "dollar-quoted string"}


def _meta_name(meta: str) -> str:
    m = re.match(r"\\([A-Za-z]+|\\)", meta)
    return m.group(1) if m else ""


def step_refusal(text: str, mode: str) -> str:
    """Why a setup item or step cannot be followed by the harness's own lines, or "" (X21). In
    default mode it must end in psql's neutral state: no open comment, literal or dollar
    quote, every \\if closed by its \\endif, and no trailing meta-command other than a
    print (a trailing meta-command is what psql does last before the harness's end marker, and
    its arguments run to the end of the line)."""
    bad = input_layer_problem(text)
    if bad:
        return bad
    if mode == "regress":
        return ""
    s = lex_summary(text)
    if s["state"] != "neutral":
        return f"ends inside a {_STATE_NAMES.get(s['state'], s['state'])}"
    depth = 0
    for meta in s["metas"]:
        name = _meta_name(meta)
        depth += 1 if name == "if" else -1 if name == "endif" else 0
        if depth < 0:
            return "has an \\endif without its \\if"
    if depth:
        return "leaves a \\if open (the harness lines after it would be skipped)"
    if s["ends_in_meta"] and _meta_name(s["metas"][-1]) not in _PRINT_METAS:
        return f"ends with a meta-command ({s['metas'][-1]!r})"
    return ""


def text_refusal(spec: dict) -> str:
    """The first X21 refusal over a run spec's setup, steps and differential queries."""
    mode = spec.get("mode", "default")
    for part in ("setup", "steps"):
        for k, text in enumerate(spec.get(part) or []):
            why = step_refusal(str(text), mode)
            if why:
                return f"{part}[{k}] {why}"
    d = spec.get("differential") or {}
    for key in (("q1", "q2") if d.get("kind") == "queries" else ("q",)) if d else ():
        why = query_refusal(strip_query(str(d.get(key) or "")))
        if why:
            return f"{key}: {why}"
    return ""


# ---------------------------------------------------------------- the run

# ---------------------------------------------------------------- exec lockdown
# The server and psql get a second, nested Landlock domain in which they may execute only
# postgres, psql and the ELF loader; initdb and pg_isready get their own (X13). So the
# server's ways to start a program (COPY ... TO PROGRAM, archive/restore commands, psql \!)
# fail: popen of /bin/sh fails with EACCES in the kernel, not by a string filter. This does
# not stop native code in the server (a superuser report, P3): Landlock does not govern the
# ELF loader's own open of the program it runs, so such code can still run a readable
# program through the loader; what bounds it is the sandbox (X12, contract 2.1). A nested
# domain also may not ptrace or read the memory of the runner (Landlock refuses ptrace
# towards a less-restricted domain), and siblings are separate domains: a step cannot learn
# the marker nonce from psql's or the runner's memory.
_EXEC_RIGHT = 1
# everything that creates, changes or removes a file; reads stay governed by the outer domain
_WRITE_RIGHTS = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | \
    (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14)
_FILE_WRITE = (1 << 1) | (1 << 14)


def ldso() -> str:
    return os.path.realpath("/lib64/ld-linux-x86-64.so.2")


def exec_allowlist(bindir: str, flavor: str, client_bindir: str | None = None) -> list[str]:
    """postgres from the server's bindir, psql from the client's (round r29e W5: a patched
    server runs with the BASE install's client; both are the same bindir otherwise)."""
    paths = [os.path.join(bindir, "postgres"), os.path.join(client_bindir or bindir, "psql")]
    paths.append(ldso())
    if flavor == "san":  # sanitizer runtimes may exec a symbolizer for stack frames
        paths += [p for p in ("/usr/bin/llvm-symbolizer", "/usr/bin/addr2line")
                  if os.path.exists(p)]
    return [p for p in paths if os.path.exists(p)]


LOCKDOWN_REFUSED_RC = 96
LOCKDOWN_MSG = b"pcg exec_lockdown refused: "


def _lockdown_refuse(step: str, err: int) -> None:
    """The child never runs the program without its domain (P4: refuse, never degrade), and
    says why on its stderr first (round 9: a silent _exit(96) gave 'initdb failed: ' with no
    detail)."""
    try:
        os.write(2, LOCKDOWN_MSG + f"{step} errno {err} ({os.strerror(err)})\n".encode())
    except OSError:
        pass
    os._exit(LOCKDOWN_REFUSED_RC)


def exec_lockdown(allowed: list[str], writable: list[str] = ()) -> None:
    """preexec_fn: this child (and its descendants) may execute only `allowed` and create or
    modify files only beneath `writable`. The server gets its data and socket directories;
    psql gets nothing (only /dev/null). So a superuser step can neither run a program nor
    rewrite the server log, the runner's files or its own output.

    Round 9: it sets no_new_privs itself (landlock_restrict_self needs it) instead of relying
    on the sandbox's PID 1 having set it; each refusal names its step on stderr before exit 96."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0:                      # PR_SET_NO_NEW_PRIVS
        _lockdown_refuse("prctl(PR_SET_NO_NEW_PRIVS)", ctypes.get_errno())
    if libc.prctl(39, 0, 0, 0, 0) != 1:                      # PR_GET_NO_NEW_PRIVS
        _lockdown_refuse("no_new_privs not set", ctypes.get_errno() or 1)
    handled = _EXEC_RIGHT | _WRITE_RIGHTS
    fd = libc.syscall(444, struct.pack("<QQQ", handled, 0, 0), ctypes.c_size_t(24),
                      ctypes.c_uint32(0))
    if fd < 0:
        _lockdown_refuse("landlock_create_ruleset", ctypes.get_errno())  # never a bare server

    def rule(path: str, access: int) -> None:
        try:
            pfd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        except OSError as e:
            _lockdown_refuse(f"open {path}", e.errno or 0)
        if not os.path.isdir(path):
            access &= _EXEC_RIGHT | _FILE_WRITE
        buf = ctypes.create_string_buffer(struct.pack("<Qi", access, pfd), 12)
        ok = libc.syscall(445, fd, 1, buf, 0) == 0
        err = ctypes.get_errno()
        os.close(pfd)
        if not ok:
            _lockdown_refuse(f"landlock_add_rule {path}", err)

    for path in allowed:
        rule(path, _EXEC_RIGHT)
    for path in ["/dev/null", *writable]:
        rule(path, _WRITE_RIGHTS)
    if libc.syscall(446, fd, 0) != 0:
        _lockdown_refuse("landlock_restrict_self", ctypes.get_errno())
    os.close(fd)


def iso_allowlist(bindir: str, flavor: str, isolationtester: str,
                  client_bindir: str | None = None) -> list[str]:
    """M2: isolationtester's exec domain: the steps allowlist plus the binary itself."""
    return exec_allowlist(bindir, flavor, client_bindir) + \
        [p for p in (isolationtester,) if os.path.exists(p)]


def iso_timeout_env(pg_major: int, timeout_s: float) -> dict:
    """Step-timeout environment for isolationtester: specparse.timeout_env, restated here
    because this file imports no package module (tests assert both agree). REL_14/15 read
    PGISOLATIONTIMEOUT as the max step wait; 16+ read PG_TEST_TIMEOUT_DEFAULT and wait twice
    that, so it gets ceil(timeout_s / 2)."""
    import math
    if type(pg_major) is not int or pg_major < 14:
        raise SpecError(f"isolation needs PostgreSQL 14 or later, got {pg_major!r}")
    if not (isinstance(timeout_s, (int, float)) and timeout_s > 0):
        raise SpecError("timeout_s must be > 0")
    if pg_major <= 15:
        return {"PGISOLATIONTIMEOUT": str(max(1, math.ceil(timeout_s)))}
    return {"PG_TEST_TIMEOUT_DEFAULT": str(max(1, math.ceil(timeout_s / 2)))}


def server_major(version: str) -> int | None:
    """The major version of a SHOW server_version line ("19devel", "16.4 (Debian ...)")."""
    m = re.match(r"\s*(\d+)", version or "")
    return int(m.group(1)) if m else None


ISO_OUTPUT_CAP = 8 << 20       # bytes of isolationtester output kept (the rest is cut, recorded)
ISO_DEADLINE_SLACK_S = 15.0    # the own-clock deadline is 2 * timeout_s plus this


class LockdownRefused(Exception):
    """Round 10 (R9-V1): a locked-down child exited with LOCKDOWN_REFUSED_RC, so the program
    never ran. Raised where the child's result is consumed (psql sessions, the pg_hba proof,
    the postmaster); Runner.run turns it into infra_error at once. A refused psql is never an
    empty session (setup item done) nor a refused connection (pg_hba lockdown proven)."""

    def __init__(self, what: str, rc: int, output: str):
        super().__init__(child_failure(what, rc, output))


def child_failure(what: str, rc: int, output: str) -> str:
    """Failure detail of a locked-down child: never empty. It names the return code, says
    when exec_lockdown refused (rc 96), and keeps the output tail."""
    head = f"{what} failed (rc {rc}"
    if rc == LOCKDOWN_REFUSED_RC:
        head += ", exec_lockdown refused: the program never ran"
    tail = (output or "")[-2000:]
    return head + ")" + (": " + tail if tail.strip() else ": no output")


def initdb_allowlist(bindir: str) -> list[str]:
    """X13: initdb starts postgres (bootstrap, then single-user mode) through popen, so its
    domain also holds the shell; nothing in it comes from the report (claim settings are
    appended to postgresql.conf afterwards)."""
    paths = [os.path.join(bindir, n) for n in ("initdb", "postgres")]
    paths += [os.path.realpath("/bin/sh"), ldso()]
    return [p for p in paths if os.path.exists(p)]


CLIENT_BINS = frozenset({"psql", "pg_isready"})

# Round r29e W6 (design-e2 6.6): one suite of a patched item, run on one side (base or patched)
# in its own cluster. The runner never judges: outputs go to suite/<t>.out for the host.
SUITE_DBS = ("regression", "isolation_regression", "contrib_regression")
SUITE_ENGINES = ("regress", "isolation")
SUITE_TIMEOUT_S = 1800.0
_SUITE_TEST_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$")
_CONF_LINE_RE = re.compile(r"^[a-z_][a-z0-9_.]{0,62}\s*=\s*"
                           r"('[^'\n]{0,200}'|[A-Za-z0-9_.+-]{1,64})$")


def suite_db(spec: dict) -> str:
    db = str(((spec.get("suite") or {}).get("db")) or "")
    if db not in SUITE_DBS:
        raise SpecError(f"suite db {db[:40]!r} is not one of {SUITE_DBS}")
    return db


def suite_temp_config(spec: dict) -> list[str]:
    """The suite's temp-config lines (from the BASE Makefile's REGRESS_OPTS, read by the host
    from git at the base): comments and blanks dropped, every other line `name = value`."""
    out = []
    for ln in str((spec.get("suite") or {}).get("temp_config") or "").split("\n"):
        ln = ln.split("#", 1)[0].strip()
        if not ln:
            continue
        if not _CONF_LINE_RE.match(ln):
            raise SpecError(f"suite temp-config line refused: {ln[:80]!r}")
        out.append(ln)
    return out


def isready_allowlist(bindir: str) -> list[str]:
    return [p for p in (os.path.join(bindir, "pg_isready"), ldso()) if os.path.exists(p)]


def install_libdir(bindir: str) -> str:
    """<prefix>/lib of the install that bindir belongs to."""
    return os.path.join(os.path.dirname(os.path.normpath(bindir)), "lib")


class Runner:
    def __init__(self, spec: dict, run_dir: str):
        self.s, self.dir = spec, run_dir
        self.bindir = spec["bindir"]
        # round r29e W5 (design-e2 2.6, 6.5): psql, pg_isready and isolationtester come from
        # client_bindir (the trusted base install under a patched server), else from bindir
        self.client_bindir = spec.get("client_bindir") or self.bindir
        self.data = os.path.join(run_dir, "data")
        # The logging collector writes log/server.log and log/server.csv; the postmaster's own
        # stdout (messages before the collector starts) goes to postmaster.out.
        self.logdir = os.path.join(run_dir, LOG_DIR)
        os.makedirs(self.logdir, exist_ok=True)
        self.log = os.path.join(self.logdir, LOG_FILE)
        self.csv = os.path.join(self.logdir, CSV_FILE)
        self.pm_out = os.path.join(run_dir, "postmaster.out")
        self.nonce = spec["nonce"]
        # Anchor token: generated here, never in run.json; it reaches the server only as the
        # text of the anchor statements (logged, never shown to report SQL).
        self.token = secrets.token_hex(8)
        self.trusted_regress = bool(spec.get("trusted_regress"))
        self.mode = spec.get("mode", "default")
        self.db = "regression" if self.mode == "regress" else "postgres"
        self.timeout = float(spec.get("timeout_s") or 60)
        self.kind = spec.get("kind") or "sql"
        self.pm: subprocess.Popen | None = None
        self.res: dict = {"status": "ok", "detail": "", "setup_errors": [], "steps": [],
                          "variants": {}, "plan_guard": {"ran": False, "reason": "not requested"},
                          "corruption": {"ran": False, "findings": [],
                                         "reason": "not requested"},
                          "log_offsets": [0, 0], "server_version": "",
                          "postmaster_exit": None, "postmaster_exit_phase": "",
                          "phases": {}, "pm_pid": None, "postmaster_exited_in_steps": False,
                          "csvlog": f"{LOG_DIR}/{CSV_FILE}", "csv_offsets": [0, 0],
                          "anchor_token": "", "report_backend_pids": [],
                          "report_backend_users": {}, "superuser": False,
                          "superuser_effective": False, "trusted_regress": False,
                          "harness_schema": HARNESS_SCHEMA, "settings_absent": [],
                          "nondeterministic": {}, "reporter_objects": None,
                          "hba_lockdown": False}
        self.server_env = {"TZ": "UTC", **(spec.get("env") or {})}
        if self.client_bindir != self.bindir:      # the server's own libraries, not the client's
            self.server_env["LD_LIBRARY_PATH"] = install_libdir(self.bindir)
        self.log_ino = 0
        self.csv_ino = 0
        self.log_marks: dict = {}      # round 16b: {file: {"size", "sha256"}} (log_mark)
        self.exec_allowed = exec_allowlist(self.bindir, spec.get("flavor", "cassert"),
                                           self.client_bindir)
        self.sock = os.path.join(run_dir, "sock")
        os.makedirs(self.sock, exist_ok=True)
        # PG_ABS_BUILDDIR: regress tests write results/ there (COPY ... TO :'outfile'); it is
        # the only place outside data/ and sock/ the server may write, apart from the runner's.
        self.builddir = os.path.join(run_dir, "build")
        os.makedirs(os.path.join(self.builddir, "results"), exist_ok=True)
        # Report SQL runs as an unprivileged role unless the claim declares it needs a
        # superuser (then self-made evidence such as data-file corruption is downgraded).
        # Regress mode replays PostgreSQL's own tests, which run as superuser.
        self.superuser = bool(spec.get("superuser")) or self.mode == "regress"
        self.step_user = "postgres" if self.superuser else REPORT_ROLE
        if self.mode != "regress":
            self.db = "pcg"
        elif self.kind == "isolation":
            self.db = "isolation_regression"      # pg_isolation_regress's database name
        elif self.kind == "suite":                # round r29e W6: the suite's pg_regress dbname
            self.db = suite_db(spec)
        self.res["kind"] = self.kind
        self.res["superuser"] = self.superuser
        self.res["superuser_effective"] = self.superuser
        self.res["trusted_regress"] = self.trusted_regress

    # -- helpers
    def bin(self, name: str) -> str:
        if name in CLIENT_BINS:
            return os.path.join(self.client_bindir, name)
        return os.path.join(self.bindir, name)

    def client_env(self) -> dict:
        env = {k: v for k, v in os.environ.items()
               if k in ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL")}
        env.update(PGHOST=self.sock, PGPORT=str(PORT), PGUSER="postgres", PGDATABASE=self.db,
                   LC_MESSAGES="C", TZ="UTC")
        # The install was relocated (make install prefix=<inst>) from a constant build prefix
        # that its RUNPATH still names: without this the dynamic linker falls back to the
        # system libpq, another version (psql: "undefined symbol: PQservice").
        env["LD_LIBRARY_PATH"] = install_libdir(self.client_bindir)
        env.pop("LANGUAGE", None)
        if self.mode == "regress":
            rdir = self.s.get("regress_dir") or ""
            # round r18: the PGTZ of this build's own pg_regress (run.regress_pgtz); the
            # constant only for a run without regress assets, recorded in res["pgtz"]
            env.update(PGAPPNAME="pg_regress", PGTZ=self.s.get("pgtz") or "America/Los_Angeles",
                       PGDATESTYLE="Postgres, MDY", PGOPTIONS="-c intervalstyle=postgres_verbose",
                       PG_ABS_SRCDIR=rdir, PG_ABS_BUILDDIR=self.builddir,
                       PG_LIBDIR=self.s.get("regress_libdir") or rdir,
                       PG_DLSUFFIX=".so")
        return env

    def phase(self, name: str, t0: float) -> None:
        self.res["phases"][name] = round(time.monotonic() - t0, 3)

    def psql(self, args: list[str], script: str, tag: str, timeout: float,
             user: str = "postgres", pgoptions: str | None = None) -> tuple[str, int, bool]:
        """Run psql on a script; return (output, rc, timed_out). stdout+stderr together.

        Script and output travel through pipes, never through files in the run directory: the
        script carries the marker nonce, and a superuser step could read any file there."""
        env = {**self.client_env(), "PGUSER": user}
        if pgoptions is not None:
            env["PGOPTIONS"] = pgoptions
        p = subprocess.Popen([self.bin("psql"), *args], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env,
                             preexec_fn=lambda: exec_lockdown(self.exec_allowed))
        try:
            out, _ = p.communicate(script.encode("utf-8"), timeout=timeout)
            rc, timed_out = p.returncode, False
        except subprocess.TimeoutExpired:
            p.kill()
            out, _ = p.communicate()
            rc, timed_out = p.returncode, True
        out = out or b""
        # Kept as an artefact only now that the session is over; the server cannot write here.
        with open(os.path.join(self.dir, f"{tag}.out"), "wb") as f:
            f.write(out)
        if rc == LOCKDOWN_REFUSED_RC and not timed_out:       # psql itself exits 0-3 only
            raise LockdownRefused(f"psql ({tag})", rc, out.decode("utf-8", "replace"))
        self._last_raw = out
        return out.decode("utf-8", "replace"), rc, timed_out

    def judged(self, tag: str, data: bytes | None = None) -> None:
        """X16: append bytes the oracles judge to steps.out, which run.py hashes into
        raw_sha256 (the steps session output is its head; each later judged session output,
        and the csvlog slice the corruption phase reads, follow after a NUL and a tag line)."""
        data = self._last_raw if data is None else data
        with open(os.path.join(self.dir, "steps.out"), "ab") as f:
            f.write(b"\0@@pcg-judged " + tag.encode() + b"\n" + (data or b""))

    def read_raw(self, path: str, a: int, b: int) -> bytes:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            return b""
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return b""
            f.seek(a)
            return f.read(max(0, b - a))

    def pm_alive(self) -> bool:
        return self.pm is not None and self.pm.poll() is None

    def note_pm_exit(self, phase: str) -> None:
        if (self.pm is not None and self.pm.poll() is not None
                and not self.res["postmaster_exit_phase"]):
            self.res["postmaster_exit"] = self.pm.returncode
            self.res["postmaster_exit_phase"] = phase

    @staticmethod
    def _size(path: str, ino: int) -> int:
        try:
            st = os.lstat(path)
        except OSError:
            return 0
        if not stat.S_ISREG(st.st_mode) or (ino and st.st_ino != ino):
            return 0
        return st.st_size

    def log_size(self) -> int:
        """Size of the server log; 0 if it is missing or no longer the file the server got."""
        return self._size(self.log, self.log_ino)

    def csv_size(self) -> int:
        return self._size(self.csv, self.csv_ino)

    @staticmethod
    def _intact(path: str, ino: int) -> bool:
        try:
            st = os.lstat(path)
        except OSError:
            return False
        return stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_ino == ino

    def log_mark(self, where: str) -> bool:
        """Round 16b (hardening-e1.md 20.1, verify-r16 kit K2): the server's two log files are
        append-only from the report's view. A superuser step can open log/server.csv with
        O_TRUNC (lo_export, COPY TO) and the inode stays the same, so log_intact() does not see
        it, and the steps window then reads empty. Each mark records per file its size and the
        sha256 of [0, size); the next mark needs the same inode, a size not smaller and the same
        hash of that prefix. Anything else fails the run as log_tampered (run.LOG_TAMPERED,
        INCONCLUSIVE(log tampered)). Marks: server start, setup start, steps start, steps end,
        run end (after the server stopped).
        Round 16c (verify-r16b trust F1): the check holds at mark granularity only. A mark can
        compare a file only with what an earlier mark saw, so bytes appended after the last
        mark and rewritten before the next one (a superuser step that truncates the file and
        writes back the earlier prefix plus other text, inside one window) are not seen. Only a
        superuser step can write log/ (the server's own domain); its verdict is held at the
        trust boundary (oracles.SUPERUSER_UNTRUSTED) whatever log_mark says."""
        ok = True
        self.res.setdefault("log_marks", []).append(where)
        for name, path, ino in ((LOG_FILE, self.log, self.log_ino),
                                (CSV_FILE, self.csv, self.csv_ino)):
            if not ino:
                continue
            prev = self.log_marks.get(name)
            cur, problem = log_fact(path, ino, prev["size"] if prev else 0)
            if not problem and prev is not None and cur["prefix_sha256"] != prev["sha256"]:
                problem = f"its first {prev['size']} bytes changed"
            if problem:
                ok = False
                what = f"{where}: {LOG_DIR}/{name}: {problem}"
                self.res.setdefault("log_tampered", []).append(what[:300])
                self.fail("log_tampered", ("log tampered: " + what)[:500])
                continue
            self.log_marks[name] = {"size": cur["size"], "sha256": cur["sha256"]}
        return ok

    def log_intact(self) -> bool:
        return self._intact(self.log, self.log_ino) and self._intact(self.csv, self.csv_ino)

    def log_sentinel(self, label: str, lost: bool = False) -> bool:
        """Round 16c: end the setup or steps window with a sentinel record in both log files
        (LOG_END_WAIT_S above). False, with log_incomplete recorded, when it does not arrive
        or the collector reported a write failure. It records only: run._parse makes the run
        INCONCLUSIVE(log incomplete) after the cap rule (a full work tmpfs stays resource)."""
        facts = self.res.setdefault("log_sentinels", {})
        problem = ""
        if lost:
            # round 16d (hardening-e1.md 21.7, verify-r16c verdict N1): a lost connection is
            # skipped only when the postmaster is gone. A crashing postmaster exits on its own
            # (restart_after_crash = off): wait for it first; one still alive after that (a step
            # that ended its own session) gets the sentinel from a new session.
            self.wait_pm_after_lost()
        if not self.pm_alive():
            facts[label] = "skipped: postmaster gone"
        else:
            text = sentinel_text(secrets.token_hex(8), label)
            needle = ("statement: " + text).encode()
            a, ca = self.log_size(), self.csv_size()
            try:
                _out, rc, to = self.psql(["-X", "-q", "-A", "-t", "-d", self.db], text + "\n",
                                         f"end-{label}", 30, user=self.step_user)
            except OSError as e:                # psql could not start: nothing was sent
                _out, rc, to = f"psql: {e}", None, False
            # psql exits 0 once the script ran (a statement error included); anything else
            # means the session never got the statement, so there is nothing to wait for
            deadline = time.monotonic() + (LOG_END_WAIT_S if rc == 0 and not to else 0)
            while True:
                seen = (needle in self.read_raw(self.log, a, self.log_size()),
                        needle in self.read_raw(self.csv, ca, self.csv_size()))
                if all(seen) or time.monotonic() > deadline:
                    break
                time.sleep(0.05)
            facts[label] = "seen" if all(seen) else "missing"
            failed = rc != 0 or to
            if not all(seen) and not lost and failed:
                # round r27b: the sentinel's own session failed although no step saw a lost
                # connection: a crash the step side did not see (isolationtester returns while
                # the crashing postmaster still runs: night A 20261121T002250Z, isolation pilot
                # at F^, TRAP in nodeModifyTable.c, "psql rc 2"). Wait for it as after a lost
                # connection; one still alive afterwards keeps the 16c rule (log_incomplete).
                self.wait_pm_after_lost()
            if not all(seen) and (lost or failed) and not self.pm_alive():
                facts[label] = "skipped: postmaster gone"   # it exited meanwhile (a crash)
            elif not all(seen):
                where = " and ".join(n for n, s in ((f"{LOG_DIR}/{LOG_FILE}", seen[0]),
                                                    (f"{LOG_DIR}/{CSV_FILE}", seen[1])) if not s)
                problem = (f"{label} end sentinel not in {where} after {LOG_END_WAIT_S:.0f} s "
                           f"(psql rc {rc}{', timed out' if to else ''})")
        pm_out = self.read_raw(self.pm_out, 0, self._size(self.pm_out, 0))
        if not problem and SYSLOGGER_WRITE_FAILED in pm_out:
            problem = "the logging collector could not write to its log file (postmaster.out)"
        if problem:
            self.res.setdefault("log_incomplete", []).append(problem[:300])
            return False
        return True

    def wait_pm_after_lost(self) -> None:
        """After a lost connection: give the postmaster up to 10 s to exit (a crash with
        restart_after_crash = off), once per run (log_sentinel, then settle_log)."""
        if self.pm is not None and not getattr(self, "_pm_lost_waited", False):
            self._pm_lost_waited = True
            try:
                self.pm.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass

    def settle_log(self, lost: bool) -> None:
        """Wait for the server log to stop growing (after a crash: for the postmaster to exit)."""
        if lost:
            self.wait_pm_after_lost()
        last, stable_since, t0 = -1, time.monotonic(), time.monotonic()
        while time.monotonic() - t0 < 3:
            n = (self.log_size(), self.csv_size())
            if n != last:
                last, stable_since = n, time.monotonic()
            elif time.monotonic() - stable_since > 0.3:
                break
            time.sleep(0.05)

    # -- 1-3: cluster
    def initdb(self) -> bool:
        conf_lines = validate_settings(self.s.get("settings") or {})
        why = text_refusal(self.s)
        if why:
            raise SpecError(why)
        # X13: initdb in its own nested domain (see initdb_allowlist); it may write only the
        # data directory, created here (empty, 0700) so the domain can name it.
        os.makedirs(self.data, mode=0o700, exist_ok=True)
        allowed = initdb_allowlist(self.bindir)
        p = subprocess.run([self.bin("initdb"), "-D", self.data, "-A", "trust", "-U", "postgres",
                            "-E", "UTF8", "--locale=C", "--no-sync"], capture_output=True,
                           text=True, env={**self.client_env(), **self.server_env}, timeout=300,
                           preexec_fn=lambda: exec_lockdown(allowed, [self.data]))
        if p.returncode:
            self.fail("infra_error", child_failure("initdb", p.returncode, p.stdout + p.stderr))
            return False
        base = [f"listen_addresses = ''", f"unix_socket_directories = '{self.sock}'",
                f"port = {PORT}", "dynamic_shared_memory_type = mmap", "fsync = off",
                *(REGRESS_CONF if self.mode == "regress" else ["autovacuum = off"]),
                "restart_after_crash = off", "log_line_prefix = '%m [%p] '",
                "max_connections = 40",
                f"temp_file_limit = '{temp_file_limit_kb(self.s.get('disk_bytes'))}kB'",
                "log_min_error_statement = panic",
                # P2 evidence channel (all reserved): csvlog with C-level locations.
                "logging_collector = on", f"log_directory = '{self.logdir}'",
                f"log_filename = '{LOG_FILE}'", "log_destination = 'stderr,csvlog'",
                "log_rotation_age = 0", "log_rotation_size = 0", "log_file_mode = 0600",
                "log_error_verbosity = verbose", "log_connections = on", "lc_messages = 'C'"]
        with open(os.path.join(self.data, "postgresql.conf"), "a") as f:
            f.write("\n# pg_claim_gate harness\n" + "\n".join(base) + "\n")
            if conf_lines:
                f.write("# claim settings\n" + "\n".join(conf_lines) + "\n")
            tc = suite_temp_config(self.s) if self.kind == "suite" else []
            if tc:       # the BASE Makefile's --temp-config, checked line by line (W6)
                f.write("# suite temp-config\n" + "\n".join(tc) + "\n")
        return True

    def start(self) -> bool:
        logf = open(self.pm_out, "ab")
        env = {**self.client_env(), **self.server_env}
        self.pm = subprocess.Popen([self.bin("postgres"), "-D", self.data], stdout=logf,
                                   stderr=subprocess.STDOUT, env=env,
                                   preexec_fn=lambda: exec_lockdown(self.exec_allowed,
                                                                    [self.data, self.sock,
                                                                     self.builddir,
                                                                     self.logdir]))
        logf.close()
        self.res["pm_pid"] = self.pm.pid
        t0 = time.monotonic()
        while time.monotonic() - t0 < 60:
            if self.pm.poll() is not None:
                if self.pm.returncode == LOCKDOWN_REFUSED_RC:   # the server never ran
                    self.fail("infra_error", child_failure(
                        "postgres", self.pm.returncode,
                        (self.read_file(self.pm_out) + self.read_log(0, None))[-2000:]))
                    return False
                break
            r = subprocess.run([self.bin("pg_isready"), "-q", "-h", self.sock, "-p", str(PORT)],
                               env=self.client_env(), stderr=subprocess.PIPE,
                               preexec_fn=lambda: exec_lockdown(
                                   isready_allowlist(self.client_bindir)))
            if r.returncode == 0:
                return self.adopt_logs()
            if r.returncode == LOCKDOWN_REFUSED_RC:     # pg_isready itself exits 0-3 only
                self.fail("infra_error", child_failure(
                    "pg_isready", r.returncode, (r.stderr or b"").decode("utf-8", "replace")))
                return False
            time.sleep(0.1)
        tail = (self.read_file(self.pm_out) + self.read_log(0, None))[-2000:]
        status = "setup_error" if self.s.get("settings") else "infra_error"
        self.fail(status, "server did not start: " + tail)
        return False

    def adopt_logs(self) -> bool:
        """Record the inodes of the collector's files (created before the collector forks)."""
        t0 = time.monotonic()
        while time.monotonic() - t0 < 10:
            try:
                a, b = os.lstat(self.log), os.lstat(self.csv)
            except OSError:
                time.sleep(0.05)
                continue
            if stat.S_ISREG(a.st_mode) and stat.S_ISREG(b.st_mode):
                self.log_ino, self.csv_ino = a.st_ino, b.st_ino
                self.log_mark("server start")
                return True
            break
        self.fail("infra_error", "the logging collector did not create log/server.log and "
                                 "log/server.csv")
        return False

    def read_file(self, path: str, a: int = 0, b: int | None = None) -> str:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            return ""
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return ""
            f.seek(a)
            data = f.read() if b is None else f.read(max(0, b - a))
        return data.decode("utf-8", "replace")

    def csv_records(self, a: int, b: int) -> list[dict]:
        """The records of the csvlog window [a, b). Round 16 (NEW-R15-C1): a window that does
        not parse to its end fails the run as log_unreadable (P4) and gives the records read
        up to the problem (the facts drawn from them are then never decided on)."""
        recs, problem = csvlog_scan(self.read_file(self.csv, a, b),
                                    ncols=csv_field_count(self.res.get("server_version")))
        if problem:
            self.res.setdefault("csvlog_problems", []).append(f"[{a}, {b}): {problem}")
            self.fail("log_unreadable", f"log unreadable: {problem}"[:500])
        return recs

    def read_log(self, a: int, b: int | None) -> str:
        try:
            fd = os.open(self.log, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            return ""
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return ""
            f.seek(a)
            data = f.read() if b is None else f.read(max(0, b - a))
        return data.decode("utf-8", "replace")

    def admin(self, sql: str, tag: str, db: str = "postgres",
              pinned: bool = True) -> tuple[str, int]:
        """A harness session as postgres. pinned (the default) fixes search_path to pg_catalog
        by PGOPTIONS and by a leading SET, so no object the report made is ever resolved."""
        if pinned:
            sql = PINNED_SET + sql
        out, rc, _ = self.psql(["-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-v",
                                "VERBOSITY=verbose", "-d", db], sql, tag, 120,
                               pgoptions=PINNED_PGOPTIONS if pinned else None)
        return out, rc

    def create_db(self) -> bool:
        """The database, roles and harness schema; then the pg_db_role_setting snapshot (X04):
        every harness session that runs after report SQL first checks the table still equals
        it, so no ALTER DATABASE/ROLE ... SET made by the report reaches a harness session."""
        if not self._create_db():
            return False
        out, rc = self.admin(DRS_SQL, "drs")
        line = out.strip()
        if rc or not _DRS_RE.fullmatch(line):
            self.fail("infra_error", "pg_db_role_setting snapshot: " + out[-300:])
            return False
        self.drs0 = line
        self.res["db_role_settings"] = line
        return True

    def syscat(self, tag: str) -> tuple[str | None, str]:
        """(digest line, problem) of SYSCAT_SQL in the report's database (round 16)."""
        out, rc = self.admin("BEGIN;\n" + SYSCAT_SQL + "\nCOMMIT;", tag, self.db)
        line = next((ln.strip() for ln in text_lines(out)
                     if _SYSCAT_RE.fullmatch(ln.strip())), None)
        if rc or line is None:
            return None, f"rc {rc}: {out.strip()[-300:]}"
        return line, ""

    def syscat_before(self) -> bool:
        """Round 16 (NEW-R15-N1): the system-row digest before any report SQL (default mode)."""
        if self.mode == "regress":
            self.res["syscat"] = {"measured": False, "detail": "regress mode: not taken"}
            return True
        line, problem = self.syscat("syscat-before")
        if line is None:
            self.fail("infra_error", "system catalog digest before the report: " + problem)
            return False
        self.res["syscat"] = {"measured": False, "before": line, "detail": "steps not reached"}
        return True

    def syscat_after(self) -> None:
        """Round 16: the digest again after the steps. Changed, or not readable while the
        server is up: changed (run.CATALOG_CHANGED). Server gone (a crash with
        restart_after_crash off): not measured, recorded as such."""
        rec = self.res.get("syscat") or {}
        if "before" not in rec:
            return
        if not self.pm_alive():
            rec.update(measured=False, detail="server not running after the steps")
            return
        line, problem = self.syscat("syscat-after")
        rec.update(measured=True, after=line, changed=line != rec["before"],
                   detail=("digest differs" if line else "digest not readable: " + problem)
                   if line != rec["before"] else "")

    def drs_changed(self, line: str | None) -> bool:
        return line is None or line != getattr(self, "drs0", None)

    def _create_db(self) -> bool:
        out, rc = self.admin("SHOW server_version;", "version")
        self.res["server_version"] = text_lines(out.strip())[0] if rc == 0 and out.strip() else ""
        if self.mode == "regress":
            sql = f'CREATE DATABASE "{self.db}" TEMPLATE=template0;\n' + "".join(
                f"ALTER DATABASE \"{self.db}\" SET {k} TO '{v}';\n"
                for k, v in REGRESS_DB_SETTINGS)
            out, rc = self.admin(sql, "createdb")
            if rc:
                self.fail("infra_error", f"create database {self.db} failed: " + out[-2000:])
                return False
        if self.mode != "regress":
            # postgres owns the database (so ALTER DATABASE pcg SET ... is not the report's to
            # make); the reporter may create schemas and owns public.
            sql = (f'CREATE ROLE "{REPORT_ROLE}" LOGIN;\n'
                   f'CREATE DATABASE "pcg" OWNER "postgres" TEMPLATE=template0;\n'
                   f'GRANT CREATE, CONNECT, TEMPORARY ON DATABASE "pcg" TO "{REPORT_ROLE}";\n')
            out, rc = self.admin(sql, "createdb")
            if rc:
                self.fail("infra_error", "create role/database failed: " + out[-2000:])
                return False
            out, rc = self.admin(f'ALTER SCHEMA public OWNER TO "{REPORT_ROLE}";', "schema",
                                 "pcg")
            if rc:
                self.fail("infra_error", "schema public: " + out[-2000:])
                return False
        # The steps role logs every statement it is sent: that is how the anchors reach the
        # csvlog. A superuser step could turn it off (then its errors stay uncorroborated).
        out, rc = self.admin(f'ALTER ROLE "{self.step_user}" SET log_statement = \'all\';',
                             "logstmt")
        if rc:
            self.fail("infra_error", "log_statement for the steps role: " + out[-2000:])
            return False
        if not self.harness_schema():
            return False
        exts = validate_extensions(self.s.get("extensions"))
        if exts and self.mode == "regress":
            # pg_regress creates nothing: a contrib test runs its own CREATE EXTENSION (a
            # second one would be an "already exists" block) and some modules are not
            # extensions at all (auto_explain is LOADed). Only check that each is installed.
            return self.modules_available(exts)
        # amcheck/pg_visibility asked by the claim already live in pcg_harness (see
        # harness_schema); the rest is created before any report SQL runs, so the unpinned
        # search_path of this session ("$user", public) resolves nothing the report made.
        exts = [e for e in exts if e not in self.harness_exts]
        if exts:
            sql = "".join(f'CREATE EXTENSION IF NOT EXISTS "{e}";\n' for e in exts)
            out, rc = self.admin(sql, "extensions", self.db, pinned=False)
            if rc:
                self.res["setup_errors"] += parse_errors(out) or [
                    {"severity": "ERROR", "sqlstate": "", "message": out[-500:]}]
                self.fail("setup_error", "extension not available: " + out.strip()[-500:])
                return False
        return True

    def harness_schema(self) -> bool:
        """Schema pcg_harness, owned by postgres, nothing granted to PUBLIC. amcheck and
        pg_visibility are created there before setup when the corruption phase runs or the
        claim asks for them (then the reporter gets USAGE on the schema, never CREATE)."""
        self.harness_exts: list[str] = []
        self.reporter_path = "$user,public"
        if self.kind == "suite":     # round r29e W6: the suite's database as pg_regress leaves it
            self.res["harness_extensions"] = {}
            return True
        sql = (f'CREATE SCHEMA "{HARNESS_SCHEMA}" AUTHORIZATION "postgres";\n'
               f'REVOKE ALL ON SCHEMA "{HARNESS_SCHEMA}" FROM PUBLIC;\n')
        out, rc = self.admin(sql, "harness-schema", self.db)
        if rc:
            self.fail("infra_error", "harness schema: " + out[-2000:])
            return False
        claimed = set(validate_extensions(self.s.get("extensions")))
        wanted = [e for e in HARNESS_EXTENSIONS
                  if self.s.get("corruption") or (e in claimed and self.mode != "regress")]
        self.res["harness_extensions"] = {}
        for e in wanted:
            out, rc = self.admin(f'CREATE EXTENSION "{e}" SCHEMA "{HARNESS_SCHEMA}";',
                                 "harness-ext", self.db)
            self.res["harness_extensions"][e] = "ok" if rc == 0 else out.strip()[-300:]
            if rc == 0:
                self.harness_exts.append(e)
        if claimed & set(HARNESS_EXTENSIONS) and self.mode != "regress":
            missing = sorted(claimed & set(HARNESS_EXTENSIONS) - set(self.harness_exts))
            if missing:
                self.fail("setup_error", "extension not available: " + ", ".join(missing))
                return False
            self.reporter_path = f"$user,public,{HARNESS_SCHEMA}"
            sql = (f'GRANT USAGE ON SCHEMA "{HARNESS_SCHEMA}" TO "{REPORT_ROLE}";\n'
                   f'ALTER ROLE "{REPORT_ROLE}" IN DATABASE "{self.db}" SET search_path = '
                   f'"$user", public, "{HARNESS_SCHEMA}";\n')
            out, rc = self.admin(sql, "harness-grant", self.db)
            if rc:
                self.fail("infra_error", "harness schema grant: " + out[-2000:])
                return False
        return True

    def probe_settings(self) -> None:
        """settings_absent: differential toggle GUCs this build does not have (core names only:
        a dotted name is a custom placeholder any build accepts)."""
        d = self.s.get("differential") or {}
        names = sorted({str(k).lower() for side in ("settings_a", "settings_b")
                        for k in (d.get(side) or {})})
        core = [n for n in names if _GUC_NAME.fullmatch(n) and "." not in n]
        if not core:
            return
        arr = ", ".join("'" + n + "'" for n in core)
        out, rc = self.admin(f"SELECT name FROM pg_catalog.pg_settings WHERE name = ANY "
                             f"(ARRAY[{arr}]);", "settings-probe", self.db)
        if rc:
            self.res["settings_probe_error"] = out.strip()[-300:]
            return
        have = {ln.strip() for ln in text_lines(out) if ln.strip()}
        self.res["settings_absent"] = [n for n in core if n not in have]

    def modules_available(self, mods: list) -> bool:
        """Each module is an available extension (a control file) or a loadable library."""
        names = ", ".join("'" + m + "'" for m in mods)
        out, rc = self.admin("SELECT name FROM pg_available_extensions WHERE name IN "
                             f"({names});", "extensions", self.db)
        have = set(out.split()) if not rc else set()
        for m in mods:
            if m in have:
                continue
            out2, rc2 = self.admin(f"LOAD '{m}';", "extensions", self.db)
            if rc2:
                self.res["setup_errors"] += parse_errors(out2) or [
                    {"severity": "ERROR", "sqlstate": "", "message": out2[-500:]}]
                self.fail("setup_error", f"module not available: {m}: " + out2.strip()[-500:])
                return False
        return True

    # -- 4: setup
    def prefix_replay(self) -> bool:
        """Round r18 (claim layout v3): replay every earlier group of the build's
        parallel_schedule as pg_regress runs it, before the claim's setup: one psql per test
        (regress_psql_args, stdin the install's sql/<t>.sql), a group's tests at once in batches
        of max_concurrent (pg_regress 'in groups of'), each batch waited for. Programs: psql
        only, under exec_lockdown. Each output is compared with expected/<t>.out and its
        _N alternatives as pg_regress compares them (prefix_output_matches): recorded, never
        judged. The prefix fails the run only when it cannot reach its end."""
        p = self.s.get("prefix")
        if not p:
            return True
        rd = self.s.get("regress_dir") or ""
        groups = p.get("groups") or []
        cap = int(p.get("max_concurrent") or 0) or None
        outdir = os.path.join(self.dir, "prefix")
        os.makedirs(outdir, exist_ok=True)
        rec = {"before": p.get("before"), "groups": len(groups), "tests": 0, "same": 0,
               "differ": [], "psql_rc": {}, "first_problem": "", "wall_s": None,
               "max_concurrent": cap}
        self.res["prefix"] = rec
        t0 = time.monotonic()
        self.log_mark("prefix start")
        if not self.replay_groups(groups, os.path.join(rd, "sql"), outdir, cap,
                                  t0 + PREFIX_TIMEOUT_S, rec, "schedule prefix"):
            return False
        for group in groups:
            for t in group:
                if prefix_output_matches(rd, t, os.path.join(outdir, t + ".out")):
                    rec["same"] += 1
                else:
                    rec["differ"].append(t)
                    rec["first_problem"] = rec["first_problem"] or f"{t}: differs from expected"
        rec["wall_s"] = round(time.monotonic() - t0, 3)
        return True

    def replay_groups(self, groups, sql_dir: str, outdir: str, cap, deadline: float, rec: dict,
                      what: str) -> bool:
        """Run groups of regress tests as pg_regress runs a schedule: one psql per test
        (regress_psql_args, stdin <sql_dir>/<t>.sql, stdout+stderr <outdir>/<t>.out), a group's
        tests at once in batches of cap, each batch waited for; psql only, under exec_lockdown
        with the results directory writable. rec gets psql_rc and tests. False (and the run
        failed) on the deadline or when the server is gone (rec server_gone_after_group).
        Shared by prefix_replay (round r18) and suite_run (round r29e W6)."""
        env = {**self.client_env(), "PGUSER": "postgres"}
        args = regress_psql_args(self.db)
        # pg_regress's psql may write outputdir/results (copy.sql: \o :abs_builddir/results/..);
        # this psql gets exactly that directory, the steps' psql still nothing
        results = os.path.join(self.builddir, "results")
        for gi, group in enumerate(groups):
            step = cap or len(group) or 1
            for b in range(0, len(group), step):
                procs = []
                try:
                    for t in group[b:b + step]:
                        fin = open(os.path.join(sql_dir, t + ".sql"), "rb")
                        fout = open(os.path.join(outdir, t + ".out"), "wb")
                        pr = subprocess.Popen([self.bin("psql"), *args], stdin=fin, stdout=fout,
                                              stderr=subprocess.STDOUT, env=env,
                                              preexec_fn=lambda: exec_lockdown(
                                                  self.exec_allowed, [results]))
                        procs.append((t, pr, fin, fout))
                    for t, pr, _fin, _fout in procs:
                        try:
                            rc = pr.wait(timeout=max(1.0, deadline - time.monotonic()))
                        except subprocess.TimeoutExpired:
                            for _t, q, _a, _b in procs:
                                q.kill()
                            rec["timed_out_at"] = t
                            self.fail("timeout", f"{what} reached its deadline "
                                                 f"(group {gi + 1}, test {t})")
                            return False
                        if rc == LOCKDOWN_REFUSED_RC:
                            raise LockdownRefused(f"psql ({what} {t})", rc, "")
                        rec["psql_rc"][t] = rc
                        rec["tests"] += 1
                finally:
                    for _t, q, fin, fout in procs:
                        if q.poll() is None:
                            q.kill()
                            q.wait()
                        fin.close()
                        fout.close()
                if not self.pm_alive():
                    self.note_pm_exit(what)
                    rec["server_gone_after_group"] = gi + 1
                    self.fail("setup_error", f"server gone during the {what} (group "
                                             f"{gi + 1}: {' '.join(group)[:200]})")
                    return False
        return True

    def suite_extensions(self) -> bool:
        """pg_regress --load-extension: CREATE EXTENSION in the suite's database before its
        tests (names from the base Makefile, checked by validate_extensions)."""
        su = self.s.get("suite") or {}
        for ext in validate_extensions(su.get("load_extensions")) or []:
            out, rc = self.admin(f'CREATE EXTENSION IF NOT EXISTS "{ext}";', "suite-ext",
                                 self.db)
            if rc:
                self.fail("setup_error", f"suite --load-extension {ext}: " + out[-500:])
                return False
        return True

    def suite_run(self) -> None:
        """Round r29e W6: the suite's tests, outputs in suite/<t>.out, never judged here.
        regress: replay_groups over the suite's groups (the base schedule as pg_regress runs
        it, or one test per group for a contrib REGRESS list), sql from the base assets.
        isolation: one isolationtester run per test, serial, spec text from the base assets
        on stdin, the base isolationtester (iso_binary checks it is the client install's)."""
        su = self.s.get("suite") or {}
        engine = su.get("engine")
        if engine not in SUITE_ENGINES:
            self.fail("setup_error", f"suite engine {str(engine)[:20]!r} is not run")
            return
        groups = [[str(t) for t in g] for g in (su.get("groups") or [])]
        for g in groups:
            for t in g:
                if not _SUITE_TEST_RE.match(t):
                    self.fail("setup_error", f"suite test name refused: {t[:60]!r}")
                    return
        assets = str(su.get("assets") or "")
        outdir = os.path.join(self.dir, "suite")
        os.makedirs(outdir, exist_ok=True)
        rec = {"engine": engine, "groups": len(groups), "tests": 0, "psql_rc": {},
               "iso_rc": {}, "wall_s": None, "max_concurrent": su.get("max_concurrent")}
        self.res["suite"] = rec
        t0 = time.monotonic()
        deadline = t0 + float(su.get("timeout_s") or SUITE_TIMEOUT_S)
        self.log_mark("suite start")
        if engine == "regress":
            cap = int(su.get("max_concurrent") or 0) or None
            self.replay_groups(groups, os.path.join(assets, "sql"), outdir, cap, deadline, rec,
                               "suite")
        else:
            self.suite_isolation(groups, assets, outdir, deadline, rec)
        rec["wall_s"] = round(time.monotonic() - t0, 3)

    def suite_isolation(self, groups, assets: str, outdir: str, deadline: float,
                        rec: dict) -> None:
        major = server_major(self.res.get("server_version", ""))
        try:
            binary = self.iso_binary()
            env = self.iso_env(major)
        except SpecError as e:
            self.fail("setup_error", str(e))
            return
        for gi, group in enumerate(groups):
            for t in group:
                left = deadline - time.monotonic()
                if left <= 1:
                    rec["timed_out_at"] = t
                    self.fail("timeout", f"suite reached its deadline (test {t})")
                    return
                with open(os.path.join(assets, "specs", t + ".spec"), "rb") as f:
                    text = f.read().decode("utf-8", "replace")
                env_t = dict(env, PGAPPNAME=f"isolation/{t}")
                raw, rc, own_to = self.iso_run(binary, env_t, text, min(left, 2 * self.timeout
                                                                         + ISO_DEADLINE_SLACK_S))
                if rc == LOCKDOWN_REFUSED_RC and not own_to:
                    raise LockdownRefused(f"isolationtester (suite {t})", rc,
                                          raw[-4000:].decode("utf-8", "replace"))
                with open(os.path.join(outdir, t + ".out"), "wb") as f:
                    f.write(raw[:ISO_OUTPUT_CAP])
                rec["iso_rc"][t] = None if own_to else rc
                rec["tests"] += 1
                if not self.pm_alive():
                    self.note_pm_exit("suite")
                    rec["server_gone_after_group"] = gi + 1
                    self.fail("setup_error", f"server gone during the suite (test {t})")
                    return

    def setup(self) -> bool:
        if self.mode == "regress":
            args = regress_psql_args(self.db)
        else:
            args = ["-X", "-v", "VERBOSITY=verbose", "-d", self.db]
        policy = self.s.get("setup_policy") or "fatal"
        # Round 11: where the setup window starts in both logs; it ends where the steps window
        # starts (the steps settle the log first). run.setup_cap_hit reads it.
        self.log_mark("setup start")
        self.res["setup_log_start"], self.res["setup_csv_start"] = (self.log_size(),
                                                                    self.csv_size())
        for k, text in enumerate(self.s.get("setup") or []):
            out, rc, to = self.psql(args, text.rstrip("\n") + "\n", f"setup-{k}", self.timeout,
                                    user=self.step_user)
            errs = parse_errors(out)
            for e in errs:
                e["item"] = k
            self.res["setup_errors"] += errs
            if to:
                self.fail("timeout", f"setup[{k}] reached {self.timeout}s")
                return False
            if not self.pm_alive() or rc == PSQL_LOST_RC:
                self.note_pm_exit("setup")
                self.fail("setup_error", f"server connection lost during setup[{k}]")
                return False
            if errs and policy == "fatal":
                e = errs[0]
                self.fail("setup_error", f"setup[{k}] failed: {e['severity']} {e['sqlstate']} "
                                         f"{e['message']}")
                return False
        return True

    # -- 4a: pg_hba lockdown (A1). While report SQL runs (setup, steps, differential) the
    # server accepts connections only for the steps role to the claim's database, so a psql
    # meta-command that reaches psql despite the guard (\\c - postgres, \\connect) cannot
    # open a superuser session. The postmaster rereads pg_hba.conf on SIGHUP, which the runner
    # (its parent) sends; the lockdown is proven by a refused postgres connection, never
    # assumed. Only for unprivileged runs: a superuser run already is superuser (P3).
    def _hba_path(self) -> str:
        return os.path.join(self.data, "pg_hba.conf")

    def _postgres_can_connect(self) -> bool:
        env = {**self.client_env(), "PGUSER": "postgres", "PGCONNECT_TIMEOUT": "5"}
        p = subprocess.run([self.bin("psql"), "-X", "-q", "-A", "-t", "-d", self.db, "-c",
                            "SELECT 1"], capture_output=True, env=env, timeout=30,
                           preexec_fn=lambda: exec_lockdown(self.exec_allowed))
        if p.returncode == LOCKDOWN_REFUSED_RC:        # never proof that the lockdown holds
            raise LockdownRefused("psql (pg_hba check)", p.returncode,
                                  (p.stdout + p.stderr).decode("utf-8", "replace"))
        return p.returncode == 0

    def _hba_reload(self, want_postgres: bool) -> bool:
        if not self.pm_alive():
            return False
        self.pm.send_signal(signal.SIGHUP)
        t0 = time.monotonic()
        while time.monotonic() - t0 < 15:
            if self._postgres_can_connect() == want_postgres:
                return True
            time.sleep(0.1)
        return False

    def hba_lockdown(self) -> bool:
        self.res["hba_lockdown"] = False
        if self.superuser:
            self.res["hba_lockdown_reason"] = "superuser run: not applicable"
            return True
        path = self._hba_path()
        with open(path) as f:
            self._hba_saved = f.read()
        with open(path, "w") as f:
            f.write("# pg_claim_gate: report SQL is running; only the steps role may connect\n"
                    f'local "{self.db}" "{self.step_user}" trust\n')
        if not self._hba_reload(want_postgres=False):
            self.fail("infra_error", "pg_hba lockdown not in effect: a postgres session could "
                                     "still connect while report SQL runs")
            return False
        self.res["hba_lockdown"] = True
        return True

    def hba_restore(self) -> None:
        saved = getattr(self, "_hba_saved", None)
        if saved is None:
            return
        with open(self._hba_path(), "w") as f:
            f.write(saved)
        self._hba_saved = None
        if self.pm_alive() and not self._hba_reload(want_postgres=True):
            self.res["hba_restore"] = "postgres sessions still refused after the steps"
            if self.s.get("corruption"):
                self.fail("infra_error", "pg_hba not restored after the steps")

    # -- 5-6: steps (+ differential in the same session)
    def marker(self, kind: str, label: str, end: bool) -> str:
        if end:
            return f"\\echo @@pcg-{self.nonce}-{kind}e {label} :SQLSTATE\n"
        return f"\\echo @@pcg-{self.nonce}-{kind}b {label}\n"

    def anchor(self, label: str) -> str:
        return anchor_text(self.token, label) + "\n"

    def steps_script(self) -> str:
        # Harness block first: the session's backend pid, by a qualified call, before any step.
        parts = [self.marker("h", "pid", False), "SELECT pg_catalog.pg_backend_pid();\n",
                 self.marker("h", "pid", True)]
        groups = anchor_groups(self.s["steps"])
        for i, text in enumerate(self.s["steps"]):
            body = text.rstrip("\n")
            if self.mode != "regress" and needs_terminator(body):
                body += "\n;"
            if groups[i] == i:
                parts.append(self.anchor(f"s{i}"))
            parts += [self.marker("s", str(i), False), body + "\n",
                      self.marker("s", str(i), True)]
        return "".join(parts)

    def float_setting(self) -> str:
        """SET LOCAL that normalises float8 text to oracle.float_digits significant digits."""
        n = (self.s.get("differential") or {}).get("float_digits")
        if not isinstance(n, int) or isinstance(n, bool) or not 1 <= n <= 15:
            return ""
        return f"SET LOCAL extra_float_digits = {n - 15};\n"

    def diff_pgoptions(self) -> str:
        """X06: a differential session starts with the reporter's own search_path pinned by the
        connection; everything else comes from postgresql.conf, the same for both sides."""
        return "-c search_path=" + getattr(self, "reporter_path", "$user,public")

    def differential_sessions(self) -> list[tuple[str, str]]:
        """X06: (side, script) per side, each run in a fresh session as the steps role, so no
        session state the steps left (GUCs, temp objects, an open transaction, psql variables)
        reaches a side. Each script opens with a harness block listing pg_db_role_setting (it
        must equal the snapshot, X04). Each side's value runs twice (a side that disagrees
        with itself is nondeterministic); a \\gdesc block gives the column types (float columns
        need a declared normalisation). SET LOCAL runs in its own block, so a refused setting
        is seen as such."""
        d = self.s.get("differential")
        if not d:
            return []
        norm = self.float_setting()
        queries = ([("q1", strip_query(d["q1"])), ("q2", strip_query(d["q2"]))]
                   if d["kind"] == "queries" else [("q", strip_query(d["q"]))])
        for _name, q in queries:
            why = query_refusal(q)
            if why:
                raise SpecError(why)

        def head() -> list[str]:
            return ["BEGIN;\n", self.marker("h", "drs", False), "SET LOCAL search_path = "
                    "pg_catalog;\n" + DRS_SQL + "\n", self.marker("h", "drs", True), "COMMIT;\n"]

        def describe(name: str, q: str) -> list[str]:
            return [self.anchor(f"d{name}"), self.marker("d", name, False), q + "\n\\gdesc\n",
                    self.marker("d", name, True)]

        sessions = []
        if d["kind"] == "queries":
            for name, q in queries:
                parts = head() + describe(name, q)
                for rep in ("", ".2"):
                    parts += ["BEGIN;\n", norm, self.anchor(f"v{name}{rep}"),
                              self.marker("v", name + rep, False), WRAP % q + "\n",
                              self.marker("v", name + rep, True), "COMMIT;\n"]
                sessions.append((name, "".join(parts)))
            return sessions
        q = queries[0][1]
        for name, sets in (("a", d["settings_a"]), ("b", d["settings_b"])):
            parts = head()
            if name == "a":
                parts += describe("q", q)
                parts += ["BEGIN;\n", self.anchor("oobjs"), self.marker("o", "objs", False),
                          OBJECTS_SQL + "\n", self.marker("o", "objs", True), "COMMIT;\n"]
            blocks = [("v", name, WRAP % q), ("v", name + ".2", WRAP % q),
                      # VERBOSE: the Output lines tell the oracle what each aggregate or
                      # dedup node returns (P5 plan rule)
                      ("p", name, f"EXPLAIN (COSTS OFF, VERBOSE)\n{q}\n;")]
            for kind, label, stmt in blocks:
                parts += ["BEGIN;\n", self.anchor(f"x{kind}{label}"),
                          self.marker("x", kind + label, False), set_local(sets) + "\n",
                          norm if kind == "v" else "", self.marker("x", kind + label, True),
                          self.anchor(f"{kind}{label}"), self.marker(kind, label, False),
                          stmt + "\n", self.marker(kind, label, True), "COMMIT;\n"]
            sessions.append((name, "".join(parts)))
        return sessions

    def session_args(self) -> list[str]:
        if self.mode == "regress":
            return regress_psql_args(self.db)
        return ["-X", "-A", "-t", "-v", "VERBOSITY=verbose", "-d", self.db]

    def run_differential(self) -> tuple[dict, bool]:
        """Run each side's fresh session (X06); ({(kind, label): block}, lost). A side whose
        session sees a pg_db_role_setting other than the snapshot (X04) contributes no block,
        so its variants are not run, with the reason in differential_refused."""
        blocks: dict = {}
        lost = False
        # the sides share one timeout_s budget (the sandbox's wall clock counts on it)
        deadline = time.monotonic() + self.timeout
        for side, script in self.differential_sessions():
            left = max(1.0, deadline - time.monotonic())
            out, rc, to = self.psql(self.session_args(), script, f"diff-{side}", left,
                                    user=self.step_user, pgoptions=self.diff_pgoptions())
            self.judged(f"diff-{side}")
            got = self.split_blocks(out)
            drs = got.pop(("h", "drs"), None)
            line = None
            if drs is not None and drs[1] and not parse_errors(drs[0]):
                line = next((ln.strip() for ln in text_lines(drs[0])
                             if _DRS_RE.fullmatch(ln.strip())), None)
            if self.drs_changed(line):
                self.res.setdefault("differential_refused", {})[side] = (
                    "pg_db_role_setting differs from the harness snapshot: the session "
                    "would inherit ALTER DATABASE/ROLE ... SET made by the report")
            else:
                blocks.update(got)
            if to:
                self.fail("timeout", f"differential side {side} reached {self.timeout}s")
                break
            if rc == PSQL_LOST_RC or not self.pm_alive():
                lost = True
                break
        return blocks, lost

    def run_steps(self) -> None:
        args = self.session_args()
        # The collector writes asynchronously: let earlier sessions' lines land first.
        self.log_sentinel("setup")              # round 16c: the setup window is complete
        self.settle_log(False)
        self.log_mark("steps start")
        a, ca = self.log_size(), self.csv_size()
        script = self.steps_script()
        out, rc, to = self.psql(args, script, "steps", self.timeout, user=self.step_user)
        # X07: from psql's exit status and waitpid only, never from the printed text
        lost = rc == PSQL_LOST_RC or not self.pm_alive()
        self.res["psql_rc"] = rc
        blocks = self.split_blocks(out)
        dblocks, dlost = {}, False
        if self.s.get("differential"):
            if to or not self.pm_alive():
                dlost = not self.pm_alive()
            else:
                dblocks, dlost = self.run_differential()
        # The steps window covers the differential sessions: they run report SQL too.
        self.log_sentinel("steps", lost or dlost)   # round 16c: the steps window is complete
        self.settle_log(lost or dlost)
        self.note_pm_exit("steps")
        self.res["postmaster_exited_in_steps"] = self.res["postmaster_exit_phase"] == "steps"
        self.res["log_offsets"] = [a, self.log_size()]
        self.res["csv_offsets"] = [ca, self.csv_size()]
        if not self.log_intact():
            self.fail("infra_error", "server.log was replaced or linked during the steps")
        self.log_mark("steps end")
        self.session_facts(blocks)
        steps = []
        for i, text in enumerate(self.s["steps"]):
            blk = blocks.get(("s", str(i)))
            if blk is None:
                steps.append({"index": i, "text": text, "output": "", "errors": [],
                              "lost_connection": False, "executed": False, "sqlstate": ""})
                continue
            body, closed, sqlstate = blk
            errs = parse_errors(body)
            if self.mode == "regress" and len(errs) == 1 and not errs[0]["sqlstate"]:
                errs[0]["sqlstate"] = sqlstate if sqlstate != "00000" else ""
            steps.append({"index": i, "text": text, "output": body, "errors": errs,
                          "lost_connection": not closed and lost, "executed": True,
                          "sqlstate": sqlstate})
        self.res["steps"] = steps
        if to:
            self.fail("timeout", f"steps reached {self.timeout}s")
        self.collect_differential(dblocks, dlost)

    # -- M2: isolation (design-e2 5.2). The runner records; it never splits or judges: the
    # output goes back byte for byte (steps.out head, its sha256 in result.json) and the host
    # cuts it into permutation blocks with specparse (run._parse).
    def iso_binary(self) -> str:
        """The isolationtester run.json names, accepted only as a regular file beneath this
        install's prefix (the binary is installed, never taken from the report)."""
        p = os.path.normpath(str(self.s.get("isolationtester") or ""))
        prefix = os.path.dirname(os.path.normpath(self.client_bindir))
        if not p.startswith(prefix + os.sep) or not os.path.isfile(p) or os.path.islink(p):
            raise SpecError("isolationtester is not a regular file of the client install")
        return p

    def iso_env(self, pg_major: int) -> dict:
        env = {**self.client_env(), "PGUSER": self.step_user}
        env.pop("PGDATABASE", None)            # the conninfo names the database
        if self.mode == "regress":
            test = re.sub(r"[^A-Za-z0-9_.-]", "_", str(self.s.get("iso_test") or "pcg"))[:60]
            env["PGAPPNAME"] = f"isolation/{test}"
        env.update(iso_timeout_env(pg_major, self.timeout))
        return env

    def iso_run(self, binary: str, env: dict, spec_text: str, deadline: float):
        """(raw output bytes, exit status or None, timed_out by the own clock). The spec goes
        in on stdin only; stdout and stderr share one pipe."""
        allowed = iso_allowlist(self.bindir, self.s.get("flavor", "cassert"), binary,
                                self.client_bindir)
        p = subprocess.Popen([binary, f"dbname={self.db}"], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env,
                             preexec_fn=lambda: exec_lockdown(allowed))
        try:
            out, _ = p.communicate(spec_text.encode("utf-8"), timeout=deadline)
            return out or b"", p.returncode, False
        except subprocess.TimeoutExpired:
            p.kill()
            out, _ = p.communicate()
            return out or b"", p.returncode, True

    def run_isolation(self) -> None:
        major = server_major(self.res.get("server_version", ""))
        try:
            binary = self.iso_binary()
            env = self.iso_env(major)
        except SpecError as e:
            self.fail("setup_error", str(e))
            return
        self.log_sentinel("setup")              # round 16c: the setup window is complete
        self.settle_log(False)
        self.log_mark("steps start")
        a, ca = self.log_size(), self.csv_size()
        deadline = 2 * self.timeout + ISO_DEADLINE_SLACK_S
        t0 = time.monotonic()
        raw, rc, own_to = self.iso_run(binary, env, self.s.get("spec") or "", deadline)
        elapsed = time.monotonic() - t0
        kept = raw[:ISO_OUTPUT_CAP]
        with open(os.path.join(self.dir, "steps.out"), "wb") as f:
            f.write(kept)
        self.res.update(iso_exit=rc, iso_elapsed_s=round(elapsed, 3), iso_bytes=len(raw),
                        iso_truncated=len(raw) > ISO_OUTPUT_CAP,
                        iso_sha256=hashlib.sha256(kept).hexdigest(),
                        iso_env={k: env[k] for k in ("PGISOLATIONTIMEOUT",
                                                     "PG_TEST_TIMEOUT_DEFAULT", "PGAPPNAME",
                                                     "PGUSER") if k in env},
                        iso_major=major)
        if rc == LOCKDOWN_REFUSED_RC and not own_to:
            # Round 11: exec_lockdown refused in the child (P4), so isolationtester never ran
            # (its own exits are 0 and 1). Not a report outcome: Runner.run makes it
            # infra_error, as for psql, the pg_hba proof and the postmaster (round 10).
            raise LockdownRefused("isolationtester", rc, raw[-4000:].decode("utf-8", "replace"))
        pm_dead = not self.pm_alive()
        self.log_sentinel("steps", pm_dead)     # round 16c: the steps window is complete
        # round r27b: the sentinel may have waited for a postmaster that was still crashing
        self.settle_log(pm_dead or not self.pm_alive())
        self.note_pm_exit("steps")
        self.res["postmaster_exited_in_steps"] = self.res["postmaster_exit_phase"] == "steps"
        self.res["log_offsets"] = [a, self.log_size()]
        self.res["csv_offsets"] = [ca, self.csv_size()]
        if not self.log_intact():
            self.fail("infra_error", "server.log was replaced or linked during the steps")
        self.log_mark("steps end")
        self.session_facts({})
        # Classified from the exit status, the own clock and the postmaster only; never from
        # the printed text (it carries server-controlled PQerrorMessage text).
        if own_to:
            self.fail("timeout", f"isolationtester passed the {deadline:.0f}s deadline")
        elif rc is None or rc < 0:
            self.fail("infra_error", f"isolationtester ended by signal {-(rc or 0)}")
        elif rc != 0 and not self.res["postmaster_exited_in_steps"]:
            if elapsed >= self.timeout:
                self.fail("timeout", f"isolationtester exited {rc} after {elapsed:.1f}s "
                                     f"(step wait {self.timeout:.0f}s; postmaster alive)")
            else:
                self.fail("setup_error", f"isolationtester exited {rc} after {elapsed:.1f}s "
                                         "(postmaster alive)")

    def split_blocks(self, out: str) -> dict:
        """{(kind, label): (body, closed, sqlstate)}; marker lines (and their echo) removed."""
        pre = f"@@pcg-{self.nonce}-"
        echo = f"\\echo {pre}"
        blocks: dict = {}
        cur, buf = None, []
        for line in out.split("\n"):
            if line.startswith(echo):
                continue
            k = line.find(pre)
            if k > 0:
                # A step whose output did not end in a newline (\echo -n): the marker, or in
                # regress mode the echo of the marker command, is glued to its last line.
                head = line[:k]
                if head.endswith(echo[:-len(pre)]):
                    head = head[:-len(echo[:-len(pre)])]
                    if cur is not None and head:
                        buf.append(head)
                    continue
                if cur is not None:
                    buf.append(head)
                line = line[k:]
            if line.startswith(pre):
                tag, _, rest = line[len(pre):].partition(" ")
                kind, edge = tag[:-1], tag[-1:]
                label, _, sqlstate = rest.partition(" ")
                if edge == "b":
                    cur, buf = (kind, label), []
                elif edge == "e" and cur == (kind, label):
                    blocks[cur] = ("\n".join(buf) + ("\n" if buf else ""), True, sqlstate.strip())
                    cur = None
                continue
            if cur is not None:
                buf.append(line)
        if cur is not None:                       # opened, never closed: connection lost
            body = "\n".join(buf)
            blocks[cur] = (body + ("\n" if body and not body.endswith("\n") else ""), False, "")
        return blocks

    def session_facts(self, blocks: dict) -> None:
        """report_backend_pids / superuser_effective from the harness pid block and the csvlog
        of the steps window (records the report cannot write: anchors and connections)."""
        blk = blocks.get(("h", "pid"))
        hpid = None
        if blk is not None and blk[1]:
            for ln in text_lines(blk[0]):
                m = _PID_RE.match(ln)
                if m:
                    hpid = int(m.group(1))
                    break
        self.res["harness_pid"] = hpid
        self.res["anchor_token"] = self.token
        ca, cb = self.res["csv_offsets"]
        facts = session_facts(self.csv_records(ca, cb), self.token, hpid)
        self.res["report_backend_pids"] = facts["pids"]
        self.res["report_backend_users"] = {str(k): v for k, v in facts["users"].items()}
        others = sorted({u for u in facts["users"].values() if u != self.step_user})
        if others:
            # A steps-window session ran as another role (e.g. \\c - postgres): what the
            # report ran is not what the claim declared.
            self.res["superuser_effective"] = True
            self.res["session_roles_unexpected"] = others

    @staticmethod
    def _value(blk, lost: bool) -> dict:
        if blk is None or not blk[1]:
            return {"ran": False, "value": None, "error": None,
                    "reason": "connection lost" if lost else "not run"}
        body = blk[0]
        errs = parse_errors(body)
        vals = [ln.strip() for ln in text_lines(body) if _VALUE_RE.match(ln.strip())]
        v = {"ran": True, "value": None, "error": None, "raw": body[-2000:]}
        if errs:
            v["error"] = "ERR:" + (errs[0]["sqlstate"] or blk[2] or "unknown")
        elif vals:
            v["value"] = vals[-1]
        else:
            v["ran"], v["reason"] = False, "no value line"
        return v

    @staticmethod
    def describe_types(blk) -> list[str] | None:
        """Column types from a \\gdesc block (-A -t 'name|type' rows, or aligned output)."""
        if blk is None or not blk[1] or parse_errors(blk[0]):
            return None
        types = []
        for ln in text_lines(blk[0]):
            if "|" not in ln or set(ln.strip()) <= set("-+"):
                continue
            col, _, typ = ln.rpartition("|")
            typ = typ.strip()
            if not typ or (col.strip() == "Column" and typ == "Type"):
                continue
            types.append(typ)
        return types

    def collect_differential(self, blocks: dict, lost: bool) -> None:
        d = self.s.get("differential")
        if not d:
            return
        names = ("q1", "q2") if d["kind"] == "queries" else ("a", "b")
        normalised = bool(self.float_setting())
        desc = {q: self.describe_types(blocks.get(("d", q)))
                for q in (("q1", "q2") if d["kind"] == "queries" else ("q",))}
        for name in names:
            v = self._value(blocks.get(("v", name)), lost)
            v2 = self._value(blocks.get(("v", name + ".2")), lost)
            types = desc.get(name if d["kind"] == "queries" else "q")
            v["types"] = types
            approx = types is None or any(_APPROX_TYPES.match(t) for t in types)
            only_float8 = types is not None and all(
                t.startswith(("double precision", "float8")) for t in types
                if _APPROX_TYPES.match(t))
            v["approx"] = bool(approx and not (normalised and only_float8))
            if types is None:
                v["approx_reason"] = "column types unknown (\\gdesc did not run)"
            v["value2"], v["error2"] = v2.get("value"), v2.get("error")
            v["nondeterministic"] = bool(v["ran"] and v2.get("ran") and (
                (v["value"], v["error"]) != (v2.get("value"), v2.get("error"))))
            if v["ran"] and not v2.get("ran"):
                v["nondeterministic"] = None          # second run missing: cannot say
            xb = blocks.get(("x", "v" + name))
            if d["kind"] != "queries":
                xerrs = parse_errors(xb[0]) if xb is not None and xb[1] else []
                v["set_error"] = (xerrs[0]["sqlstate"] or "unknown") if xerrs else None
                v["set_ran"] = bool(xb is not None and xb[1])
            refused = (self.res.get("differential_refused") or {}).get(name)
            if refused:                                   # X04: the side's session was refused
                v["ran"], v["reason"] = False, refused
            self.res["variants"][name] = v
            self.res["nondeterministic"][name] = v["nondeterministic"]
        self.res["reporter_objects"] = None
        ob = blocks.get(("o", "objs"))
        if d["kind"] != "queries" and ob is not None and ob[1] and not parse_errors(ob[0]):
            for ln in text_lines(ob[0]):
                m = _OBJS_RE.match(ln.strip())
                if m:
                    self.res["reporter_objects"] = {
                        k: int(v) for k, v in (x.split("=") for x in m.group(1).split(",") if x)}
        if d["kind"] == "queries":
            self.res["plan_guard"] = {"ran": False,
                                      "reason": "q1/q2 differential: plans are not compared"}
            return
        plans = {}
        for name in ("a", "b"):
            blk = blocks.get(("p", name))
            if blk is None or not blk[1] or parse_errors(blk[0]):
                plans[name] = None
            else:
                plans[name] = "\n".join(ln.rstrip() for ln in text_lines(blk[0].strip("\n")))
        if plans["a"] is None or plans["b"] is None:
            self.res["plan_guard"] = {"ran": False, "changed": None,
                                      "reason": "EXPLAIN did not run under both settings",
                                      "plan_a": plans["a"], "plan_b": plans["b"]}
        else:
            # the plan shape decides "changed": VERBOSE Output lines print constants in the
            # side's own output format (extra_float_digits), which is not a plan change
            def shape(p):
                return [ln for ln in text_lines(p) if not ln.strip().startswith("Output: ")]
            self.res["plan_guard"] = {"ran": True,
                                      "changed": shape(plans["a"]) != shape(plans["b"]),
                                      "plan_a": plans["a"], "plan_b": plans["b"]}

    # -- 7: corruption
    # P1: every statement of this phase runs as postgres with search_path pinned to
    # pg_catalog, calls only pcg_harness.* (postgres-owned, created before any report SQL) and
    # names relations by '<oid>'::regclass. X01: the listing carries no name at all, only the
    # oid, the relkind and two booleans; findings name a relation by its oid.
    _LIST_SQL = (
        "SELECT c.oid, c.relkind, "
        "(i.indexrelid IS NULL OR (i.indexprs IS NULL AND i.indpred IS NULL)), "
        "(i.indexrelid IS NULL OR (i.indisvalid AND i.indisready)) "
        "FROM pg_catalog.pg_class c "
        "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
        "LEFT JOIN pg_catalog.pg_index i ON i.indexrelid = c.oid "
        "LEFT JOIN pg_catalog.pg_am a ON a.oid = c.relam "
        "WHERE c.oid >= 16384 AND c.relpersistence <> 't' "
        "AND n.nspname NOT IN ('pg_catalog', 'information_schema', '" + HARNESS_SCHEMA + "') "
        "AND (c.relkind IN ('r', 'm', 't') OR (c.relkind = 'i' AND a.amname = 'btree')) "
        "ORDER BY c.oid;")
    # oid|relkind|plain|valid: an index left invalid (a failed CREATE INDEX CONCURRENTLY) or not
    # ready cannot be checked and is reported as not run, never skipped.
    _LIST_ROW = re.compile(r"^(\d{1,10})\|([rmti])\|([tf])\|([tf])$")

    def corruption_checks(self, listing: str) -> tuple[list, list]:
        """(checks, refused) from the relation listing. A line that is not exactly
        oid|relkind|bool|bool is refused, never interpolated; only int(oid) reaches SQL."""
        checks, refused = [], []
        self.corr_invalid: list[tuple[str, str]] = []
        for line in text_lines(listing):
            if not line.strip():
                continue
            m = self._LIST_ROW.match(line.strip())
            if not m:
                refused.append(line[:200])
                continue
            oid, kind, plain, valid = m.groups()
            oid = str(int(oid))
            if valid == "f":
                self.corr_invalid.append((oid, oid))
                continue
            rel = f"'{oid}'::regclass"
            S = HARNESS_SCHEMA
            tok = self.row_token
            if kind == "i":
                # heapallindexed evaluates index expressions and predicates: those can be the
                # report's functions, so it is used only for plain-column indexes.
                hai = "true" if plain == "t" else "false"
                checks.append(("bt_index_check", oid, oid,
                               f"SELECT {S}.bt_index_check({rel}, {hai});"))
            else:
                # Every result row starts with a token this phase generates: only such lines
                # are rows, whatever else the session prints (P1).
                checks.append(("verify_heapam", oid, oid,
                               f"SELECT '{tok}', blkno, offnum, attnum, msg "
                               f"FROM {S}.verify_heapam({rel});"))
                for fn in ("pg_check_visible", "pg_check_frozen"):
                    checks.append((fn, oid, oid, f"SELECT '{tok}', t_ctid FROM {S}.{fn}({rel});"))
        return checks, refused

    @property
    def row_token(self) -> str:
        t = getattr(self, "_row_token", None)
        if t is None:
            t = self._row_token = "pcgrow" + secrets.token_hex(8)
        return t

    def corruption_block(self, fn: str, name: str, text: str,
                         records: list[dict] | None = None) -> tuple[str, list]:
        """("finding"|"rejected"|"not_run"|"checked", entries) for one check's output block.
        records: the csvlog ERROR/FATAL/PANIC records of this check (its anchor window, the
        phase's backend pid). An error counts only by its csvlog record (P2): a finding is an
        XX001/XX002 record whose origin file is in AMCHECK_ORIGINS; one from
        PL code is rejected; one from anywhere else, or a psql error line with no record, is
        not run. The psql text of an error (message, LOCATION line) is never read for this: a
        message can hold any lines. A result row is a line that starts with this phase's row
        token; any other line (DEBUG/LOG text, notices) is ignored."""
        errs = parse_errors(text)
        if errs:
            rec = next(iter(records or []), None)
            if rec is None:
                return "not_run", [{"check": fn, "relation": name,
                                    "reason": "error with no csvlog record in the check's window: "
                                              + (errs[0]["sqlstate"] + " "
                                                 + errs[0]["message"])[:200]}]
            sq, loc = rec.get("sqlstate") or "", rec.get("location") or ""
            msg = (rec.get("message") or "").split("\n")[0][:300]
            if sq in ("XX001", "XX002"):
                if location_is_pl(loc):
                    return "rejected", [{"check": fn, "relation": name,
                                         "reason": "error raised by PL code", "location": loc}]
                if rec.get("file") in AMCHECK_ORIGINS:
                    return "finding", [{"check": fn, "relation": name,
                                        "detail": sq + " " + msg, "location": loc,
                                        "origin": "csvlog"}]
                return "not_run", [{"check": fn, "relation": name,
                                    "reason": f"{sq} raised by {rec.get('file') or 'unknown'}, "
                                              "not by the check (P2 origin rule)",
                                    "location": loc}]
            return "not_run", [{"check": fn, "relation": name, "reason": f"{sq} {msg}"[:300]}]
        pre = self.row_token + "|"
        rows = [ln[len(pre):] for ln in text_lines(text) if ln.startswith(pre)]
        if fn == "bt_index_check":
            rows = []                   # returns void: only its errors are findings
        return ("finding" if rows else "checked"), [
            {"check": fn, "relation": name, "detail": r[:500]} for r in rows[:20]]

    @staticmethod
    def check_records(records: list[dict], token: str, pid: int | None) -> dict:
        """{check index: [ERROR/FATAL/PANIC records]} by anchor window: a record belongs to
        the check whose anchor (logged by this phase's session, pid) came last before it."""
        out: dict = {}
        cur = None
        for rec in records:
            if not pid or rec.get("pid") != pid:
                continue
            label = anchor_label(rec, token)
            if label is not None:
                cur = int(label[1:]) if re.fullmatch(r"c\d+", label) else None
                continue
            if cur is not None and rec.get("severity") in _SEVERE:
                out.setdefault(cur, []).append(rec)
        return out

    def corruption(self) -> None:
        c = {"ran": False, "findings": [], "not_run": [], "checked": [], "rejected": [],
             "harness_schema": HARNESS_SCHEMA}
        self.res["corruption"] = c
        if not self.pm_alive():
            c["reason"] = "server not running after steps"
            return
        missing = [e for e in HARNESS_EXTENSIONS if e not in getattr(self, "harness_exts", [])]
        if missing:
            c["reason"] = ("amcheck/pg_visibility unavailable: " +
                           "; ".join(str((self.res.get("harness_extensions") or {}).get(e, e))
                                     for e in missing))[:400]
            return
        out, rc = self.admin(DRS_SQL, "corr-settings", self.db)
        if rc or self.drs_changed(out.strip()):
            c["reason"] = ("harness sessions would inherit database/role settings made during "
                           "the run: pg_db_role_setting differs from the harness snapshot")
            c["db_role_settings"] = out.strip()[-300:]
            return
        out, rc = self.admin(self._LIST_SQL, "corr-list", self.db)
        if rc:
            c["reason"] = "could not list relations: " + out.strip()[-300:]
            return
        checks, refused = self.corruption_checks(out)
        if refused:
            c["listing_refused"] = refused[:20]
        for _oid, name in getattr(self, "corr_invalid", []):
            c["not_run"].append({"check": "bt_index_check", "relation": name,
                                 "reason": "index is invalid or not ready (not checked)"})
        # The session logs its statements (it is postgres: SET is allowed), so each check's
        # anchor ties the csvlog records that follow it to that check (P2).
        script = PINNED_SET + "SET log_statement = 'all';\n" + self.marker("h", "pid", False) + \
            "SELECT pg_catalog.pg_backend_pid();\n" + self.marker("h", "pid", True) + "".join(
                self.anchor(f"c{k}") + self.marker("c", str(k), False) + sql + "\n" +
                self.marker("c", str(k), True) for k, (_, _, _, sql) in enumerate(checks))
        self.settle_log(False)
        ca = self.csv_size()
        out, _rc, to = self.psql(["-X", "-q", "-A", "-t", "-v", "VERBOSITY=verbose", "-d",
                                  self.db], script, "corr-checks", self.timeout,
                                 pgoptions=PINNED_PGOPTIONS)
        self.judged("corr-checks")
        self.settle_log(False)
        cb = self.csv_size()
        raw = self.read_raw(self.csv, ca, cb)
        self.judged("corr-csv", raw)
        c["csv_offsets"] = [ca, cb]
        blocks = self.split_blocks(out)
        hpid = None
        hb = blocks.get(("h", "pid"))
        if hb is not None and hb[1]:
            m = next((_PID_RE.match(ln) for ln in text_lines(hb[0]) if _PID_RE.match(ln)), None)
            hpid = int(m.group(1)) if m else None
        c["harness_pid"] = hpid
        recs, problem = csvlog_scan(raw.decode("utf-8", "replace"),
                                    ncols=csv_field_count(self.res.get("server_version")))
        if problem:                             # round 16 (NEW-R15-C1)
            c["csvlog_problem"] = problem
            self.fail("log_unreadable", f"log unreadable (corruption checks): {problem}"[:500])
        per_check = self.check_records(recs,
                                       self.token, hpid)
        for k, (fn, oid, name, _sql) in enumerate(checks):
            blk = blocks.get(("c", str(k)))
            if blk is None or not blk[1]:
                c["not_run"].append({"check": fn, "relation": name, "reason": "did not run"})
                continue
            kind, entries = self.corruption_block(fn, name, blk[0], per_check.get(k, []))
            if kind == "rejected":
                c["rejected"] += entries
            elif kind == "not_run":
                c["not_run"] += entries
            else:
                if kind == "checked" or entries and "location" not in entries[0]:
                    c["checked"].append(f"{fn}:{name}")
                c["findings"] += entries
        c["ran"] = bool(c["checked"] or c["findings"])
        if to:
            c["reason"] = "corruption checks reached the timeout"
        if not c["ran"]:
            c["reason"] = c.get("reason") or "no check could run"

    # -- 8: stop
    def stop(self) -> None:
        if self.pm is None:
            return
        if self.pm.poll() is None:
            for sig, wait in ((signal.SIGTERM, 15), (signal.SIGQUIT, 5), (signal.SIGKILL, 5)):
                try:
                    self.pm.send_signal(sig)
                    self.pm.wait(timeout=wait)
                    break
                except subprocess.TimeoutExpired:
                    continue
                except ProcessLookupError:
                    break

    def fail(self, status: str, detail: str) -> None:
        if self.res["status"] == "ok":
            self.res["status"], self.res["detail"] = status, detail

    def run(self) -> dict:
        t0 = time.monotonic()
        try:
            if self.initdb():
                self.phase("initdb", t0)
                if self.start() and self.create_db() and self.syscat_before():
                    self.probe_settings()
                    self.phase("start", t0)
                    if self.kind == "suite":
                        if self.suite_extensions():
                            self.suite_run()
                        self.phase("suite", t0)
                    elif self.prefix_replay() and self.hba_lockdown() and self.setup():
                        self.phase("setup", t0)
                        if self.kind == "isolation":
                            self.run_isolation()
                        else:
                            self.run_steps()
                        self.phase("steps", t0)
                        self.hba_restore()
                        self.syscat_after()             # round 16 (NEW-R15-N1)
                        if self.s.get("corruption") and self.res["status"] == "ok":
                            self.corruption()
                            self.phase("corruption", t0)
        except SpecError as e:
            self.fail("setup_error", str(e))
        except LockdownRefused as e:
            self.fail("infra_error", str(e))
        except Exception:  # noqa: BLE001 - recorded, never silent
            self.fail("infra_error", "runner exception: " + traceback.format_exc()[-3000:])
        finally:
            self.stop()
            self.phase("stop", t0)
        return self.res


def main(argv: list[str]) -> int:
    spec_path = argv[1]
    run_dir = os.path.dirname(os.path.abspath(spec_path))
    with open(spec_path) as f:
        spec = json.load(f)
    os.unlink(spec_path)  # it holds the marker nonce; nothing a step can read may hold it
    runner = Runner(spec, run_dir)
    res = runner.run()
    if runner.log_ino:
        runner.log_mark("run end")          # round 16b: after the server stopped
    if runner.log_ino and not runner.log_intact():
        runner.fail("infra_error", "server.log was replaced or linked during the run")
    out = os.path.join(run_dir, "result.json")
    with open(out + ".tmp", "w") as f:
        json.dump(res, f)
    os.replace(out + ".tmp", out)
    print(f"@@pcg-result {out}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
