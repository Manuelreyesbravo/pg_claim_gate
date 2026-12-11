# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Host side of one sandboxed run: prepare the run directory, call sandbox.run with the
trusted runner, parse result.json into a RunResult and attach the server-log evidence.

Nothing here decides a verdict: oracles.py does. What this module guarantees is that a run
that did not happen is never reported as one that did (status != ok, with the reason).

raw_sha256 is the sha256 of the raw bytes the oracles read: the steps session output
(steps.out), a NUL byte, the server-log slice of the steps window, a NUL byte and the csvlog
slice of the steps window. steps.out holds the steps session output followed by every later
judged output (X16): each differential side (diff-a, diff-b), the corruption checks
(corr-checks) and the corruption csvlog slice (corr-csv), each after a NUL byte and a line
"@@pcg-judged <tag>".

Time: default_limits gives a wall of 90 s + 3 * timeout_s. The worst case inside is setup plus
the steps (timeout_s), the two differential sides (one shared timeout_s) and the corruption
phase (timeout_s).

Report SQL runs as an unprivileged role unless the claim declares `reproducer.superuser`.
Regress mode (superuser, PostgreSQL's own tests) is refused unless the caller passes
trusted_regress=True, which only the CLI flag --trusted-regress sets. In either case the
server and psql live in a nested Landlock domain that may execute only postgres and psql
(runner_inner.exec_lockdown). The host opens run-directory files with O_NOFOLLOW and accepts
only regular files with one link (anything else is infra_error).

Error corroboration (P2): a psql error line is kept only when the csvlog has an
ERROR/FATAL/PANIC record from one of the reporter's backends, inside the window of the same
step (between that step's anchor and the next one), with the same severity, SQLSTATE and
first message line; each record backs one psql error. Query output can print
"ERROR:  ..." too, and such text never takes a real record. A kept error carries the record's
pid and location; an error raised by PL code (RAISE, ASSERT, a PL handler) is tagged
reporter_made: the report asked for it, it is not a server error.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import re
import shutil
import stat
import sys
import tempfile
from dataclasses import dataclass, field, asdict

from . import oracles, psqlguard, runner_inner, sandbox, specparse
from .runner_inner import SpecError, validate_extensions, validate_settings

LOG_CAP = 256 << 10
SAN_ENV = {   # copied from aportes/_revkit/dirigido/comun.py (SAN_ENV)
    "ASAN_OPTIONS": "detect_leaks=0:abort_on_error=1:handle_abort=1:symbolize=1:"
                    "allocator_may_return_null=1:print_summary=1",
    "UBSAN_OPTIONS": "print_stacktrace=1:print_summary=1",
}
RUN_ROOT = os.environ.get("PCG_RUN_ROOT", "/dev/shm")
RUNNER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "runner_inner.py")
REGRESS_REFUSED = "regress mode is reserved for harness-extracted claims"
# host programs a sanitizer build may exec inside the sandbox (runner_inner.exec_allowlist):
# the program dirs are empty inside, so they must be bound back
SAN_BINS = ("llvm-symbolizer", "addr2line")
# Round 16 (NEW-R15-C2): every oracle reads every record of the steps window. The cap only
# bounds memory: a window with more records than this is not cut, it is INCONCLUSIVE(log
# unreadable), as is a window that does not parse to its end (NEW-R15-C1).
CSV_RECORDS_CAP = 200000
LOG_UNREADABLE = "log_unreadable"
CATALOG_CHANGED = "catalog_changed"
# Round 16b (hardening-e1.md 20.1, 20.2): the server's log files changed other than by
# appending (runner_inner.Runner.log_mark, or a window that ends before it starts), and a
# server ERROR/FATAL/PANIC record of a reporter backend in the steps window that no step took
# (unattributed_records). Both are undecided: INCONCLUSIVE(log tampered) and
# INCONCLUSIVE(unattributed server error).
LOG_TAMPERED = "log_tampered"
# Round 16c (hardening-e1.md 21.2, verify-r16b errors E1): the runner could not prove a log
# window complete (runner_inner.Runner.log_sentinel: no end sentinel in both log files, or the
# collector could not write). Records may be missing, so an error psql printed could have been
# dropped as uncorroborated: INCONCLUSIVE(log incomplete).
LOG_INCOMPLETE = "log_incomplete"
UNATTRIBUTED = "unattributed_error"
# Round 10 (D10-ENOSPC, D10-OOM): a server error during the reporter's steps that says the
# run's own cap was hit is a resource outcome, never a claim observation. The work dir is a
# tmpfs of Limits.disk_bytes and the sandbox samples it once a second (and PID 1 once at the
# end): an aborted write frees its space before either sees it (round 9, R9-D: an aborted
# CREATE TABLE AS removed its file and the run read "ok" with SQLSTATE 53100 in a step). The
# memory watchdog is tick-sampled too. Round 14 (NEW-R13-2, D14-GUCCAP): the two limits the
# runner sets in postgresql.conf, temp_file_limit (53400) and max_connections (53300), are gate
# caps under the same identity rules (GUC_CAP_SQLSTATES below); before, they were ordinary
# errors.
# Round 11 (D11-CAP, P2): only the server can say its cap was hit. A cap hit counts only from a
# csvlog record or a server-log entry (severity ERROR/FATAL/PANIC) whose location is C code,
# not PL (a RAISE ... USING ERRCODE '53100' is the report's own error). A disk errno counts
# only in the message TEMPLATE of a file-access error ("could not <verb> ...: <strerror>": %m
# comes last), never anywhere in the text (a reporter's identifier is echoed inside quotes).
# Printed text that no such record backs (a dropped psql error, a differential side's error,
# a server record without a location) gives status uncorroborated_cap:
# INCONCLUSIVE(uncorroborated cap text), never a verdict, and never names the gate's cap.
# Round 12 (D12-CAPFACT, hardening-e1.md section 15): who blames the gate's cap rests on facts
# the reporter cannot write. Text matching is the wrong root (every round found a new forge:
# printed tuples, PL RAISE, newline identifiers, fdw/dblink relays, log_line_prefix). 'cap hit'
# (status resource, detail '... cap hit ...', sandbox.limit) comes ONLY from
#   (a) the sandbox: the watchdog or PID 1 saw the work tmpfs at its full threshold (PID 1 also
#       keeps a high-water mark sampled every PID1_TICK_S), or the memory watchdog fired; or
#   (b) one server record (csvlog, or a verbose server-log entry) that is single-line, SQLSTATE
#       53100 or 53200, whose C location parses and names an ereport site of CAP_SITES, from a
#       run whose server logs the reporter cannot write (not superuser, or trusted regress).
# Everything else that looks like a cap (cap_looks: 53100/53200, or the disk errno template)
# is INCONCLUSIVE(uncorroborated cap text): undecided, never the gate's cap.
# CAP_SITES: the ereport call sites (file, function) that report a failed WRITE to the data
# directory (53100: errcode_for_file_access maps ENOSPC to ERRCODE_DISK_FULL, elog.c; md.c
# mdextend also raises it for a short write) and the memory-context allocators' "out of
# memory" (53200). Derived from the PostgreSQL source (REL_13_0 .. REL_19_BETA2 and master
# 82d31451606, read only; hardening-e1.md section 15 cites file:line per site). Names of
# older branches (mdwrite, XLogFileInit, palloc ...) are the same sites before a rename.
# fd.c FileWriteV / FileZero / FileFallocate never ereport: they set errno = ENOSPC on a short
# write (fd.c:2292, fd.c:2388) and their caller (md.c, buffile.c, ...) reports it.
CAP_SITES = {
    "53100": frozenset({
        ("md.c", "mdextend"), ("md.c", "mdzeroextend"), ("md.c", "mdwritev"),
        ("md.c", "mdwrite"),
        ("buffile.c", "BufFileDumpBuffer"),
        ("xlog.c", "XLogWrite"), ("xlog.c", "XLogFileInitInternal"), ("xlog.c", "XLogFileInit"),
        ("slru.c", "SlruReportIOError"),
        ("copydir.c", "copy_file"),
        ("relmapper.c", "write_relmap_file"),
        ("dbcommands.c", "CreateDirAndVersionFile"),
    }),
    "53200": frozenset({
        ("mcxt.c", "MemoryContextAllocationFailure"),
        ("mcxt.c", "MemoryContextAlloc"), ("mcxt.c", "MemoryContextAllocZero"),
        ("mcxt.c", "MemoryContextAllocZeroAligned"), ("mcxt.c", "MemoryContextAllocExtended"),
        ("mcxt.c", "MemoryContextAllocHuge"), ("mcxt.c", "palloc"), ("mcxt.c", "palloc0"),
        ("mcxt.c", "palloc_extended"), ("mcxt.c", "repalloc"), ("mcxt.c", "repalloc_huge"),
        ("mcxt.c", "repalloc_extended"),
        ("aset.c", "AllocSetContextCreateInternal"),
        ("generation.c", "GenerationContextCreate"), ("slab.c", "SlabContextCreate"),
        ("bump.c", "BumpContextCreate"),
    }),
}
# the one message a 53200 site may carry (the allocators' own; never "out of shared memory")
CAP_SITE_MESSAGE = {"53200": "out of memory"}
# Round 14 (NEW-R13-2, D14-GUCCAP; hardening-e1.md section 17; sites with file:line per branch
# in hard/r14/logs/sites-53300-53400.txt, REL_14_STABLE .. master):
#   temp_file_limit, set by runner_inner.initdb to temp_file_limit_kb(disk_bytes), half of the
#     work tmpfs: ERROR 53400 at fd.c FileWrite (REL_14..16) or FileWriteV (REL_17..), message
#     'temporary file size exceeds temp_file_limit (%dkB)' (REL_14..17) or '... exceeds
#     "temp_file_limit" (%dkB)' (REL_18..), %d the gate's own value (a run passes it: tfl_kb);
#   max_connections = 40 (runner_inner.initdb; PostgreSQL's default is 100): FATAL 53300 'sorry,
#     too many clients already' (proc.c InitProcess, procarray.c ProcArrayAdd, sinvaladt.c
#     SharedInvalBackendInit and postmaster.c ProcessStartupPacket on REL_14..16,
#     backend_startup.c BackendInitialize from REL_17) or 'remaining connection slots are
#     reserved for ...' (postinit.c InitPostgres). Only a superuser report can open backends
#     (dblink is refused by name, \\c in default mode), and its records are untrusted: the hit
#     then makes the run undecided, never a decided error.
# Other 53300 / 53400 errors (a role's or database's own CONNECTION LIMIT, max_wal_senders, ...)
# stay ordinary errors: cap_looks names a GUC cap only for these exact messages.
GUC_CAP_SQLSTATES = {"53400": "temp_file_limit", "53300": "max_connections"}
CAP_SITES["53400"] = frozenset({("fd.c", "FileWrite"), ("fd.c", "FileWriteV")})
CAP_SITES["53300"] = frozenset({
    ("proc.c", "InitProcess"), ("procarray.c", "ProcArrayAdd"),
    ("sinvaladt.c", "SharedInvalBackendInit"), ("postmaster.c", "ProcessStartupPacket"),
    ("backend_startup.c", "BackendInitialize"), ("postinit.c", "InitPostgres"),
})
TEMP_FILE_LIMIT_RE = re.compile(r'temporary file size exceeds (?:temp_file_limit|'
                                r'"temp_file_limit") \(([0-9]+)kB\)')
CONNECTION_CAP_MESSAGES = frozenset({
    "sorry, too many clients already",
    "remaining connection slots are reserved for non-replication superuser connections",
    "remaining connection slots are reserved for roles with the SUPERUSER attribute",
    'remaining connection slots are reserved for roles with privileges of the '
    '"pg_use_reserved_connections" role',
})
GATE_MAX_CONNECTIONS = 40       # runner_inner.Runner.initdb writes "max_connections = 40"
CAP_LABELS = {"temp_file_limit": "temp file cap (temp_file_limit)",
              "max_connections": "connection cap (max_connections)"}
# never cap sites (pinned by tests): relays of another backend's error (postgres_fdw, dblink),
# the shared lock / predicate-lock tables and dynamic shared memory (F2, NEW-V11-1)
CAP_NEVER_FILES = frozenset({"connection.c", "dblink.c", "lock.c", "predicate.c", "dsa.c",
                             "dsm.c", "dsm_impl.c", "shm_toc.c", "shmem.c", "dynahash.c"})
assert not {f for sites in CAP_SITES.values() for f, _ in sites} & CAP_NEVER_FILES
# a C location as elog.c prints it: "<function>, <basename>.c:<line>", nothing around it (F3b)
_C_LOCATION_RE = re.compile(r"(?P<func>[A-Za-z_][A-Za-z0-9_]*), "
                            r"(?P<file>[A-Za-z_][A-Za-z0-9_-]*\.c):(?P<line>[1-9][0-9]{0,6})")
# Round 13 (NEW-R12-3): an allocator's 53200 means malloc failed. Under the gate that is the
# per-process address-space limit (RLIMIT_AS, Limits.as_bytes): the summed-RSS cap mem_bytes is
# a watchdog that stops the run (or the kernel OOM-kills), it never makes malloc fail. A
# non-superuser reaches RLIMIT_AS with untouched loread buffers (verify-r12: 8 GiB virtual,
# VmHWM 24 MB), so the label names the address-space limit, never "memory".
CAP_HIT_SQLSTATES = {"53100": "disk_bytes", "53200": "as_bytes"}
CAP_HIT_DISK_RE = re.compile(r"^could not \S.*: "
                             r"(?:No space left on device|Disk quota exceeded|File too large)$")
UNCORROBORATED_CAP = "uncorroborated_cap"
_SEVERE = ("ERROR", "FATAL", "PANIC")
# a server-log entry of the steps window: "<date> <time> <tz> [pid] SEVERITY:  [SQLSTATE: ]msg"
# then (log_error_verbosity=verbose) DETAIL/HINT/QUERY/CONTEXT, "LOCATION:  func, file:line"
# and STATEMENT lines with the same prefix. A message's own newlines are logged with a leading
# tab (elog.c append_with_tabs), so report text never starts a line with a prefix.
_LOG_SEVERE_RE = re.compile(r"^(\S+ \S+ \S+ \[\d+\] )(ERROR|FATAL|PANIC):  "
                            r"(?:([0-9A-Z]{5}): )?(.*)$")
_LOG_ENTRY_TAGS = ("DETAIL", "HINT", "QUERY", "CONTEXT", "STATEMENT")
# Round 15 (r14 server 2b, 2d; hardening-e1.md section 18.3): the WIDE resource net. The narrow
# rule above (facts, CAP_SITES) is the only one that BLAMES the gate. The wide rule only stops
# the gate from DECIDING: any server record of the run (csvlog or server log, steps or setup
# window, ANY severity: a fork failure is a LOG, the query then runs with fewer workers) that
# reports a resource failure makes an otherwise ok run INCONCLUSIVE(possible resource effect,
# not attributed). The set comes from the source, REL_14_STABLE .. master
# (hard/r15/tools/enum_resource15.py, hard/r15/logs/resource-sites.txt, 1540 sites):
#   - SQLSTATE class 53 (insufficient resources: 53000 53100 53200 53300 53400), whatever the
#     message (54001 'stack depth limit exceeded' is not listed: max_stack_depth decides it, a
#     setting the gate never lowers, and PostgreSQL checks it against RLIMIT_STACK at start);
#   - the strerror() text %m expands to (elog.c) for ENOMEM, ENOSPC, EMFILE, ENFILE, EAGAIN,
#     EDQUOT, EFBIG, after ': ' at the END of the first message line (%m comes last in every
#     such format; text inside a quoted name is never at the end), whatever the SQLSTATE;
#   - a first message line that ENDS in "out of memory" / "out of shared memory" (alone or
#     after ': '), whatever the SQLSTATE: the regex library's REG_ESPACE text (regerrs.h)
#     through regexp.c's "invalid regular expression: %s" / "regular expression failed: %s"
#     (2201B: from REL_16 its MALLOC is palloc_extended(MCXT_ALLOC_NO_OOM), so RLIMIT_AS
#     surfaces there, not at an allocator) and every other "%s" site that relays it;
#   - the resource messages of sites without a class-53 code (elog() / ereport() without
#     errcode: XX000 at ERROR and above, 01000 WARNING, 00000 LOG; 58000 / 58030 system
#     errors): could not fork ..., could not create shared memory / semaphores / pipe ...,
#     no free slots in PMChildFlags array, no unpinned buffers available, ...
# Records at a PL location (RAISE) are the report's own. A forged record can only make a run
# INCONCLUSIVE, never REPRODUCED or NOT_REPRODUCED (threat analysis, hardening 18.3).
RESOURCE_SQLSTATES = frozenset({"53000", "53100", "53200", "53300", "53400"})
RESOURCE_ERRNO_RE = re.compile(
    r": (?:Cannot allocate memory|Out of memory|No space left on device|Too many open files"
    r"(?: in system)?|Resource temporarily unavailable|Disk quota exceeded|File too large)$")
RESOURCE_TEXT_RE = re.compile(
    r"out of (?:dynamic )?(?:shared )?memory|memory exhausted|could not fork|"
    r"could not create (?:shared memory|dynamic shared memory|semaphore|pipe|socket|"
    r"background|ShmemIndex|BIO|OpenSSL BIO)|could not resize shared memory|"
    r"could not allocate|could not reserve (?:shared )?memory|"
    r"could not (?:start|register) background|failed to start background worker|"
    r"cannot allocate a PMChild slot|no free slots in PMChildFlags|no slot available for new|"
    r"no unpinned buffers available|no empty local buffer|could not find an unpinned|"
    r"insufficient (?:file descriptors|memory)|exceeded maxAllocatedDescs|"
    r"not enough (?:shared memory|elements in RWConflictPool)|"
    r"too many (?:clients|connections|background workers|dynamic shared memory segments|"
    r"open files)|requested shared memory size overflows|"
    r"all replication slots are in use|maximum number of prepared transactions reached")
RESOURCE_TEXT_CODES = frozenset({"", "XX000", "01000", "00000", "58000", "58030"})
RESOURCE_SUFFIX_RE = re.compile(r"(?:^|: )out of (?:shared )?memory$")
POSSIBLE_RESOURCE = "possible_resource"
_LOG_ANY_LEVELS = ("LOG", "WARNING") + _SEVERE
# where a cap error happened, for the detail only (any mention in a step's psql output)
_CAP_TEXT_RE = {"disk_bytes": re.compile(r"No space left on device|Disk quota exceeded|"
                                         r"File too large"),
                "as_bytes": re.compile(r"out of memory"),
                "temp_file_limit": re.compile(r"temporary file size exceeds"),
                "max_connections": re.compile(r"too many clients already|remaining connection "
                                              r"slots are reserved")}
_SIDE_ERR_RE = re.compile(r"^ERR:([0-9A-Z]{5})$")


class UnsafeArtifact(Exception):
    """A run-directory file is a symlink, a hard link or not a regular file."""


def read_artifact(run_dir: str, name: str, offset: int = 0, length: int | None = None):
    """Bytes of run_dir/name, or None if it does not exist. Never follows a symlink and
    raises UnsafeArtifact for anything but a regular file with a single link."""
    path = os.path.join(run_dir, name)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise UnsafeArtifact(f"{name}: {e.strerror}") from None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise UnsafeArtifact(f"{name} is not a regular file with a single link")
        f.seek(offset)
        return f.read() if length is None else f.read(max(0, length))


@dataclass
class LocalInstall:
    """Minimal install description until builds.Install exists (same attribute names)."""
    bindir: str
    prefix: str = ""
    regress_dir: str | None = None
    sha: str = "unknown"
    flavor: str = "cassert"

    def __post_init__(self):
        self.prefix = self.prefix or os.path.dirname(self.bindir.rstrip("/"))


@dataclass
class StepResult:
    index: int
    text: str
    output: str
    errors: list[dict]
    lost_connection: bool
    executed: bool = True
    sqlstate: str = ""            # psql's :SQLSTATE after the step (last statement)


@dataclass
class RunResult:
    status: str                   # ok | setup_error | timeout | resource | infra_error |
    #                               uncorroborated_cap (round 11, D11-CAP)
    detail: str
    setup_errors: list[dict] = field(default_factory=list)
    steps: list[StepResult] = field(default_factory=list)
    variants: dict = field(default_factory=dict)
    plan_guard: dict = field(default_factory=dict)
    corruption: dict = field(default_factory=dict)
    log_steps: str = ""
    evidence: dict = field(default_factory=dict)
    server_version: str = ""
    raw_sha256: str = ""
    excerpts: list[str] = field(default_factory=list)
    wall_s: float = 0.0
    sandbox: dict = field(default_factory=dict)
    mode: str = "default"
    postmaster_exit: int | None = None
    postmaster_exit_phase: str = ""
    superuser: bool = False        # report SQL ran as superuser (declared, regress, or measured)
    # P2/P3 facts from result.json (runner interface)
    superuser_declared: bool = False
    superuser_effective: bool = False
    trusted_regress: bool = False
    # round 16c (hardening-e1.md 21.3): a calibration runner's --calib-unsourced-ok, from the
    # caller's argument only (verify.Options, the CLI); read by oracles.harness_chose_sql
    calib_unsourced_ok: bool = False
    pm_pid: int | None = None
    postmaster_exited_in_steps: bool = False
    csvlog: str = ""               # path of the csvlog, relative to the run directory
    csv_records: list | None = None  # csvlog records of the steps window (phase "steps")
    report_backend_pids: list = field(default_factory=list)
    harness_schema: str = ""
    settings_absent: list = field(default_factory=list)
    nondeterministic: dict = field(default_factory=dict)
    # objects the report owned when the differential ran (X05), None = not listed
    reporter_objects: dict | None = None
    hba_lockdown: bool = False     # A1: only the steps role could connect during report SQL
    # round r18: the schedule prefix replay (claim layout v3) and the PGTZ the run used
    prefix: dict = field(default_factory=dict)
    pgtz: str = ""
    # E2 M2 (isolation): the runner's record, unchanged; perm_blocks is cut on the host only
    kind: str = "sql"
    iso_exit: int | None = None
    iso_output: str = ""           # isolationtester's merged stdout/stderr, exactly as written
    iso_sha256: str = ""           # sha256 of those bytes (== steps.out, checked in _parse)
    iso_truncated: bool = False
    iso_env: dict = field(default_factory=dict)
    perm_blocks: list = field(default_factory=list)   # specparse.PermBlock, host-made

    def to_dict(self) -> dict:
        return asdict(self)


def reproducer_mode(claim: dict) -> str:
    rep = claim.get("reproducer") or {}
    if rep.get("mode"):
        return rep["mode"]
    return "regress" if (claim.get("oracle") or {}).get("compare") == "regress" else "default"


def client_spec(install) -> dict:
    """Round r29e W5 (design-e2 2.6, 6.5): the run.json keys of a PATCHED (untrusted) install.
    The server is the patched one; psql, pg_isready and isolationtester come from the trusted
    BASE install it was built on (its key and digest are in the untrusted metadata, written by
    the host), and regress.so from the patched build's lib/pcg-regress (the server's ABI).
    Empty for every other install: nothing changes there. A base install that is no longer
    present, or another build under the same key, is refused (SpecError), never replaced by
    the patched client."""
    meta = getattr(install, "meta", None) or {}
    if meta.get("trust") != "untrusted":
        return {}
    from . import builds
    key = str(meta.get("base_install_key") or "")
    bm = builds._load_meta(builds._p("inst", key)) if key and "/" not in key else None
    if not bm or bm.get("install_digest") != meta.get("base_install_digest"):
        raise SpecError(f"the base install {key[:40]!r} of this patched install is not present "
                        "(its client is the base's)")
    return {"client_bindir": bm["bindir"],
            "isolationtester": os.path.join(bm["prefix"], ISOLATIONTESTER_REL),
            "regress_libdir": os.path.join(install.prefix, "lib", "pcg-regress"),
            "client": "base"}


def build_spec(claim: dict, install, nonce: str, *, corruption: bool = False,
               trusted_regress: bool = False) -> dict:
    """run.json for the runner. Raises SpecError for claims the harness refuses.
    corruption=True runs the corruption phase alongside any oracle. trusted_regress=True
    (CLI --trusted-regress only) admits regress mode, which runs report SQL as superuser.
    A patched install adds client_spec(install) (round r29e W5)."""
    spec = _build_spec(claim, install, nonce, corruption=corruption,
                       trusted_regress=trusted_regress)
    cl = client_spec(install)
    if cl:
        if spec.get("kind") != "isolation":
            cl.pop("isolationtester")
        spec.update(cl)
    return spec


def _build_spec(claim: dict, install, nonce: str, *, corruption: bool = False,
                trusted_regress: bool = False) -> dict:
    rep, orc = claim["reproducer"], claim.get("oracle") or {}
    mode = reproducer_mode(claim)
    if mode not in ("default", "regress"):
        raise SpecError(f"unknown reproducer mode {mode!r}")
    if mode == "regress" and trusted_regress is not True:
        raise SpecError(REGRESS_REFUSED)
    if rep.get("kind", "sql") == "isolation":
        return _isolation_spec(claim, install, nonce, mode=mode, corruption=corruption,
                               trusted_regress=trusted_regress)
    if rep.get("kind", "sql") != "sql":
        raise SpecError(f"reproducer kind {rep.get('kind')!r} is not run in v0")
    g = psqlguard.check_reproducer(rep, mode=mode)
    if not g.ok:
        raise SpecError(("NOT_EXPRESSIBLE: " if mode == "regress" else "") + g.reason)
    validate_settings(rep.get("settings") or {})
    validate_extensions(rep.get("extensions"))
    steps = list(rep["steps"])
    diff = None
    if orc.get("kind") == "differential":
        if "settings_a" in orc or "settings_b" in orc:
            qi = orc.get("q1", orc.get("step", len(steps) - 1))
            diff = {"kind": "settings", "q": _step(steps, qi),
                    "settings_a": orc.get("settings_a") or {},
                    "settings_b": orc.get("settings_b") or {}}
        else:
            diff = {"kind": "queries", "q1": _step(steps, orc.get("q1")),
                    "q2": _step(steps, orc.get("q2"))}
        # X21 (guard side, before any sandbox starts): a pasted query that would change what
        # psql sends from inside the harness wrapper is refused; runner_inner.query_refusal
        # checks the same inside the sandbox (second layer)
        for key in ("q", "q1", "q2"):
            if key in diff:
                why = psqlguard.differential_query_problem(diff[key])
                if why:
                    raise SpecError(f"oracle differential {key}: {why}")
        fd = orc.get("float_digits")
        if fd is not None and (isinstance(fd, bool) or not isinstance(fd, int)
                               or not 1 <= fd <= 15):
            raise SpecError("oracle.float_digits must be an integer from 1 to 15")
        diff["float_digits"] = fd
    policy = rep.get("setup_policy") or ("record" if mode == "regress" else "fatal")
    if policy not in ("fatal", "record"):
        raise SpecError(f"unknown setup_policy {policy!r}")
    flavor = getattr(install, "flavor", "cassert")
    spec = {
        "nonce": nonce, "bindir": install.bindir, "regress_dir": install.regress_dir,
        "flavor": flavor, "mode": mode, "setup": list(rep.get("setup") or []),
        "setup_policy": policy, "steps": steps, "settings": rep.get("settings") or {},
        "extensions": list(rep.get("extensions") or []),
        "timeout_s": float(rep.get("timeout_s") or 60), "differential": diff,
        "corruption": bool(orc.get("kind") == "corruption" or corruption),
        "env": dict(SAN_ENV) if flavor == "san" else {},
        "superuser": bool(rep.get("superuser")),
        "trusted_regress": bool(trusted_regress is True and mode == "regress"),
    }
    # X21: the runner refuses these inside the sandbox too; here they fail the precheck, before
    # any sandbox starts (one rule: runner_inner.text_refusal)
    why = runner_inner.text_refusal(spec)
    if why:
        raise SpecError(why)
    if mode == "regress":
        spec["prefix"] = prefix_spec(claim, install, trusted_regress, nonce == "precheck")
        spec["pgtz"] = regress_pgtz(getattr(install, "regress_dir", None))
    return spec


# Round r18 (claim layout v3, hard/r18/design-v3.md): a trusted regress claim runs where
# pg_regress runs its test, in the database left by every earlier group of the build's own
# parallel_schedule. The claim names one test, never SQL; the runner replays the groups from the
# install's regress dir (built from git at the sha) with the programs a run may already exec.
PREFIX_SCHEDULE = "parallel_schedule"
PREFIX_MAX_CONCURRENT = 20         # meson's --max-concurrent-tests for the core suite
_PREFIX_TEST = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]*$")
_CORE_TEST_PATH = re.compile(r"^src/test/regress/sql/([A-Za-z0-9_][A-Za-z0-9_.\-]*)\.sql$")


def schedule_groups(text: str) -> list[list[str]]:
    """The 'test:' lines of a parallel_schedule, in order, one list per line. Lines end at
    "\n" only, as pg_regress reads the file (fgets); round 16b: no splitlines here."""
    out = []
    for line in text.split("\n"):
        line = line.strip()
        if line.startswith("test:"):
            out.append(line[len("test:"):].split())
    return out


def _claim_test_path(claim: dict) -> str:
    src = claim.get("source") or {}
    if isinstance(src.get("path"), str):
        return src["path"]
    notes = claim.get("notes")
    try:
        nd = json.loads(notes) if isinstance(notes, str) else (notes or {})
    except ValueError:
        nd = {}
    return nd.get("test_file") or "" if isinstance(nd, dict) else ""


def prefix_spec(claim: dict, install, trusted_regress: bool, precheck: bool = False):
    """None, or {"before", "groups", "max_concurrent"} for reproducer.prefix. Refused
    (SpecError) unless: regress mode with --trusted-regress; exactly {"schedule":
    "parallel_schedule", "before": <test>}; <test> is the claim's own core test
    (src/test/regress/sql/<test>.sql, source.path or notes.test_file); <test> is in the build's
    parallel_schedule, and every test of every earlier group has its sql file in the install's
    regress dir. A precheck (no install) checks the claim alone."""
    p = (claim.get("reproducer") or {}).get("prefix")
    if p is None:
        return None
    if trusted_regress is not True:
        raise SpecError("reproducer.prefix needs regress mode with --trusted-regress")
    if not isinstance(p, dict) or set(p) != {"schedule", "before"} \
            or p.get("schedule") != PREFIX_SCHEDULE:
        raise SpecError('reproducer.prefix must be exactly {"schedule": "parallel_schedule", '
                        '"before": <test>}')
    before = p.get("before")
    if not isinstance(before, str) or not _PREFIX_TEST.match(before):
        raise SpecError("reproducer.prefix.before is not a test name")
    m = _CORE_TEST_PATH.match(_claim_test_path(claim))
    if not m or m.group(1) != before:
        raise SpecError("reproducer.prefix.before must be the claim's own core test "
                        "(src/test/regress/sql/<test>.sql)")
    rd = getattr(install, "regress_dir", None)
    if precheck and not rd:
        return {"before": before, "groups": None, "max_concurrent": PREFIX_MAX_CONCURRENT}
    if not rd:
        raise SpecError("reproducer.prefix: the install has no regress assets")
    try:
        with open(os.path.join(rd, PREFIX_SCHEDULE)) as f:
            groups = schedule_groups(f.read())
    except OSError as e:
        raise SpecError(f"reproducer.prefix: {PREFIX_SCHEDULE} not readable: {e}") from None
    at = next((i for i, g in enumerate(groups) if before in g), None)
    if at is None:
        raise SpecError(f"reproducer.prefix: {before} is not in the build's {PREFIX_SCHEDULE}")
    groups = groups[:at]
    for g in groups:
        for t in g:
            if not _PREFIX_TEST.match(t) or not os.path.isfile(os.path.join(rd, "sql",
                                                                            t + ".sql")):
                raise SpecError(f"reproducer.prefix: no sql/{t}.sql in the install's regress dir")
    return {"before": before, "groups": groups, "max_concurrent": PREFIX_MAX_CONCURRENT}


# Round r18: pg_regress sets PGTZ from a literal, PST8PDT until b8ea0f675f3 (2024-09-14) and
# America/Los_Angeles since. The install's own pg_regress carries exactly one of them.
PGTZ_LITERALS = (b"America/Los_Angeles", b"PST8PDT")


def regress_pgtz(regress_dir: str | None) -> str | None:
    """The PGTZ the install's own pg_regress sets, read from its binary: the one of
    PGTZ_LITERALS it holds. None when there is no pg_regress to read (a run without regress
    assets); SpecError when it holds both or neither (never a guess)."""
    if not regress_dir:
        return None
    path = os.path.join(regress_dir, "pg_regress")
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    found = [t.decode() for t in PGTZ_LITERALS if t + b"\0" in data]
    if len(found) != 1:
        raise SpecError(f"PGTZ of {path} is not determined (found {found or 'none'})")
    return found[0]


# design-e2 5.4: the oracles an isolation claim can use; the others are refused before any
# sandbox starts (isolationtester prints no SQLSTATE; differential/cross_version are sql only)
ISOLATION_ORACLES = ("output", "crash", "corruption")
ISOLATIONTESTER_REL = os.path.join("lib", "postgresql", "pgxs", "src", "test", "isolation",
                                   "isolationtester")


def isolation_spec_of(claim: dict) -> "specparse.Spec":
    """The claim's spec, parsed and checked in its mode (SpecError otherwise)."""
    rep = claim.get("reproducer") or {}
    text = rep.get("spec")
    if not isinstance(text, str) or not text.strip():
        raise SpecError("an isolation reproducer needs the spec text")
    # round 15 (NEW-R14-P1): isolationtester reads the spec on stdin with specscanner.l and
    # sends each block with libpq (a C string: a NUL cuts it); refused before any other rule
    bad = psqlguard.reproducer_input_problem(rep)
    if bad:
        raise SpecError(bad)
    try:
        sp = specparse.parse(text)
    except specparse.SpecError as e:
        raise SpecError(f"spec: {e}") from None
    mode = reproducer_mode(claim)
    if mode != "regress":
        # round 15 (NEW-R14-S1): the round-14 server-side rules (functions that run SQL text,
        # a superuser's pg_proc / prosrc) on the semantic names of the spec's blocks
        why = psqlguard.round14_refusal(rep)
        if why:
            raise SpecError(why)
    g = specparse.check(sp, mode=mode)
    if not g.ok:
        raise SpecError(("NOT_EXPRESSIBLE: " if mode == "regress" else "") + g.reason)
    j = specparse.check_judge(rep.get("judge_permutations"), sp)
    if not j.ok:
        raise SpecError(j.reason)
    return sp


def _isolation_spec(claim: dict, install, nonce: str, *, mode: str, corruption: bool,
                    trusted_regress: bool) -> dict:
    """run.json for kind isolation (WP3 M2, design-e2 5.2): the nonce-rendered spec travels
    in run.json (unlinked by the runner before anything runs) and reaches isolationtester on
    stdin only; the runner never splits or judges its output."""
    rep, orc = claim["reproducer"], claim.get("oracle") or {}
    if rep.get("steps") or rep.get("setup"):
        raise SpecError("kind isolation takes its setup and steps from the spec")
    if orc.get("kind") not in ISOLATION_ORACLES:
        raise SpecError(f"oracle {orc.get('kind')!r} is not run for kind isolation "
                        f"(design-e2 5.4: {', '.join(ISOLATION_ORACLES)} only)")
    sp = isolation_spec_of(claim)
    validate_settings(rep.get("settings") or {})
    validate_extensions(rep.get("extensions"))
    flavor = getattr(install, "flavor", "cassert")
    iso = getattr(install, "isolationtester", None) or os.path.join(install.prefix,
                                                                     ISOLATIONTESTER_REL)
    notes = claim.get("notes")
    try:
        nd = json.loads(notes) if isinstance(notes, str) else {}
    except ValueError:
        nd = {}
    test = os.path.splitext(os.path.basename(str(nd.get("spec_file") or "")))[0] or "pcg"
    return {
        "nonce": nonce, "bindir": install.bindir, "regress_dir": install.regress_dir,
        "flavor": flavor, "mode": mode, "kind": "isolation", "setup": [],
        "setup_policy": "fatal", "steps": [], "settings": rep.get("settings") or {},
        "extensions": list(rep.get("extensions") or []),
        "timeout_s": float(rep.get("timeout_s") or 60), "differential": None,
        "corruption": bool(orc.get("kind") == "corruption" or corruption),
        "env": dict(SAN_ENV) if flavor == "san" else {},
        "superuser": bool(rep.get("superuser")),
        "trusted_regress": bool(trusted_regress is True and mode == "regress"),
        "spec": specparse.render(sp, nonce), "isolationtester": iso, "iso_test": test,
    }


def _step(steps: list[str], i) -> str:
    if not isinstance(i, int) or not 0 <= i < len(steps):
        raise SpecError(f"differential query index {i!r} is not a step")
    return steps[i]


def default_limits(spec: dict, install) -> sandbox.Limits:
    wall = min(880.0, 90.0 + 3 * spec["timeout_s"])
    lim = sandbox.Limits(wall_s=wall)
    # RLIMIT_CPU is per process: keep it above the wall clock so a busy backend is stopped by
    # the psql timeout (status timeout), not killed by the kernel (a fake "crash").
    lim.cpu_s = max(lim.cpu_s, int(wall) + 30)
    if getattr(install, "flavor", "cassert") == "san":
        lim.as_bytes = None
    return lim


def _cap(text: str) -> str:
    b = text.encode("utf-8", "replace")
    if len(b) <= LOG_CAP:
        return text
    head, tail = b[: 64 << 10], b[-(LOG_CAP - (64 << 10)):]
    return (head.decode("utf-8", "replace") + f"\n[... {len(b) - LOG_CAP} bytes cut ...]\n"
            + tail.decode("utf-8", "replace"))


def run_claim(claim: dict, install, *, rep: int = 0, limits: sandbox.Limits | None = None,
              keep_dir: str | None = None, corruption: bool = False,
              trusted_regress: bool = False, calib_unsourced_ok: bool = False) -> RunResult:
    """Run one repetition of a claim against one install. corruption=True also runs the
    amcheck/pg_visibility phase when the oracle is not the corruption oracle.
    trusted_regress: see build_spec (never read from the claim or a verdict).
    calib_unsourced_ok: the calibration runner's flag, recorded on the result (round 16c)."""
    nonce = secrets.token_hex(8)
    try:
        spec = build_spec(claim, install, nonce, corruption=corruption,
                          trusted_regress=trusted_regress)
    except SpecError as e:
        return RunResult("setup_error", str(e), mode=reproducer_mode(claim))
    run_dir = tempfile.mkdtemp(prefix=f"pcg-run-r{rep}-", dir=RUN_ROOT)
    try:
        os.makedirs(os.path.join(run_dir, "results"), exist_ok=True)
        runner = os.path.join(run_dir, "runner_inner.py")
        shutil.copyfile(RUNNER, runner)
        spec_path = os.path.join(run_dir, "run.json")
        lim = limits or default_limits(spec, install)
        # the runner keeps temp_file_limit strictly below the tmpfs cap (temp_file_limit_kb)
        spec["disk_bytes"] = int(lim.disk_bytes)
        with open(spec_path, "w") as f:
            json.dump(spec, f)
        ro = [install.prefix] + ([install.regress_dir] if install.regress_dir else [])
        if spec.get("client_bindir"):                  # round r29e W5: the base's client
            ro.append(os.path.dirname(os.path.normpath(spec["client_bindir"])))
        kw = {"bins": list(SAN_BINS)} if spec["flavor"] == "san" else {}
        # round r17k: the PostgreSQL data directory stays inside: the host reads only the run's
        # records and logs (result.json, steps.out, log/, the csvlog; _keep skips data/ too)
        sb = sandbox.run([sys.executable, "-I", "-B", runner, spec_path], workdir=run_dir, ro=ro,
                         limits=lim, export_skip=EXPORT_SKIP, **kw)
        try:
            iso = isolation_spec_of(claim) if spec.get("kind") == "isolation" else None
            res = _parse(sb, run_dir, spec, iso_spec=iso)
        except UnsafeArtifact as e:
            res = RunResult("infra_error", f"run directory tampered with: {e}", mode=spec["mode"])
        res.sandbox = {"backend": sb.backend, "landlock_abi": sb.landlock_abi,
                       "limits": asdict(lim), "notes": sb.notes, "returncode": sb.returncode,
                       "limit": cap_limit(res, sb, lim),
                       "disk_hwm": getattr(sb, "disk_hwm", None),
                       "export_s": getattr(sb, "export_s", None)}
        hit = (res.evidence or {}).get("cap_hit")
        if hit and res.status == "resource":
            res.detail += f"; {hit['limit']} {cap_configured(hit['limit'], lim)}"
            if hit["limit"] == "as_bytes" and getattr(lim, "as_bytes", None) is None:
                res.detail += (" (no RLIMIT_AS on this build, a sanitizer build: the allocator "
                               "or the host refused the allocation)")
        res.wall_s = sb.wall_s
        res.calib_unsourced_ok = calib_unsourced_ok is True
        if keep_dir:
            _keep(run_dir, keep_dir)
        return res
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)


def _csv_parse(text: str, ncols: int | None = None) -> list[dict]:
    """The shared csvlog parser (oracles.csvlog_parse) when present, else the runner's own
    (same column names; runner_inner cannot import the package)."""
    fn = getattr(oracles, "csvlog_parse", None) or runner_inner.csvlog_parse
    return fn(text, CSV_RECORDS_CAP, ncols)   # round 16: raises on a window it cannot read whole


def _iso_fields(r: RunResult, d: dict, raw: bytes, spec: dict, iso_spec) -> None:
    """M2 host side: iso_output is steps.out exactly (its sha256 must be the runner's record),
    and only here is it cut into permutation blocks (specparse.split_blocks, nonce-carrying
    structure lines only)."""
    if hashlib.sha256(raw).hexdigest() != d.get("iso_sha256"):
        raise UnsafeArtifact("steps.out is not the isolationtester output the runner recorded")
    r.kind = "isolation"
    r.iso_exit = d.get("iso_exit") if isinstance(d.get("iso_exit"), int) else None
    r.iso_output = raw.decode("utf-8", "replace")
    r.iso_sha256 = d["iso_sha256"]
    r.iso_truncated = d.get("iso_truncated") is True
    r.iso_env = {k: str(v) for k, v in (d.get("iso_env") or {}).items()}
    if iso_spec is not None:
        r.perm_blocks = specparse.split_blocks(r.iso_output, iso_spec, spec["nonce"])


# Round r17k: what run_claim's sandbox does not export (a name directly under the run dir).
EXPORT_SKIP = ("data",)
# The notes every set-up run carries; sandbox_facts leaves them out.
_ROUTINE_NOTES = ("mountns=", "landlock_abi=", "unix sockets:", "socket families:", "seccomp:",
                  "udp:", "exec:", "program dirs")


def sandbox_facts(sb) -> str:
    """Round r17k: one line of the sandbox facts a lost result must carry (status, rc, export
    time, the limit that stopped the run, every note but the routine ones). It goes BEFORE the
    runner's output in the detail: readers cut details (k1_oracle keeps 500 characters)."""
    notes = [str(n) for n in (getattr(sb, "notes", None) or [])
             if not str(n).startswith(_ROUTINE_NOTES)]
    lim = getattr(sb, "limit", None)
    out = (f"sandbox {getattr(sb, 'status', None)}, rc {getattr(sb, 'returncode', None)}, "
           f"export_s {getattr(sb, 'export_s', None)}, "
           f"limit {json.dumps(lim, sort_keys=True) if lim else None}")
    return out + ("; notes: " + " | ".join(notes) if notes else "")


def _parse(sb: sandbox.SandboxResult, run_dir: str, spec: dict, iso_spec=None) -> RunResult:
    path = os.path.join(run_dir, "result.json")
    marker = f"@@pcg-result {path}"
    if sb.status in ("timeout", "resource"):
        base = RunResult(sb.status, "; ".join(sb.notes) or sb.status, mode=spec["mode"])
    elif sb.status == "setup_error":
        return RunResult("infra_error", "sandbox setup failed: " + sb.output[-2000:],
                         mode=spec["mode"])
    else:
        base = None
    raw = read_artifact(run_dir, "result.json") if marker in sb.output else None
    if raw is None:
        return base or RunResult("infra_error", f"runner wrote no result ({sandbox_facts(sb)}): "
                                 + sb.output[-2000:], mode=spec["mode"])
    d = json.loads(raw.decode("utf-8"))
    steps = [StepResult(s["index"], s["text"], s["output"], s["errors"], s["lost_connection"],
                        s.get("executed", True), s.get("sqlstate", "")) for s in d["steps"]]
    a, b = d.get("log_offsets") or [0, 0]
    log_name = f"{runner_inner.LOG_DIR}/{runner_inner.LOG_FILE}"
    log_slice = read_artifact(run_dir, log_name, a, b - a) or b""
    csv_name = d.get("csvlog") or f"{runner_inner.LOG_DIR}/{runner_inner.CSV_FILE}"
    if csv_name != f"{runner_inner.LOG_DIR}/{runner_inner.CSV_FILE}":
        raise UnsafeArtifact(f"unexpected csvlog path {csv_name!r}")
    ca, cb = d.get("csv_offsets") or [0, 0]
    csv_slice = read_artifact(run_dir, csv_name, ca, cb - ca) or b""
    steps_raw = read_artifact(run_dir, "steps.out") or b""
    log_text = log_slice.decode("utf-8", "replace")
    unreadable: list[str] = []
    # round 16b (NEW-R16-L3): every row has exactly the server's column count
    ncols = runner_inner.csv_field_count(d.get("server_version"))
    try:
        records = _csv_parse(csv_slice.decode("utf-8", "replace"), ncols)
    except ValueError as e:                 # oracles / runner_inner CsvlogUnreadable (round 16)
        records, unreadable = [], [f"steps window: {e}"]
    pids = [int(p) for p in d.get("report_backend_pids") or [] if isinstance(p, int)]
    used: set = set()
    groups = runner_inner.anchor_groups(spec.get("steps") or [])
    dropped, corr = _corroborate_errors(steps, records, d.get("anchor_token") or "", pids,
                                        used_out=used, groups=groups)
    for rec in records:
        rec["phase"] = "steps"
    declared = bool(d.get("superuser", False))
    effective = bool(d.get("superuser_effective", declared))
    r = RunResult(d["status"], d["detail"], d["setup_errors"], steps, d["variants"],
                  d["plan_guard"], d["corruption"], _cap(log_text), {}, d["server_version"],
                  hashlib.sha256(steps_raw + b"\0" + log_slice + b"\0" + csv_slice).hexdigest(),
                  mode=spec["mode"],
                  postmaster_exit=d.get("postmaster_exit"),
                  postmaster_exit_phase=d.get("postmaster_exit_phase", ""),
                  superuser=declared or effective,
                  superuser_declared=declared, superuser_effective=effective,
                  trusted_regress=bool(d.get("trusted_regress", False)
                                       and spec.get("trusted_regress")),
                  pm_pid=d.get("pm_pid"),
                  postmaster_exited_in_steps=bool(d.get("postmaster_exited_in_steps", False)),
                  csvlog=csv_name, csv_records=records,
                  report_backend_pids=pids, harness_schema=d.get("harness_schema", ""),
                  settings_absent=list(d.get("settings_absent") or []),
                  nondeterministic=dict(d.get("nondeterministic") or {}),
                  reporter_objects=(dict(d["reporter_objects"])
                                    if isinstance(d.get("reporter_objects"), dict) else None),
                  hba_lockdown=d.get("hba_lockdown") is True,
                  prefix=dict(d["prefix"]) if isinstance(d.get("prefix"), dict) else {},
                  pgtz=str(spec.get("pgtz") or ""))
    if spec.get("kind") == "isolation":
        _iso_fields(r, d, steps_raw, spec, iso_spec)
    r.evidence = oracles.scan_log(log_text)
    r.evidence["postmaster_exited_in_steps"] = r.postmaster_exited_in_steps
    r.evidence["lost_connection"] = any(s.lost_connection for s in steps)
    r.evidence["sanitizer_build"] = spec.get("flavor") == "san"
    r.evidence["uncorroborated_errors"] = dropped
    r.evidence["corroboration"] = corr
    if d.get("session_roles_unexpected"):
        r.evidence["session_roles_unexpected"] = d["session_roles_unexpected"]
    first = (r.evidence["crash"] or [""])[0]
    if r.status == "ok" and oracles.KILL_SIGNAL_RE.search(first):
        r.status = "resource"
        r.detail = "a server process was killed by a resource signal: " + first[:300]
    # D12-CAPFACT: a superuser can write the server's log files (COPY TO, ALTER SYSTEM SET
    # log_line_prefix): its server records name no cap; trusted regress runs PostgreSQL's own
    trusted = not r.superuser or r.trusted_regress
    tfl_kb = runner_inner.temp_file_limit_kb(spec.get("disk_bytes"))
    try:
        setup_recs, setup_log = _setup_window(run_dir, d, log_name, csv_name, ncols)
    except ValueError as e:                 # round 16 (NEW-R15-C1)
        setup_recs, setup_log = [], ""
        unreadable.append(f"setup window: {e}")
    unreadable += [f"runner: {p}" for p in d.get("csvlog_problems") or []
                   if isinstance(p, str)]
    if unreadable:
        # round 16 (NEW-R15-C1/C2, P4): records past the failure are unknown, so no oracle may
        # decide on the ones before it (an error dropped as uncorroborated, a crash record
        # never seen). Undecided whatever the run's status said.
        r.evidence["csvlog_unreadable"] = unreadable
        if r.status in ("ok", POSSIBLE_RESOURCE, UNCORROBORATED_CAP):
            r.status, r.detail = LOG_UNREADABLE, "log unreadable: " + unreadable[0][:400]
    # round 16b (hardening-e1.md 20.1, verify-r16 kit K2): the log files are append-only from
    # the report's view. The runner's marks (Runner.log_mark: inode, size and prefix hash) or a
    # window that ends before it starts say they were truncated or rewritten: undecided.
    if isinstance(d.get("log_sentinels"), dict):
        r.evidence["log_sentinels"] = d["log_sentinels"]
    tampered = [t for t in d.get("log_tampered") or [] if isinstance(t, str)]
    for what, start, end in (("server.log steps", a, b), ("server.csv steps", ca, cb),
                             ("server.log setup", d.get("setup_log_start"), a),
                             ("server.csv setup", d.get("setup_csv_start"), ca)):
        if type(start) is int and type(end) is int and end < start:
            tampered.append(f"{what} window ends before it starts ([{start}, {end}))")
    if tampered:
        r.evidence["log_tampered"] = tampered
        if r.status in ("ok", POSSIBLE_RESOURCE, UNCORROBORATED_CAP, LOG_UNREADABLE):
            r.status, r.detail = LOG_TAMPERED, "log tampered: " + tampered[0][:400]
    syscat = d.get("syscat") if isinstance(d.get("syscat"), dict) else None
    if syscat is not None:
        r.evidence["syscat"] = syscat
        if syscat.get("changed") is True and r.status == "ok":
            # round 16 (NEW-R15-N1): the system rows of the catalogs differ after the steps
            # (runner_inner.SYSCAT_SQL): what the server ran is not what the report's text says
            r.status = CATALOG_CHANGED
            r.detail = ("system catalog changed by the report: " +
                        str(syscat.get("detail") or "digest differs")[:300])
    hits = [setup_cap_hit(r.setup_errors, setup_recs, setup_log,
                          trusted=trusted, tfl_kb=tfl_kb),
            cap_hit(steps, dropped, records, log_text, d.get("variants"), trusted=trusted,
                    windows=_anchor_windows(records, d.get("anchor_token") or "", pids),
                    used=used, tfl_kb=tfl_kb)]
    hit = next((h for h in hits if h and h["origin"] == "server"), None) or next(
        (h for h in hits if h), None)
    if hit and r.status == "ok" and hit["origin"] == "server":
        limit, where, why = hit["limit"], hit["where"], hit["error"]
        r.status = "resource"
        if limit == "disk_bytes":
            head = (f"{disk_cap_label(getattr(sb, 'disk_hwm', None), spec.get('disk_bytes'))}"
                    f" hit: ENOSPC in {where}")
        elif limit == "as_bytes":
            head = f"address-space cap (as_bytes, RLIMIT_AS) hit: out of memory in {where}"
        else:
            head = f"{CAP_LABELS[limit]} hit in {where}"
        r.detail = head + f" ({why[:200]})"
        r.evidence["cap_hit"] = {"limit": limit, "where": where, "error": why[:300],
                                 "location": hit["location"], "source": hit["source"]}
    elif hit and r.status == "ok":
        # D11-CAP: text no server record backs. Undecided, and the gate's cap is not blamed.
        r.status = UNCORROBORATED_CAP
        r.detail = (f"uncorroborated cap text in {hit['where']} (report output or lost log; "
                    f"no allowlisted server record backs it): {hit['error'][:200]}")
        r.evidence["uncorroborated_cap"] = {"where": hit["where"], "error": hit["error"][:300],
                                            "source": hit["source"],
                                            "refused": hit.get("refused", "")}
    # round 16c (hardening-e1.md 21.2): the runner could not prove a window complete. After the
    # cap rule (a full work tmpfs is the gate's resource outcome, the log loss its symptom) and
    # before every rule that reads the window as complete (unattributed, the wide net).
    incomplete = [t for t in d.get("log_incomplete") or [] if isinstance(t, str)]
    if incomplete:
        r.evidence["log_incomplete"] = incomplete
        if r.status in ("ok", UNCORROBORATED_CAP):
            r.status, r.detail = LOG_INCOMPLETE, "log incomplete: " + incomplete[0][:400]
    # round 16b (hardening-e1.md 20.2, NEW-R16-L1, P2): the csvlog is the authority on what
    # failed; an ERROR/FATAL/PANIC record of a reporter backend that no step took makes a
    # default-mode run undecided (never an error silently dropped as uncorroborated). Regress
    # mode (trusted, output compare) and isolation runs only record them.
    un = unattributed_records(records, steps, d.get("anchor_token") or "", pids, used, groups)
    if un:
        r.evidence["unattributed_records"] = un[:20]
        if (r.status == "ok" and spec.get("mode", "default") == "default"
                and spec.get("kind", "sql") != "isolation"):
            u = un[0]
            r.status = UNATTRIBUTED
            r.detail = (f"unattributed server error: {len(un)} record(s), first {u['severity']} "
                        f"{u['sqlstate']} in {u['window']}: {u['message']}")[:500]
    if r.status == "ok":
        # round 15: the wide net (never blames the gate; only stops a decision)
        wide = possible_resource([
            ("csvlog", records), ("server log", server_log_entries(log_text, _LOG_ANY_LEVELS)),
            ("setup csvlog", setup_recs),
            ("setup server log", server_log_entries(setup_log, _LOG_ANY_LEVELS))])
        if wide:
            r.status = POSSIBLE_RESOURCE
            r.detail = (f"possible resource effect, not attributed: {wide['source']} "
                        f"{wide['severity']} record ({wide['why']}): {wide['error'][:200]}")
            r.evidence["possible_resource"] = wide
    r.excerpts = (r.evidence["crash"] + r.evidence["sanitizer"])[:20]
    for s in steps:
        for e in s.errors[:2]:
            if len(r.excerpts) < 20:
                r.excerpts.append(f"step {s.index}: {e['severity']} {e['sqlstate']} "
                                  f"{e['message']}"[:400])
    if base:
        for k in ("steps", "log_steps", "evidence", "raw_sha256", "excerpts", "superuser",
                  "superuser_declared", "superuser_effective", "trusted_regress", "pm_pid",
                  "postmaster_exited_in_steps", "csvlog", "csv_records",
                  "report_backend_pids", "harness_schema", "settings_absent",
                  "nondeterministic", "postmaster_exit", "postmaster_exit_phase", "kind",
                  "iso_exit", "iso_output", "iso_sha256", "iso_truncated", "iso_env",
                  "perm_blocks"):
            setattr(base, k, getattr(r, k))
        return base
    return r


def disk_cap_label(rep, disk_bytes) -> str:
    """Round 13 (NEW-R12-4): which work tmpfs cap an ENOSPC names. The tmpfs has a size cap
    (Limits.disk_bytes) and an inode cap (nr_inodes, sandbox.WORK_NR_INODES); ENOSPC is the
    same errno for both. PID 1's samples (disk_hwm: lowest free bytes, lowest free inodes)
    separate them only when exactly one of the two was seen at its full threshold."""
    by = isinstance(disk_bytes, int) and sandbox.hwm_full(rep, disk_bytes)
    ino = sandbox.inodes_full(rep)
    if by and not ino:
        return "work dir size cap (disk_bytes)"
    if ino and not by:
        return "work dir inode cap (nr_inodes)"
    return "work dir cap (bytes or inodes)"


def cap_looks(sqlstate: str, message: str) -> str | None:
    """The cap an error's TEXT names (a Limits field), or None: SQLSTATE 53100 / 53200, or a
    disk errno at the end of a file-access message template (first line). Text alone never
    blames the gate's cap (D12-CAPFACT): it only makes the run undecided."""
    if sqlstate in CAP_HIT_SQLSTATES:
        return CAP_HIT_SQLSTATES[sqlstate]
    first = _first_line(message)
    if sqlstate == "53400" and TEMP_FILE_LIMIT_RE.fullmatch(first):
        return "temp_file_limit"
    if sqlstate == "53300" and first in CONNECTION_CAP_MESSAGES:
        return "max_connections"
    if CAP_HIT_DISK_RE.match(_first_line(message)):
        return "disk_bytes"
    return None



def cap_site(sqlstate: str, message: str, location: str,
             multiline: bool = False, tfl_kb: int | None = None) -> tuple[str | None, str]:
    """(limit, '') when one server record says the gate's cap was hit (D12-CAPFACT b), else
    (None, why not): SQLSTATE 53100 / 53200, a single-line message (53200: exactly the
    allocators' "out of memory"), a location that parses as "<function>, <file>.c:<line>"
    and names a CAP_SITES ereport site. Relays (fdw, dblink), lock / predicate / dsm sites
    and an unparseable location are refused (F2, NEW-V11-1, F3b)."""
    lim = CAP_HIT_SQLSTATES.get(sqlstate or "") or GUC_CAP_SQLSTATES.get(sqlstate or "")
    if lim is None:
        return None, f"SQLSTATE {sqlstate or 'none'} is not 53100/53200/53300/53400"
    msg = str(message or "")
    if multiline or "\n" in msg or "\r" in msg:
        return None, "message is not a single line"
    m = _C_LOCATION_RE.fullmatch(str(location or ""))
    if not m:
        return None, f"location {str(location or '')[:80]!r} does not parse as a C location"
    site = (m.group("file"), m.group("func"))
    if site not in CAP_SITES[sqlstate]:
        return None, f"location {site[1]}, {site[0]} is not an allowlisted {sqlstate} site"
    want = CAP_SITE_MESSAGE.get(sqlstate)
    if want is not None and msg != want:
        return None, f"a {sqlstate} site with message {msg[:60]!r}, not {want!r}"
    if sqlstate == "53400":
        m = TEMP_FILE_LIMIT_RE.fullmatch(msg)
        if not m:
            return None, f"a 53400 site with message {msg[:60]!r}, not temp_file_limit's"
        if tfl_kb is not None and int(m.group(1)) != tfl_kb:
            return None, (f"temp_file_limit {m.group(1)}kB in the record is not the gate's "
                          f"{tfl_kb}kB")
    if sqlstate == "53300" and msg not in CONNECTION_CAP_MESSAGES:
        return None, f"a 53300 site with message {msg[:60]!r}, not the connection cap's"
    return lim, ""


def cap_configured(limit: str, lim) -> object:
    """The configured value of a cap for the verdict note: a sandbox.Limits field, or (round
    14) the GUC the runner derives (temp_file_limit) or writes (max_connections)."""
    if limit == "temp_file_limit":
        return (f"{runner_inner.temp_file_limit_kb(getattr(lim, 'disk_bytes', None))}kB (half "
                "of disk_bytes)")
    if limit == "max_connections":
        # round 15 (r14 server 3b): max_connections and the reserved-slot settings are
        # reserved (runner_inner.RESERVED_SETTINGS), so the server runs with the gate's 40
        return GATE_MAX_CONNECTIONS
    return getattr(lim, limit, None)


def server_log_entries(log_text: str, levels: tuple = _SEVERE) -> list[dict]:
    """ERROR/FATAL/PANIC entries (round 15: or the given levels) of a server-log slice (stderr
    format, the runner's verbose log): severity, sqlstate, message (first line), pid,
    multiline (the message went on in tab-led lines, elog.c append_with_tabs) and the location
    of the entry's LOCATION line ('' when the entry has none, e.g. a log written without
    verbose locations)."""
    lines = runner_inner.text_lines(log_text)       # round 16b: "\n" only (NEW-R16-L2)
    out = []
    rx = _LOG_SEVERE_RE if levels == _SEVERE else re.compile(
        r"^(\S+ \S+ \S+ \[\d+\] )(" + "|".join(levels) + r"):  (?:([0-9A-Z]{5}): )?(.*)$")
    for i, ln in enumerate(lines):
        m = rx.match(ln)
        if not m or runner_inner.has_other_break(ln):    # round 16b: one line, one unit
            continue
        prefix, loc = m.group(1), ""
        multi = i + 1 < len(lines) and lines[i + 1].startswith("\t")
        for nxt in lines[i + 1:]:
            if runner_inner.has_other_break(nxt):
                break
            if nxt.startswith("\t"):
                continue
            if not nxt.startswith(prefix):
                break
            tag, _, rest = nxt[len(prefix):].partition(":  ")
            if tag == "LOCATION":
                loc = rest.strip()
                break
            if tag not in _LOG_ENTRY_TAGS:
                break
        pid = re.search(r"\[(\d+)\] $", prefix)
        out.append({"severity": m.group(2), "sqlstate": m.group(3) or "",
                    "message": m.group(4), "location": loc, "multiline": multi,
                    "pid": int(pid.group(1)) if pid else 0})
    return out


def resource_record(sqlstate: str, message: str, location: str) -> str:
    """Round 15 (wide net): why one server record reports a resource failure, or ""."""
    if runner_inner.location_is_pl(str(location or "").strip()):
        return ""
    code, first = str(sqlstate or ""), _first_line(message)
    if code in RESOURCE_SQLSTATES:
        return f"SQLSTATE {code}"
    if RESOURCE_ERRNO_RE.search(first):
        return "a resource errno"
    if RESOURCE_SUFFIX_RE.search(first):
        return "an out-of-memory message"
    if code in RESOURCE_TEXT_CODES and RESOURCE_TEXT_RE.search(first):
        return "a resource message"
    return ""


def possible_resource(groups: list) -> dict | None:
    """The first record of groups [(source, records)] that resource_record names, as
    {"source", "severity", "error", "location", "why"}, or None."""
    for source, recs in groups:
        for rec in recs:
            if str(rec.get("severity") or "") not in _LOG_ANY_LEVELS:
                continue            # NOTICE / INFO / DEBUG: no resource site reports there
            why = resource_record(rec.get("sqlstate") or "", rec.get("message") or "",
                                  rec.get("location") or "")
            if why:
                err = f"{rec.get('sqlstate') or ''} {_first_line(rec.get('message'))}".strip()
                return {"source": source, "severity": str(rec.get("severity") or ""),
                        "error": err[:300], "location": str(rec.get("location") or "")[:200],
                        "why": why}
    return None


def _same_error(e: dict, rec: dict) -> bool:
    """Same severity, SQLSTATE (when e has one) and first message line (when e has one)."""
    if rec.get("severity") not in _SEVERE or rec.get("severity") != e.get("severity"):
        return False
    if e.get("sqlstate") and (rec.get("sqlstate") or "") != e["sqlstate"]:
        return False
    msg = _first_line(e.get("message"))
    return not msg or _first_line(rec.get("message")) == msg


def _server_hit(sources: list, trusted: bool,
                tfl_kb: int | None = None) -> tuple[dict | None, dict | None]:
    """(first record that passes cap_site, first cap-looking record that does not), each as
    (source, rec, limit, why) -- the second for the uncorroborated path."""
    good = bad = None
    for source, recs in sources:
        for rec in recs:
            if rec.get("severity") not in _SEVERE:
                continue
            looks = cap_looks(rec.get("sqlstate") or "", rec.get("message") or "")
            lim, why = cap_site(rec.get("sqlstate") or "", rec.get("message") or "",
                                (rec.get("location") or ""), bool(rec.get("multiline")),
                                tfl_kb)
            if lim and "csvlog" not in source:
                # round 16b (NEW-R16-L2): only a csvlog record names the gate's cap (csv quoting
                # cannot be forged by a message); a stderr-log entry is at most uncorroborated
                lim, why = None, ("a stderr-log entry: only a csvlog record names the gate's "
                                  "cap")
            if lim and not trusted:
                lim, why = None, ("a superuser run: the reporter can write the server's log "
                                  "files, so no record of it names the gate's cap")
            if lim and good is None:
                good = (source, rec, lim, "")
            elif looks and lim is None and bad is None and not runner_inner.location_is_pl(
                    (rec.get("location") or "").strip()):
                bad = (source, rec, looks, why)
    return good, bad


def _excused(e: dict, side_label: str | None, records: list[dict],
             windows: dict | None, used: set) -> bool:
    """F3: a text is the report's own PL error only by RECORD IDENTITY: a PL record (RAISE,
    ASSERT, a handler) of a reporter backend inside the anchor window of the very block that
    printed the text (a differential side's own 'v<name>' block), same severity, SQLSTATE and
    first line, not taken by another error, one record per text, in order. A dropped psql error
    of a step is never excused: its own window has no free matching record (the
    corroboration would have kept it), and any other record is another error's."""
    if side_label is None or not windows:
        return False
    for k in windows.get(side_label, []):
        rec = records[k]
        if k in used or not runner_inner.location_is_pl((rec.get("location") or "").strip()):
            continue
        if _same_error(e, rec):
            used.add(k)
            return True
    return False


def cap_hit(steps: list[StepResult], dropped: list[dict], records: list[dict],
            log_text: str, variants: dict | None = None, *, trusted: bool = True,
            windows: dict | None = None, used: set | None = None,
            tfl_kb: int | None = None) -> dict | None:
    """The cap hit of the steps window (D12-CAPFACT), or None.
    {"origin": "server", ...}: a csvlog record (any pid) or a server-log entry that passes
    cap_site, in a run whose logs the reporter cannot write (trusted).
    {"origin": "uncorroborated", ...}: no such record, but something that looks like a cap
    (cap_looks): a record that cap_site refuses (non-PL), a dropped psql error of a step, an
    error of a differential side not excused by record identity (_excused), or a record
    without a location. Keys: origin, limit, where, error, location, source, refused."""
    logrecs = server_log_entries(log_text)
    good, bad = _server_hit([("csvlog", records), ("server log", logrecs)], trusted, tfl_kb)
    if good:
        source, rec, lim, _ = good
        loc = (rec.get("location") or "").strip()
        why = f"{rec.get('sqlstate') or ''} {_first_line(rec.get('message'))}".strip()
        msg = _first_line(rec.get("message"))[:120]
        where = next((f"step {s.index}" for s in steps if msg and msg in (s.output or "")),
                     None)
        if where is None:
            pat = _CAP_TEXT_RE[lim]
            where = next((f"step {s.index}" for s in steps if pat.search(s.output or "")),
                         "the steps")
        return {"origin": "server", "limit": lim, "where": where, "error": why,
                "location": loc, "source": source, "refused": ""}
    taken = set(used or ())
    texts = []
    if bad:
        source, rec, lim, refused = bad
        texts.append(("the steps", rec, f"{source} record ({refused})", None))
    texts += [(f"step {d.get('step')}", d, "dropped psql error", None) for d in dropped]
    for name in sorted(variants or {}):
        side = (variants or {}).get(name)
        if not isinstance(side, dict):
            continue
        errs = runner_inner.parse_errors(str(side.get("raw") or ""))
        m = _SIDE_ERR_RE.match(str(side.get("error") or ""))
        if m and not errs:
            errs.append({"severity": "ERROR", "sqlstate": m.group(1), "message": ""})
        texts += [(f"differential side {name}", e, "differential side", f"v{name}")
                  for e in errs]
        m2 = _SIDE_ERR_RE.match(str(side.get("error2") or ""))
        if m2:
            texts.append((f"differential side {name}",
                          {"severity": "ERROR", "sqlstate": m2.group(1), "message": ""},
                          "differential side", f"v{name}.2"))
    texts += [("the steps", rec, f"{src} record without a location", None)
              for src, recs in (("csvlog", records), ("server log", logrecs)) for rec in recs
              if not (rec.get("location") or "").strip()]
    for where, e, source, label in texts:
        if e.get("severity") not in _SEVERE:
            continue
        lim = cap_looks(e.get("sqlstate") or "", e.get("message") or "")
        if not lim or _excused(e, label, records, windows, taken):
            continue
        why = f"{e.get('sqlstate') or ''} {_first_line(e.get('message'))}".strip()
        return {"origin": "uncorroborated", "limit": lim, "where": where, "error": why,
                "location": (e.get("location") or "") if "record (" in source else "",
                "source": source, "refused": source.partition("(")[2].rstrip(")")}
    return None


def _setup_window(run_dir: str, d: dict, log_name: str, csv_name: str,
                  ncols: int | None = None) -> tuple[list, str]:
    """(csvlog records, server-log text) of the setup window: from the offsets Runner.setup
    recorded at its start to the start of the steps window. Empty when an end is missing (a
    runner from before round 11, or no steps window)."""
    out = []
    for name, start, offs in ((csv_name, d.get("setup_csv_start"), d.get("csv_offsets")),
                              (log_name, d.get("setup_log_start"), d.get("log_offsets"))):
        end = (offs or [None])[0]
        if type(start) is not int or type(end) is not int or not 0 <= start <= end:
            out.append("")
            continue
        data = read_artifact(run_dir, name, start, end - start) or b""
        out.append(data.decode("utf-8", "replace"))
    return _csv_parse(out[0], ncols), out[1]


def setup_cap_hit(setup_errors: list[dict], records: list[dict], log_text: str, *,
                  trusted: bool = True, tfl_kb: int | None = None) -> dict | None:
    """The cap hit of the setup window (round 11 setup-caphit.patch, F7, under D12-CAPFACT), in
    cap_hit's shape, or None. Under setup_policy 'record' the run goes on after a setup error,
    so a setup item that hit the run's own cap let the steps run on what was left ('fatal' is
    already setup_error). Facts and the allowlist only: origin 'server' from a setup-window
    record that passes cap_site; else 'uncorroborated' from a setup psql error, a refused
    record or a record without a location that looks like a cap. The setup has no anchors, so
    no setup text is ever excused by a PL record (F3: never by text alone). 'where' is
    setup[k] (the item whose error carries the record's message) or 'the setup'."""
    errs = [e for e in setup_errors or [] if isinstance(e, dict)]
    logrecs = server_log_entries(log_text)
    good, bad = _server_hit([("setup csvlog", records), ("setup server log", logrecs)],
                            trusted, tfl_kb)
    if good:
        source, rec, lim, _ = good
        msg = _first_line(rec.get("message"))
        where = next((f"setup[{e.get('item', '?')}]" for e in errs
                      if msg and _first_line(e.get("message")) == msg), "the setup")
        return {"origin": "server", "limit": lim, "where": where,
                "error": f"{rec.get('sqlstate') or ''} {msg}".strip(),
                "location": (rec.get("location") or "").strip(), "source": source,
                "refused": ""}
    texts = []
    if bad:
        source, rec, _lim, refused = bad
        texts.append(("the setup", rec, f"{source} record ({refused})"))
    texts += [(f"setup[{e.get('item', '?')}]", e, "setup psql error") for e in errs]
    texts += [("the setup", rec, f"{src} record without a location")
              for src, recs in (("setup csvlog", records), ("setup server log", logrecs))
              for rec in recs if not (rec.get("location") or "").strip()]
    for where, e, source in texts:
        if e.get("severity") not in _SEVERE:
            continue
        lim = cap_looks(e.get("sqlstate") or "", e.get("message") or "")
        if not lim:
            continue
        why = f"{e.get('sqlstate') or ''} {_first_line(e.get('message'))}".strip()
        return {"origin": "uncorroborated", "limit": lim, "where": where, "error": why,
                "location": "", "source": source,
                "refused": source.partition("(")[2].rstrip(")")}
    return None


def cap_limit(res: "RunResult", sb, lim) -> dict | None:
    """SandboxResult.limit, or the cap a server error says was hit (cap_hit), with its
    configured value (D10-ENOSPC: the verdict note names disk_bytes)."""
    if getattr(sb, "limit", None):
        return sb.limit
    hit = (res.evidence or {}).get("cap_hit")
    if not hit:
        return None
    return {"name": hit["limit"], "configured": cap_configured(hit["limit"], lim),
            "observed": {"reported_by": f"server error in {hit['where']}: {hit['error']}"},
            "phase": "run"}


def _first_line(text) -> str:
    return str(text or "").split("\n", 1)[0].rstrip()


def _anchor_windows(records: list[dict], token: str, pids: list[int]) -> dict:
    """{anchor label: [record index]}: the ERROR/FATAL/PANIC records of the reporter's
    backends (pids) that follow each anchor of this run, up to the next anchor."""
    pidset = set(pids)
    windows: dict = {}
    cur = None
    for k, rec in enumerate(records):
        if rec.get("pid") not in pidset:
            continue
        label = runner_inner.anchor_label(rec, token)
        if label is not None:
            cur = label
            windows.setdefault(cur, [])
            continue
        if cur is not None and rec.get("severity") in runner_inner._SEVERE:
            windows[cur].append(k)
    return windows


def unattributed_records(records: list[dict], steps: list, token: str, pids: list[int],
                         used: set, groups: list[int] | None = None) -> list[dict]:
    """Round 16b (hardening-e1.md 20.2, P2): every ERROR/FATAL/PANIC record of a reporter
    backend (pids) in the steps window must be attributed: taken by a step's psql error
    (_corroborate_errors, `used`), inside the anchor window of a differential session (a label
    other than s<i>: that session printed it, run.cap_hit judges it), or inside the window of a
    step whose connection was lost (the client could not print it). Any other record is
    unattributed: an error psql printed in a form the corroboration did not match (NEW-R16-L1:
    a message with chr(13)), an error the report kept from psql, or an error of a harness
    statement in the steps session. [{index, severity, sqlstate, message, window, pid}]"""
    pidset = set(pids)
    # round r18d: a step without an anchor of its own (runner_inner.anchor_groups) lost its
    # connection inside the window of the step that opened it
    lost = {f"s{_group_of(s.index, groups)}" for s in steps
            if getattr(s, "lost_connection", False)}
    out, cur = [], None
    for k, rec in enumerate(records):
        if rec.get("pid") not in pidset:
            continue
        label = runner_inner.anchor_label(rec, token)
        if label is not None:
            cur = label
            continue
        if rec.get("severity") not in _SEVERE or k in used:
            continue
        if cur is not None and (not re.fullmatch(r"s\d+", cur) or cur in lost):
            continue
        out.append({"index": k, "severity": rec.get("severity"),
                    "sqlstate": rec.get("sqlstate") or "",
                    "message": _first_line(rec.get("message"))[:300],
                    "window": f"step {cur[1:]}" if cur else "the steps session before step 0",
                    "pid": rec.get("pid")})
    return out


def _group_of(i: int, groups: list[int] | None) -> int:
    """The step whose anchor opens step i's window (runner_inner.anchor_groups); i itself
    when no grouping is known."""
    return groups[i] if groups and 0 <= i < len(groups) else i


def _corroborate_errors(steps: list[StepResult], records: list[dict], token: str,
                        pids: list[int], used_out: set | None = None,
                        groups: list[int] | None = None) -> tuple[list[dict], dict]:
    """Keep a parsed psql error only if the csvlog backs it (see the module docstring).
    Returns (dropped errors, {"anchored": [...], "unanchored": [...]} step indexes). A step
    whose anchor is missing (a superuser step can stop statement logging), or whose window has
    no closing anchor while a later step exists (a step that swallowed the next anchor), is
    matched against the records no anchored step used, and is reported as unanchored.
    Round r18d: a step that re-sends psql's previous query has no anchor of its own (groups,
    runner_inner.anchor_groups) and shares the window of the step that opened it; that window
    is closed by the next anchor sent, wherever it is."""
    pidset = set(pids)
    windows = _anchor_windows(records, token, pids)
    used: set = set() if used_out is None else used_out
    dropped: list = []
    corr = {"anchored": [], "unanchored": []}
    last = max((s.index for s in steps), default=-1)

    heads = sorted({_group_of(s.index, groups) for s in steps})

    def closed(i: int) -> bool:
        g = _group_of(i, groups)
        nxt = next((h for h in heads if h > g), None)
        return f"s{g}" in windows and (nxt is None or f"s{nxt}" in windows)

    order = [s for s in steps if closed(s.index)] + [s for s in steps if not closed(s.index)]
    every = [k for k, rec in enumerate(records)
             if rec.get("pid") in pidset and rec.get("severity") in runner_inner._SEVERE]
    for s in order:
        anchored = closed(s.index)
        if s.errors or anchored:
            corr["anchored" if anchored else "unanchored"].append(s.index)
        pool = windows[f"s{_group_of(s.index, groups)}"] if anchored else every
        kept = []
        for e in s.errors:
            hit = None
            for k in pool:
                rec = records[k]
                if k in used or rec.get("severity") != e.get("severity"):
                    continue
                if e.get("sqlstate") and rec.get("sqlstate") != e["sqlstate"]:
                    continue
                if _first_line(rec.get("message")) != (e.get("message") or "").rstrip():
                    continue
                hit = k
                break
            if hit is None:
                dropped.append({"step": s.index, **e})
                continue
            used.add(hit)
            rec = records[hit]
            e = dict(e, pid=rec.get("pid"), location=rec.get("location", ""),
                     sqlstate=e.get("sqlstate") or rec.get("sqlstate", ""))
            e["reporter_made"] = runner_inner.location_is_pl(rec.get("location", ""))
            if not anchored:
                e["corroboration"] = "unanchored"
            kept.append(e)
        s.errors = kept
    corr["anchored"].sort()
    corr["unanchored"].sort()
    return dropped, corr


def _keep(run_dir: str, keep_dir: str) -> None:
    """Copy the regular files of the run directory and of its log/ (never through a
    symlink); log/server.log and log/server.csv land as server.log and server.csv."""
    os.makedirs(keep_dir, exist_ok=True)
    logdir = os.path.join(run_dir, runner_inner.LOG_DIR)
    for name in (runner_inner.LOG_FILE, runner_inner.CSV_FILE):
        try:
            data = read_artifact(logdir, name) if os.path.isdir(logdir) else None
        except UnsafeArtifact:
            data = None
        if data is not None:
            with open(os.path.join(keep_dir, name), "wb") as f:
                f.write(data)
    for name in os.listdir(run_dir):
        if name in ("data", runner_inner.LOG_DIR):
            continue
        try:
            data = read_artifact(run_dir, name)
        except (UnsafeArtifact, IsADirectoryError):
            continue
        if data is not None:
            with open(os.path.join(keep_dir, name), "wb") as f:
                f.write(data)
    # round r18: the schedule prefix's outputs (one file per replayed test) under prefix/
    pdir = os.path.join(run_dir, "prefix")
    if os.path.isdir(pdir) and not os.path.islink(pdir):
        os.makedirs(os.path.join(keep_dir, "prefix"), exist_ok=True)
        for name in os.listdir(pdir):
            try:
                data = read_artifact(pdir, name)
            except (UnsafeArtifact, IsADirectoryError):
                continue
            if data is not None:
                with open(os.path.join(keep_dir, "prefix", name), "wb") as f:
                    f.write(data)


# ------------------------------------------------------------------ round r29e W6: suites
# design-e2 6.6 with decisions (d) and (e) of hard/r29e/diseno-r29e.md section 7: one selected
# suite runs on one side in its own cluster (runner kind "suite"); the base's own sql/specs,
# unguarded as the r18 prefix replay; the host judges (suites.judge), never the runner.
CORE_REGRESS = "src/test/regress"
CORE_ISOLATION = "src/test/isolation"
SUITE_ASSETS_DIR = "suite-assets"
SUITE_LIMITS = dict(wall_s=3000.0, cpu_s=3600, disk_bytes=4 << 30, mem_bytes=6 << 30,
                    rss_bytes=4 << 30, nproc=512, out_bytes=8 << 20)
SUITE_OUT_CAP = 8 << 20
_SUITE_DIR_RE = re.compile(r"^(?:src/test/(?:regress|isolation)|contrib/[A-Za-z0-9_]{1,64}"
                           r"|src/test/modules/[A-Za-z0-9_]{1,64})$")
_MK_ASSIGN = re.compile(r"^([A-Z_]+)\s*(\+?=|:=)\s*(.*)$")
_MK_SUPPORTED_OPTS = ("--temp-config=", "--load-extension=")


def suite_assets(base_sha: str, d: str, *, origin: str | None = None) -> str:
    """$PCG_HOME/suite-assets/<base>/<d with '/' as '__'>: `git archive <base> -- <d>`
    extracted once (trusted: a published commit of the origin), then left read-only. Core
    regress uses the install's regress dir instead (it holds the built data files)."""
    import subprocess
    import tarfile
    from . import builds
    if not re.fullmatch(r"[0-9a-f]{40}", base_sha or "") or not _SUITE_DIR_RE.match(d):
        raise SpecError(f"suite assets: bad base or dir {d[:80]!r}")
    dest = builds._p(SUITE_ASSETS_DIR, base_sha, d.replace("/", "__"))
    if os.path.isdir(dest):
        return os.path.join(dest, d)
    tmp = dest + f".tmp-{secrets.token_hex(4)}"
    os.makedirs(tmp)
    try:
        r = subprocess.run(["git", "-C", origin or builds._origin(), "archive", "--format=tar",
                            base_sha, "--", d], capture_output=True, timeout=300)
        if r.returncode != 0:
            raise SpecError(f"suite assets: git archive {d}: "
                            f"{r.stderr.decode(errors='replace')[:200]}")
        import io
        with tarfile.open(fileobj=io.BytesIO(r.stdout)) as tf:
            for mbr in tf.getmembers():
                if not (mbr.isfile() or mbr.isdir()) or mbr.name.startswith("/") \
                        or ".." in mbr.name.split("/"):
                    continue
                tf.extract(mbr, tmp, set_attrs=False, filter="data")
        for root, dirs, files in os.walk(tmp):
            for n in files:
                os.chmod(os.path.join(root, n), 0o444)
        os.rename(tmp, dest)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return os.path.join(dest, d)


def makefile_vars(text: str) -> dict:
    """VAR = value / VAR += value of a (base, trusted) PGXS Makefile, continuations joined.
    Only the plain assignments; nothing is expanded except $(top_srcdir)/$(srcdir) later."""
    out: dict[str, str] = {}
    joined = re.sub(r"\\\n", " ", text)
    for line in joined.split("\n"):
        mt = _MK_ASSIGN.match(line.strip())
        if not mt:
            continue
        k, op, v = mt.group(1), mt.group(2), " ".join(mt.group(3).split())
        out[k] = (out.get(k, "") + " " + v).strip() if op == "+=" else v
    return out


def suite_plan(suite: dict, *, base_sha: str, regress_dir: str | None,
               origin: str | None = None) -> dict:
    """What one selected suite runs (runner spec "suite" without its assets path), or
    {"not_run": why}. core regress: the base parallel_schedule (pg_regress groups,
    max_concurrent 20), sql from the install's regress dir. core isolation: the base
    isolation_schedule, serial, specs from git at the base. contrib/<m>, src/test/modules/<m>:
    the base Makefile's REGRESS / ISOLATION lists, serial, db contrib_regression, its
    --temp-config file and --load-extension names (any other REGRESS_OPTS option: NOT RUN).
    A patch_tests group (tests the patch adds) is planned by the caller from P."""
    d, kind = suite.get("dir") or "", suite.get("kind")
    if kind == "tap":
        return {"not_run": "no_loopback_profile"}
    if kind not in ("regress", "isolation") or not _SUITE_DIR_RE.match(d):
        return {"not_run": "harness_unsupported"}
    if d == CORE_REGRESS and kind == "regress":
        if not regress_dir:
            return {"not_run": "no_regress_assets"}
        with open(os.path.join(regress_dir, PREFIX_SCHEDULE)) as f:
            groups = schedule_groups(f.read())
        return {"engine": "regress", "groups": groups, "db": "regression",
                "max_concurrent": PREFIX_MAX_CONCURRENT, "assets": regress_dir,
                "temp_config": "", "load_extensions": []}
    assets = suite_assets(base_sha, d, origin=origin)
    if d == CORE_ISOLATION:
        with open(os.path.join(assets, "isolation_schedule")) as f:
            groups = [[t] for g in schedule_groups(f.read()) for t in g]
        return {"engine": "isolation", "groups": groups, "db": "isolation_regression",
                "max_concurrent": 1, "assets": assets, "temp_config": "",
                "load_extensions": []}
    try:
        with open(os.path.join(assets, "Makefile")) as f:
            mk = makefile_vars(f.read())
    except OSError:
        return {"not_run": "harness_unsupported"}
    names = (mk.get("REGRESS" if kind == "regress" else "ISOLATION") or "").split()
    if not names:
        return {"not_run": "harness_unsupported"}
    temp, exts = "", []
    for opt in (mk.get("REGRESS_OPTS", "") + " " + mk.get("ISOLATION_OPTS", "")).split():
        if opt.startswith("--temp-config="):
            rel = opt.split("=", 1)[1].replace("$(top_srcdir)/", "").replace(
                "$(srcdir)/", d + "/")
            if not rel.startswith(d + "/") or ".." in rel.split("/"):
                return {"not_run": "harness_unsupported"}
            with open(os.path.join(assets, rel[len(d) + 1:])) as f:
                temp += f.read() + "\n"
        elif opt.startswith("--load-extension="):
            exts.append(opt.split("=", 1)[1])
        elif opt.startswith("--dbname=") or opt == "--use-existing":
            continue
        else:
            return {"not_run": "harness_unsupported"}
    return {"engine": kind, "groups": [[t] for t in names], "db": "contrib_regression",
            "max_concurrent": 1, "assets": assets, "temp_config": temp,
            "load_extensions": exts}


def run_suite(install, plan: dict, *, rep: int = 0, keep_dir: str | None = None,
              limits: sandbox.Limits | None = None) -> dict:
    """One suite on one install (server = install; client = the base's for an untrusted
    install, run.client_spec). Returns {"status", "detail", "outputs": {test: bytes},
    "record": the runner's suite record, "server_version"}. Outputs are untrusted bytes for
    the host's judge (suites.judge); nothing is judged here."""
    nonce = secrets.token_hex(8)
    flavor = getattr(install, "flavor", "cassert")
    rd = getattr(install, "regress_dir", None)
    spec = {"nonce": nonce, "bindir": install.bindir, "regress_dir": rd, "flavor": flavor,
            "mode": "regress", "kind": "suite", "setup": [], "steps": [], "settings": {},
            "extensions": [], "timeout_s": 60.0, "differential": None, "corruption": False,
            "env": dict(SAN_ENV) if flavor == "san" else {}, "superuser": True,
            "trusted_regress": True, "suite": dict(plan)}
    try:
        spec["pgtz"] = regress_pgtz(rd)
        cl = client_spec(install)
    except SpecError as e:
        return {"status": "setup_error", "detail": str(e), "outputs": {}, "record": None}
    if cl:
        spec.update(cl)
    elif plan.get("engine") == "isolation":
        spec["isolationtester"] = install.isolationtester
    run_dir = tempfile.mkdtemp(prefix=f"pcg-suite-r{rep}-", dir=RUN_ROOT)
    try:
        runner = os.path.join(run_dir, "runner_inner.py")
        shutil.copyfile(RUNNER, runner)
        spec_path = os.path.join(run_dir, "run.json")
        lim = limits or sandbox.Limits(**SUITE_LIMITS)
        if flavor == "san":
            lim.as_bytes = None
        spec["disk_bytes"] = int(lim.disk_bytes)
        with open(spec_path, "w") as f:
            json.dump(spec, f)
        ro = [install.prefix] + ([rd] if rd else []) + [plan["assets"]]
        if spec.get("client_bindir"):
            ro.append(os.path.dirname(os.path.normpath(spec["client_bindir"])))
        sb = sandbox.run([sys.executable, "-I", "-B", runner, spec_path], workdir=run_dir,
                         ro=ro, limits=lim, export_skip=EXPORT_SKIP)
        raw = read_artifact(run_dir, "result.json") if "@@pcg-result" in (sb.output or "") \
            else None
        res = json.loads(raw) if raw else None
        outputs = {}
        sdir = os.path.join(run_dir, "suite")
        for g in plan.get("groups") or []:
            for t in g:
                b = read_artifact(run_dir, os.path.join("suite", t + ".out")) \
                    if os.path.isdir(sdir) else None
                if b is not None:
                    outputs[t] = b[:SUITE_OUT_CAP]
        if keep_dir:
            os.makedirs(keep_dir, exist_ok=True)
            with open(os.path.join(keep_dir, f"suite-r{rep}.json"), "w") as f:
                json.dump({"result": res, "sandbox_status": sb.status}, f, indent=1)
        if res is None:
            return {"status": "infra_error", "detail": f"sandbox {sb.status}: no result.json",
                    "outputs": outputs, "record": None}
        return {"status": res.get("status"), "detail": res.get("detail", "")[:2000],
                "outputs": outputs, "record": res.get("suite"),
                "server_version": res.get("server_version", "")}
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)
