# pg_claim_gate E1 — implementation spec (internal, not published)

Read first: `contract.md` (the law), `claim.schema.json`, `pg_claim_gate/sandbox.py` (done, 13/13
negative controls in `tests/test_sandbox.py`; do not weaken it). Python 3.15 stdlib only, no pip.
Everything published is English, PostgreSQL License, never names internal tools.
Lines <= 100 columns.

## Measured facts you must not re-learn the hard way

- Every Bash is an "acto" with a hard 900 s cap: pass explicit timeouts; long jobs are launched
  detached as `(bash x.sh > log 2>&1 &)` and checked later. Never `pkill -f` (kill by PID).
- A command line that CONTAINS a marker string matches `pgrep -f`/`/proc/*/cmdline` scans of that
  marker (the acto wrapper carries the full command text). Tests exclude their own ancestors.
- `git fetch`/`git clone` typed in the Bash command text goes to a valve that cannot see ~/lab-pg;
  inside a script it runs fine. Never fetch from the network.
- Source of truth for PG history: `~/Proyectos/postgresql` (full clone, refs fresh 2026-11-05, its
  .git is read-only from here: use `git clone --shared --no-checkout` into ~/lab-pg, or
  `rev_arbol`). `~/lab-pg/v3P-master` is shallow (root 2024-06-16) and its back-branch refs are
  from 11-03: do not use it as SRC.
- gcc 16 defaults to C23. Master commits before bc5a4dfcf7 (2024-11-25) and the back-branch
  equivalents (REL_14 e0874080c4, REL_15 94817d9d94, REL_16 0f6d902308, REL_17 0813a5e691) need
  CFLAGS `-std=gnu17` (c.h bool typedef fails under C23). Rule: add -std=gnu17 iff `configure`
  at that sha contains "checking for stdbool.h that conforms to C99"; or force gnu17 for all
  shas older than those fixes. Record which in the flags.
- No system ccache; `compila` falls back to carriles/bin/ccache. The shared ~/.cache/ccache is
  full (5G): use `CARRILES_CCACHE_DIR=$HOME/lab-pg/report-gate/ccache` and `ccache -M 40G` once.
- `compila` has 2 slots; a 3rd waits. Builds go through `compila -j8`-style calls (see revlib).
- Sandbox has no mount ns: "read-only install" and "PGDATA in tmpfs" come from Landlock + a run
  dir under /dev/shm. No TCP at all inside (Landlock): `listen_addresses=''`, unix socket in the
  run dir. Use `dynamic_shared_memory_type=mmap` (posix shm would need /dev/shm write access).
- ASan postgres dies under any RLIMIT_AS: use `Limits(as_bytes=None)` for the san flavour (the
  RSS watchdog still applies).
- Ports: inside the sandbox the port only names the socket file; use 5432 everywhere.
- Crash formats: 14/15 print `TRAP: FailedAssertion("...")`, newer `TRAP: failed Assert("...")`;
  18+ log `client backend (PID n) was terminated by signal`, older `server process (PID n) ...`.
- REL_14 has no `src/test/regress/sql/test_setup.sql` (uses input/*.source).

## Layout

```
report-gate/
  pg_claim_gate/
    sandbox.py        DONE
    runner_inner.py   A: trusted script that runs INSIDE the sandbox (stdlib only)
    run.py            A: host side: prepare run dir, call sandbox.run, parse result.json
    oracles.py        A: pure functions: (claim, RunResult) -> OracleOutcome
    psqlguard.py      A: meta-command allowlist for report SQL
    builds.py         B: content-addressed installs
    verify.py         D: claim -> builds -> N reps -> verdicts -> claimed vs measured
    verdict.py        D: verdict.json / verdict.md writers, rerun
    cli.py            D: `pg_claim_gate check|rerun|matrix|build`
  bin/pg_claim_gate   D: `exec python3 -I -m pg_claim_gate.cli "$@"` with PYTHONPATH set
  calib/k1_build.py   C: K1 claim extraction (pre-registered sample)
  calib/k1_run.py     E: K1 calibration run + report
  calib/k3_build.py   E: K3 mutants
  calib/k3_run.py     E: K3 run + per-class report
  tests/              unittest suites per module
```

State outside the repo: `~/lab-pg/report-gate/{arboles,inst,ccache,runs,locks}`.

## A. run.py / runner_inner.py / oracles.py

```python
# run.py
@dataclass
class StepResult:
    index: int
    text: str              # the statement as given
    output: str            # rendered output (mode-dependent), marker lines stripped
    errors: list[dict]     # [{"severity","sqlstate","message"}] parsed from VERBOSITY verbose
    lost_connection: bool
@dataclass
class RunResult:
    status: str            # ok | setup_error | timeout | resource | infra_error
    detail: str
    setup_errors: list[dict]
    steps: list[StepResult]
    variants: dict         # differential: {"a": {...}, "b": {...}} or {"q1":..., "q2":...}
    plan_guard: dict       # differential under GUCs: did the plan change? (NOT RUN if not)
    corruption: dict       # {"ran": bool, "findings": [...]}
    log_steps: str         # server log slice from first step to end of steps (capped 256 KiB)
    evidence: dict         # {"crash": [...], "sanitizer": [...], "frames": [...]}
    server_version: str
    raw_sha256: str        # sha256 of the raw sandbox output
    excerpts: list[str]
    wall_s: float
    sandbox: dict          # backend, landlock_abi, limits
def run_claim(claim: dict, install: "Install", *, rep: int = 0, limits=None) -> RunResult
```

Inside the sandbox (runner_inner.py, argv = path to run.json in the run dir):
1. initdb (`-A trust -U postgres -E UTF8 --locale=C --no-sync`; for regress mode also
   `--no-locale`-equivalent C) into `<run>/data`; append conf: listen_addresses='',
   unix_socket_directories='<run>', port=5432, dynamic_shared_memory_type=mmap, fsync=off,
   autovacuum=off, restart_after_crash=off, log_line_prefix='%m [%p] ', max_connections=40,
   temp_file_limit, plus claim settings. `shared_preload_libraries` only from an allowlist.
2. start `postgres -D` as a child (not pg_ctl: it setsids), wait with pg_isready.
3. create db (`regression` in regress mode, with pg_regress's ALTER DATABASE SET lc_messages,
   lc_monetary, lc_numeric, lc_time='C', bytea_output='hex', timezone_abbreviations='Default';
   env PGTZ=America/Los_Angeles, PGDATESTYLE='Postgres, MDY',
   PGOPTIONS='-c intervalstyle=postgres_verbose', PG_ABS_SRCDIR, PG_ABS_BUILDDIR, PG_LIBDIR,
   PG_DLSUFFIX=.so pointing at the install's regress assets). Extensions from the claim.
4. setup: one psql session per setup item, `-X -v VERBOSITY=verbose` (`-a -q` in regress mode);
   errors recorded; policy `fatal` (default: any error -> status setup_error) or `record`
   (regress mode: errors are part of the expected output).
5. steps: ONE psql session for all steps (session state matters), stdout+stderr on the same pipe,
   `\echo @@pcg-step-begin <i>` / `@@pcg-step-end <i>` around each step; marker lines are removed
   from `output`. Default rendering `-X -A -t -v VERBOSITY=verbose`; regress mode `-X -a -q`
   exactly like pg_regress (the echoed statement is part of the block). Record server-log byte
   offsets before/after steps.
6. differential: (a) q1/q2: run each wrapped as
   `SELECT count(*) || ':' || coalesce(md5(string_agg(x, '|' ORDER BY x)), '-') FROM
   (SELECT r::text x FROM (<Q>) r) s` (copied from dirigido/gen_agg.py, cite it), errors kept as
   `ERR:<sqlstate>`; (b) same Q under settings_a / settings_b via `BEGIN; SET LOCAL ...; ... COMMIT`,
   plus EXPLAIN (COSTS OFF) of Q under each: if both plans are identical the variant is
   `plan_guard.changed=false` and the oracle is NOT RUN (never a pass).
7. corruption (when oracle.kind == corruption or requested): CREATE EXTENSION amcheck,
   pg_visibility; for every user heap: `verify_heapam`, every btree: `bt_index_check(i, true)`,
   `pg_check_visible`/`pg_check_frozen`; any row = finding; a check that cannot run = NOT RUN.
8. stop: SIGTERM postmaster, wait, then the namespace dies anyway. Write result.json, then print
   `@@pcg-result <path>`.

psqlguard.py: report SQL (not regress mode from K1) may contain psql meta-commands only from an
allowlist: `\set \unset \echo \qecho \pset \x \a \t \gset \gexec \if \elif \else \endif \d* \l
\dt \sf \sv \timing`. Anything else (`\! \o \w \copy \i \ir \cd \setenv \lo_* \c` with host...)
-> the claim is rejected as INCONCLUSIVE(setup_error) "meta-command not allowed: \!" BEFORE
running. Regress mode (K1, our own trusted extraction from PG's tests) uses the same guard but
also allows `\getenv` and `\c` to a local db name; record any rejection as NOT_EXPRESSIBLE.

oracles.py:
```python
@dataclass
class OracleOutcome:
    fired: bool | None     # None = could not decide (NOT RUN / inconclusive)
    evidence_class: str    # self_evident | regression | symptom | none
    detail: str
    reason: str = ""       # when fired is None: setup_error|timeout|resource|not_run|feature_absent
def evaluate(claim: dict, r: RunResult) -> OracleOutcome
def cross_version(claim: dict, per_build: dict[str, list[RunResult]]) -> dict
def signature(step: StepResult) -> str   # "ok" | "error:SQLSTATE" | "output:<sha12>" | "crash"
```
Rules (fixed in contract.md section 2): crash regexes = SAN_RE / FRAME_RE from
`aportes/_revkit/dirigido/comun.py:31-35` (cite) + a version-proof CRASH_RE covering both TRAP
formats, both PID phrasings, PANIC; only in the steps window. Feature-absent rule: a step error
with SQLSTATE 42883, 42704 or 42P01 makes the run undecidable (`fired=None`,
reason feature_absent) unless the oracle is error_present for exactly that SQLSTATE.
output compare modes: exact, multiset, regex, regress (`blocks: [{step, expected}]`: fired when
match=correct and any judged block differs, after rstrip of each line).

Tests (tests/test_runner.py, tests/test_oracles.py) against `~/pg19/bin` (PCG_TEST_PGBIN):
positive and negative case for each oracle; crash via `select pg_terminate_backend(pg_backend_pid())`
is NOT a crash (it is a FATAL, no signal) — use a SIGSEGV-causing path only if you find a
documented one on 19beta2; otherwise unit-test the regexes on captured real log lines from
`~/lab-pg/*crash*/` logs (capture from the real system, never invent log lines).

## B. builds.py

```python
@dataclass
class Install:
    sha: str; flavor: str        # cassert | san
    flags: list[str]; flags_digest: str
    prefix: str; bindir: str
    regress_dir: str | None      # <prefix>/regress: regress.so, sql/, expected/, data/, input?
    contrib: list[str]
    install_digest: str          # sha256 over the sorted (path, size, sha256) of bin/ and lib/
    build_log: str
def ensure_install(sha: str, *, flavor="cassert", contrib=("amcheck","pg_visibility"),
                   regress_assets=True, timeout_s=880) -> Install    # raises BuildError
def resolve(ref: str) -> str     # 'master', 'REL_17_STABLE', short sha -> full sha (origin/...)
def lru_gc(cap_bytes=60 << 30)
```
- Lanes: one warm tree per lane `rg-<lane>-<flavor>` under ~/lab-pg/report-gate/arboles, lane =
  the branch the sha belongs to (master or REL_n_STABLE, by `git merge-base --is-ancestor` /
  `git branch -r --contains`), so bisect inside a lane is incremental. Reuse revlib's
  `rev_arbol` + `rev_configurar` by sourcing aportes/_revkit/revlib.sh from bash; pass a
  CONSTANT --prefix per flavor and relocate with `make install prefix=<inst dir>`.
- Install dir `~/lab-pg/report-gate/inst/<sha12>-<flags8>`; write `<dir>/.pcg-install.json`
  last (an install without it is incomplete and is rebuilt). Lock per lane (flock).
- configure: cassert `--enable-cassert --enable-debug --enable-depend --enable-tap-tests
  --without-icu CFLAGS='-O2 -g'` (+ -std=gnu17 rule); san: as revlib REV_SAN=1. Contrib
  `make -C contrib/<m> install`. regress assets: `make -C src/test/regress` then copy
  regress.so, sql/, expected/, data/, input/ output/ (if present) and test files into
  `<prefix>/regress/`.
- A sha that does not build raises BuildError(log_tail) — a bisect skip later.
- Test: build master tip, REL_14_STABLE tip and one master sha from 2024-11-10 (needs gnu17);
  second call for the same sha must return in < 1 s. Report wall times.

## C. calib/k1_build.py (pre-registered sample)

Universe: `git -C ~/Proyectos/postgresql log --since=2024-11-01 --grep=Reported-by --format=%H
origin/master -- src/test/regress/sql src/test/isolation/specs ':(glob)contrib/*/sql/**'` (360 at
31f89191ff; write the count you get). Static exclusions decided BEFORE any run and only from the
diff/message (never from an execution outcome): zero added test lines; test-only commits
(stabilize/flaky/revert/...); isolation (E2); TAP-only; new feature (identifier added in
pg_proc.dat/gram.y/kwlist.h/guc tables/catalog headers by the same commit and used by the added
statements); regress.c/data-file changes; contrib modules needing external libs; ICU/locale-only
files (collate.icu.utf8, collate.linux.utf8); disallowed meta-commands.
Sample: stratify by test file family (component), deterministic order = sha256(sha) within each
stratum, round-robin across strata, take 56 (to keep >=40 after build failures). Write
`calib/k1/selection.json` (universe, exclusions with reasons and counts, the 56, the algorithm)
and print its sha256 BEFORE running anything.
Claim per case (`calib/cases/k1/<sha12>.json`, valid against claim.schema.json — extend the schema
for `reproducer.mode: "regress"`, `reproducer.setup_policy`, `oracle.blocks` if needed and tell):
- source {kind: git, commit: F, date}, disclosed_ai "unknown", title = subject,
  claimed.fixed_by = F, claimed.affected_branches = [] (unknown in E1).
- reproducer.mode = regress; setup = [test_setup.sql at F, the F-version test file up to the
  statement before the first added statement]; setup_policy = record; steps = statements from
  the first added to the last added statement (psql splitting rules: semicolons outside quotes,
  dollar quotes, comments; backslash commands are their own statements); oracle = output,
  match correct, compare regress, blocks = the expected .out block (echo + result) for each ADDED
  step, from F's expected file (pick the _N.out alternative that the environment matches: C
  locale, UTF8, no ICU). Contrib cases: extensions + the contrib's own sql/expected.
- provenance: each step's span = the verbatim lines of the F test file, offset = line number.
Unit test on 5 hand-checked commits (ee7cfb99a3, 709dfd27f1, 325808cac9, 8b6c89e377,
374522aa63): the steps/blocks you extract equal what you see in `git show`.
