# pg_claim_gate contract, v0.1.15

**A report claims, PostgreSQL decides.**

This document fixes what goes in (a *claim*), what comes out (a *verdict*) and what each word in
a verdict means. Code that disagrees with this document is wrong; changing a definition here
forces a recalibration (see "Calibration rule").

v0.1 (E1 hardening, after the independent E1 review): sections 2, 2.1, 3.2, 3.3, 5 and 7 now
carry seven root principles, P1-P7, quoted where they apply. A rule here is never weakened to fit
a finding's fix; a fix that cannot meet a principle is reported as open.

v0.1.1 (E1.1, round 4): provenance covers every reporter-written element and partial coverage
is treated as absent (section 1, D4-PROV); the two diagnostic sets that measure refusal, not
provenance, run only under an explicit, recorded flag (section 7, D4-K3); the `ld.so` residue
is accepted and the kept programs are listed (sections 2.1 and 5, D4-LDSO).

v0.1.2 (E1.1, round 5): the harness locates every statement span in the source itself, in
order, with no claim offset needed (section 1); the `--trusted-regress` steering exemption needs
full provenance (section 3.2); every calibration runner refuses absent and partial provenance
unless given `--calib-unsourced-ok`, which every verdict.json then records (section 7).

v0.1.3 (E1.1, round 6): `full` provenance also needs the reproducer to be exactly the harness's
own extraction of the committer test (section 1, NEW-PROV-1); the P3 superuser exemption needs
`--trusted-regress` AND `full` provenance, by the same predicate as the steering exemption
(sections 2.1 and 3.2); the held-out steering set k3asymh2 gives the scan's first out-of-sample
figure (sections 3.2 and 7).

v0.1.4 (E1.1, round 7): the extraction comparison of section 1 covers the whole `oracle` object
(NEW-PROV-2: a flipped `match`, another `compare` or `kind`, an added field); an `output`
oracle's calibration key carries its polarity; a verdict whose repetitions never reached the
oracle carries no calibration label; section 3.2 says plainly that an unflagged claim can be
`CONFIRMED` with `partial` provenance. No rule changed for the last item.

v0.1.5 (E1.1, round 8): `vm.memfd_noexec` is read and recorded, never written, and is not a
containment layer (only the global root may write it); the exec rules it was listed beside
(seccomp: no `memfd_create`, no `execveat`) are unchanged and are now probed inside the sandbox
by the kits' preflight (sections 2.1 and 5). No verdict rule changed.

v0.1.6 (E1.1, round 10): a server error during the reporter's steps that says the run's own cap
was hit (SQLSTATE 53100 `disk_full` or 53200 `out_of_memory`, or a message "No space left on
device", "Disk quota exceeded" or "File too large") makes the run a `resource` outcome, so every
oracle ends `INCONCLUSIVE(resource)` (sections 3.1 and 5, D10-ENOSPC, D10-OOM); 53300 and 53400
stay ordinary errors. `temp_file_limit` is derived from the work directory's cap and kept strictly
below it (section 5). A child refused by the exec lockdown (exit 96) makes the run `infra_error`
at once (section 5). A registered selection is identified by its cases and their eligibility;
two named metadata fields may drift and are then reported by name (section 7, D10-SEL). A
capability negative that is weak on its sample is pre-declared `KNOWN_WEAK`, never `PASS`
(section 7, D10-NEG). This changes a verdict rule: see "Calibration rule" for its effect.

v0.1.7 (E1.1, round 11): only the server can say its cap was hit (P2, D11-CAP). A cap hit counts
only from a csvlog record or a verbose server-log entry with a C location that is not PL code,
and a disk errno only at the end of a file-access message template; text no such record backs
(a psql line no record corroborates, a differential side's error, a record without a location)
gives `INCONCLUSIVE(uncorroborated cap text)`, never a verdict and never the gate's cap (section
3.1). A K1 capability negative also stops on a target whose runs are all non-`ok` (section 7).
The kit summary decides SEALABLE itself; a NOT RUN skip outside its known list blocks it
(D11-SKIP). Registered post-hoc diagnoses (`calib/kerror/diagnoses.json`) are printed next to
the unchanged figures, never folded into them (section 7, D11-KERR).

v0.1.8 (E1.1, round 12): the gate's cap is blamed only on facts the reporter cannot write
(D12-CAPFACT, section 3.1): the sandbox saw the work tmpfs full (the watchdog's tick, or PID 1
at the end or at any of its samples, a high-water mark taken every 0.05 s) or the memory cap
fire, or one server record is single-line, SQLSTATE 53100 or 53200, at a C location that parses
and is an allowlisted storage-write or memory-context site (hardening-e1.md section 15), in a run
whose server logs the reporter cannot write (not superuser, or trusted regress). Relays (fdw,
dblink), lock / predicate / shared-memory sites and every other text are `INCONCLUSIVE
(uncorroborated cap text)`. A PL record excuses a text only by record identity, never by text.
The setup window follows the same rule. The kit refuses a record that is not an object of test
objects, or that lists fewer tests than its step log ran.

v0.1.9 (E1.1, round 13): report SQL is read by one tokenizer that follows PostgreSQL's lexer
(nested comments, quote continuation, every literal kind, dollar quotes, identifiers with `$`),
so no comment can split the words the steering scan and the equivalence rules look for; a text
that does not lex to its end is refused. A default-mode reproducer that can catch an error
inside the server (a PL/pgSQL `EXCEPTION WHEN` handler, a routine in another language, `EXECUTE`
of built text, `query_to_xml` / `dblink`) is refused before it runs, `INCONCLUSIVE(setup_error)`:
an error a gate limit raised inside a handler is never logged, so no verdict could rule the
limit out (section 2.1, psql guard). A 53200 cap hit names the address-space cap (`as_bytes`),
and an ENOSPC names the size cap, the inode cap or both, from the sandbox's samples (section
3.1).

v0.1.10 (E1.1, round 14): default mode has a closed model of what reaches the server
(hardening-e1.md section 17). psql variables: a `:'x'`, `:"x"` or `:{?x}` in SQL, and any
variable in a meta-command's arguments (except `\echo` / `\qecho`), must have a value known
before the run from a literal `\set` of the same psql session (each setup item is its own
session, the steps one session); a value from `\gset`, a special variable or an unset name is
refused, and so is a differential query that names any variable. The text psql then sends, the
values escaped as psql escapes them, is scanned like the claim's own text. Every server function
that runs SQL text it receives at run time (`query_to_xml*`, `ts_stat`, `ts_rewrite(tsquery,
text)`, `dblink*`, `crosstab*`, `connectby`, `xpath_table`, `check_primary_key`,
`check_foreign_key`) is refused wherever its name appears, and a superuser reproducer that names
`pg_proc` or `prosrc` is refused. All of these are `INCONCLUSIVE(setup_error)` before anything
runs. The gate's own `temp_file_limit` (53400) and `max_connections` (53300) are caps like the
work tmpfs and the address space (section 3.1): `INCONCLUSIVE(resource)`, "temp file cap
(temp_file_limit)" or "connection cap (max_connections)", under the same identity rules.

v0.1.11 (E1.1, round 15; hardening-e1.md section 18): a text psql or the server would read
otherwise than the guard is refused before any other rule, in every mode and every field of
the reproducer (and each differential query): a NUL, a control character other than tab,
newline, carriage return before a newline and form feed, a vertical tab, a lone carriage return,
a byte-order mark or a lone surrogate. Names are compared as the server resolves them
(`U&"..."` with `UESCAPE`, quoted names, case folding, the 63-byte cut). A run whose server log
reports a resource failure at any severity (class 53, an ENOMEM / ENOSPC / EMFILE / ENFILE /
EAGAIN / EDQUOT / EFBIG error text, "out of memory", a failed fork, and the other formats the
section lists) is `INCONCLUSIVE(possible resource effect, not attributed)`: undecided, the
gate's cap not blamed. The settings that size processes, connections and file descriptors
(`max_connections`, `superuser_reserved_connections`, `reserved_connections`,
`max_worker_processes`, `autovacuum_max_workers`, `autovacuum_worker_slots`, `max_wal_senders`,
`io_workers`, `max_files_per_process`) are reserved. A non-ASCII `\set` value is unknown when
the reproducer can change `client_encoding`.

v0.1.12 (E1.1, round 16; hardening-e1.md section 19): default mode refuses a write to a
system catalog (any DML or DDL whose target is a relation of pg_catalog, pg_toast or
information_schema, a catalog name or a pg_ name; triggers, rules, indexes, policies
and grants on one; allow_system_table_mods; a search_path naming pg_toast or
information_schema), and a run whose system catalog rows differ after the steps is
`INCONCLUSIVE(system catalog changed by the report)`. A csvlog window that does not
parse to its end, or holds more records than the run reads, is `INCONCLUSIVE(log
unreadable)`; every oracle reads every record of the window. psql meta-command
arguments are read with psql's own space set.

v0.1.13 (E1.1, round 16b; hardening-e1.md section 20): a default-mode report that runs as
superuser (declared, measured, or regress without `--trusted-regress`) still runs and
keeps its evidence, but its verdict is `INCONCLUSIVE(superuser report: server evidence not
trustworthy)`: such a report can rewrite the catalogs, the server's log files and any file
the server may write. Scope: superuser default-mode claims are uncalibrated and undecided;
trusted regress is unchanged. The server's log files are checked at every phase (inode,
size and the hash of what the previous check saw): a truncated or rewritten log is
`INCONCLUSIVE(log tampered)`; the check holds at that granularity only (v0.1.14). psql and
server-log text is split at "\n" only; every
ERROR/FATAL/PANIC csvlog record of a reporter backend in the steps window must be taken by
a step, else the run is `INCONCLUSIVE(unattributed server error)`; only a csvlog record may
name the gate's own cap; a csvlog row must have exactly the server's column count.

v0.1.14 (E1.1, round 16c; hardening-e1.md section 21): the setup and steps log windows end at
a sentinel record the runner sends after them and finds in both log files; none within 10 s,
or the logging collector's own write failure, is `INCONCLUSIVE(log incomplete)` (a full work
tmpfs stays `resource`). `--trusted-regress` trusts a superuser run only when the harness
chose its SQL: full provenance, or a calibration runner's recorded `--calib-unsourced-ok`;
otherwise `INCONCLUSIVE(superuser report: server evidence not trustworthy)`. The log check
of v0.1.13 holds at the granularity of its phases: a rewrite between two checks that keeps
the earlier bytes is not seen (only a superuser step can write the log files).

v0.1.15 (E1.1, round 16d; hardening-e1.md section 21.7): a lost connection with the postmaster
still alive no longer skips the steps sentinel: it is sent from a new session, and a missing
one is `INCONCLUSIVE(log incomplete)`; only a postmaster that exits (a crash) skips it. The
observed digest of a repetition ignores the sentinel's per-run token.

The tool filters claims, not people. It does not detect AI, judge severity or replace human
review. It answers the first layer only: does it reproduce, where, since which commit, and does
the patch fix it without breaking anything.

## 1. Claim

A claim is one JSON document validated by `claim.schema.json`
(`"schema": "pg_claim_gate/claim/v0"`).

| Field | Meaning |
|---|---|
| `source` | where the claim comes from: `url`, `msgid` or `annex_id`, plus `date` (ISO 8601) |
| `disclosed_ai` | `true`, `false` or `"unknown"`, ONLY from the source's own declaration; never guessed |
| `title` | one line |
| `reproducer.kind` | `sql` (v0); `isolation` (E2); `cluster` (later) |
| `reproducer.setup` | SQL run first, in order; a failure here is `INCONCLUSIVE(setup_error)` |
| `reproducer.steps` | SQL statements the oracle observes, in order, each with an index |
| `reproducer.settings` | GUCs for the server (`postgresql.conf`), e.g. `{"jit": "off"}` |
| `reproducer.extensions` | contrib modules the reproducer needs (`amcheck`, `pg_visibility`...) |
| `reproducer.superuser` | `true` if the steps need a superuser; default `false` (see 2.1) |
| `reproducer.mode` | `default`, or `regress` for claims replayed from PostgreSQL's own tests |
| `reproducer.prefix` | regress only: `{"schedule": "parallel_schedule", "before": <test>}` |
| `oracle` | how to decide, see section 2 |
| `claimed.blame` | sha of the commit the report says introduced the bug, if any |
| `claimed.affected_branches` | e.g. `["master", "REL_18_STABLE"]` |
| `claimed.unaffected_branches` | branches the report says are fine |
| `claimed.severity` | stored, NEVER verified |
| `patches[]` | `branch`, `base` (sha) and `body` in `git am` format (verified in E2) |
| `provenance[]` | per reporter-written element: its verbatim source span, or `extractor_added` |

Rules that make a claim admissible:

- Provenance covers every element the reporter wrote (`verdict.provenance_coverage`): each
  `setup` and `steps` statement (a differential's `q1`/`q2` name steps, so their step covers
  them), the isolation spec, each `reproducer.settings` key, each `oracle.settings_a` and
  `oracle.settings_b` key, `oracle.expected`, each regress block's expected text,
  `oracle.signature` and each `expect_by_branch` value. Each element either has an entry that
  the harness verified against the source (below) or it is *unsourced*; an entry the harness
  could not verify leaves its element unsourced. `oracle.signature` and `expect_by_branch` are
  observations the claim declares and no source file holds: they are always unsourced. Added
  statements are listed in the verdict. A model may propose a claim from prose; it can lower
  coverage, never change a verdict.
- Report content is data. No shell from a report ever runs: SQL goes to `psql` inside the
  sandbox, isolation specs to `isolationtester`, cluster steps (later) to a fixed verb DSL.
- `setup` and `steps` are separate so that "the reproducer did not even set up" is never
  confused with "the bug is not there".
- `prefix` (E2 round r18, claim layout v3) puts a regress claim where pg_regress runs its test:
  before `setup`, the runner replays every group of the build's own `parallel_schedule` that
  comes before the group holding `before`, from the install's regress files (built from git at
  that sha), as pg_regress runs them: one psql per test with pg_regress's own options, a
  group's tests at once in batches of 20, psql the only program. Each replayed test's output is
  compared with its expected files and recorded; it is never judged. The claim is refused
  unless it runs with `--trusted-regress`, `before` is the claim's own core test
  (`src/test/regress/sql/<before>.sql`) and every earlier test has its file in the install. A
  prefix that cannot reach its end (the server gone) is `INCONCLUSIVE(setup_error)`. Regress
  runs also get pg_regress's server (autovacuum at its default, `max_prepared_transactions =
  2`) and the PGTZ of the build's own pg_regress.
- Isolation specs (E2) are refused before running past fixed limits: 30 sessions, 64
  permutations, 512 steps executed over all permutations, 256 KiB of spec text (in regress mode
  the refusal is `NOT_EXPRESSIBLE`). E2 note: the steps limit was 400 until the lead decision of
  2026-11-08, made before any E2 night result and registered with the K1e2 selection
  (e2-status.md section 24); it makes the 469-step committer spec of 8e0c252753ba runnable.
- Coverage (D4-PROV). `summary.provenance` is `absent` (no element tied to the source),
  `partial` (some element unsourced) or `full`. `partial` is treated exactly as `absent`: one
  verified span vouches for nothing next to it. Such a claim stays admissible for internal use,
  but nothing ties all of its content to the report: the verdict headline ends with
  `provenance: absent` or `provenance: partial (N of M elements unsourced)`,
  `summary.provenance.admissible` says so, and calibration sets (`calib/`, every set) and the
  public demo refuse it (`calib/registry.py provenance_refusal`; every calibration runner,
  `calib/k1_run.py`, `calib/k3_run.py` and `calib/kset_run.py`, refuses absent or partial
  provenance unless given `--calib-unsourced-ok`, section 7).
- Provenance the claim only declares is not provenance (P1/P2): the entries and `source.text`
  are written by whoever wrote the claim. The harness verifies an element only against a source
  it read itself: `source.kind` `git`, `source.commit` in the harness's own PostgreSQL tree,
  and the file `source.path` (or `notes.test_file`, as the calibration builders write it) at
  that commit. A statement has exactly one entry, whose span is the whole statement; the harness
  itself finds each span in that file, at a line start, in reproducer order (all of `setup`,
  then all of `steps`), each one after the end of the previous one found. A claim offset is
  never used to find a span: when an entry gives one, it must be the line where the harness
  found the span. A statement out of source order, repeated, or overlapping another one is
  unsourced. An extractor-added statement must be byte-equal to the file its reason names at
  the same commit; a setting must be assigned that value in the file
  its entry names, or in the `--temp-config` file that the module's Makefile gives pg_regress;
  expected output must be found at a line start of the expected file, blocks in order.
  Every element verified is not yet `full` (NEW-PROV-1): those checks show that each
  statement is committer text, not that the claim kept all of it. So the harness also re-runs
  its own K1 extractor (`calib/k1_build.py` `analyse` + `make_claim`, the rules that built every
  git-sourced calibration case: which test file, setup versus steps, statement boundaries,
  expected blocks) on `source.commit` in its own tree, and the claim must equal that extraction
  exactly: the test path the extractor picks, every `setup` and `steps` statement, the whole
  `reproducer` object (settings, extensions, mode and any other field) and the whole `oracle`
  object (NEW-PROV-2, round 7). The oracle must be, field for field, one that this tree's case
  builders derive for that commit (`calib/sets_build.py` `derived_oracles`): the K1 oracle
  (`output`, `match: correct`, `compare: regress`, `blocks`), the K-crash oracle (`crash`) when
  the commit message names a crash, and the K-error oracle (`error_absent` or `error_present`
  with its `step` and `sqlstate`) when the fix adds or removes an error it defines. A flipped or
  omitted `match` (absent means `bug`), another `compare` or `kind`, or any field the claim adds
  or changes is a difference, named as `oracle.<field>`; values compare as JSON values (`0` is
  not `false`). `oracle.expected` and `oracle.settings_a`/`settings_b` are never part of an
  extraction. An omitted, truncated, added,
  reordered or moved statement, or a path the extractor would not pick, makes the provenance
  `partial`, and the first differing element is named (`unsourced_elements`, refusal text). A
  whole-file statement is accepted only where the extractor itself puts one (`test_setup.sql`
  as `setup[0]` of a core regress test). A commit the extractor builds no case from gives no
  `full` claim at all. The 173 git-sourced truth cases (k1 56, k1h 40, kcrash 47, kerror 30)
  equal their extraction.
  `summary.provenance.origin.by` is `harness` only when ALL elements are harness-verified,
  else `claim`. A registration guards which case files run (sha256 of each file, written by
  the harness's own builders), not their provenance: the rows of a registered set are checked
  like any claim, and only the two diagnostic sets of section 7 that run under
  `--calib-unsourced-ok` (D4-K3) skip the refusal.

## 2. Oracles and evidence classes

The evidence class goes into the verdict: it is what tells a committer what to read first.

| Oracle | REPRODUCED when | Evidence class |
|---|---|---|
| `crash` | the postmaster exited during `steps` and the server's own csvlog record says why (2.1, P2) | `self_evident` |
| `differential` | one Q under two harness-chosen GUC sets (P5) gives different results; reporter Q1 vs Q2 is `symptom` | `self_evident` |
| `corruption` | amcheck / pg_visibility, called by the harness (P1), report a problem after `steps` | `self_evident` |
| `cross_version` | the observed behaviour of a statement differs between named builds the way the claim says (e.g. 18 rejects, 19 accepts) | `regression` |
| `error_present` | the statement raises an error with that SQLSTATE (and message regex, if given) | `symptom` |
| `error_absent` | the statement completes without raising that SQLSTATE: the claimed bug is a missing error | `symptom` |
| `output` | `match: "bug"`: the observed output equals the output the report claims; `match: "correct"`: it differs from the given correct output | `symptom` |
| `perf` | — | NOT RUN in v0; never counts as passed |

The class in the table is the best an outcome can get. Every outcome carries its own class, and
the verdict's summary class is derived from the outcomes of its builds, never from the oracle
kind alone: an outcome of report SQL that ran as superuser is `symptom` (P3, 2.1).

`self_evident`: a crash, two plans that disagree, or corruption is a bug on its own. `regression`:
a change in behaviour between versions, which a human still has to call a bug or a fix. `symptom`:
the reproducer does what the report says; whether that is a bug is a human decision.

Comparison details (fixed, so they can be calibrated):

- Outputs are captured with `psql -X -A -t` (unaligned, tuples only) per statement, decoded as
  UTF-8. `multiset` compares the sorted list of rows; `exact` compares the text; whitespace at
  line ends is stripped in both.
- An error is identified by SQLSTATE (from `VERBOSITY verbose`), never by message text alone.
  A `message_regex` that also matches the report's own text (setup or steps) does not count: a
  server error can quote its input (`invalid input syntax for type integer: "..."`).
- `crash` looks at the server log only between the first and the last step, so a crash in setup is
  `INCONCLUSIVE(setup_error)`, not a reproduction.
- In `differential`, if either side raises an error the run is `NOT_REPRODUCED` with the error
  recorded: an error is not a wrong answer. A differential under two GUC sets whose plans are
  identical is NOT RUN: it compared nothing.
- **P5 Differential.** `self_evident` only for harness-generated equivalence: the same SQL text
  run under settings toggles from an allowlist of semantics-preserving planner/executor GUCs
  (`enable_*`, `jit*`, parallel/gather settings, `plan_cache_mode`, ...; each with a source
  citation in the code). Reporter-supplied Q1 vs Q2 is `symptom` ("equivalence not checked").
  Each side runs twice; a side that disagrees with itself is `INCONCLUSIVE(nondeterministic)`.
  Float or approximate numeric columns need a declared normalisation, else the outcome is
  `symptom`. A GUC the build lacks is `INCONCLUSIVE(feature_absent)`, never `NOT_REPRODUCED`.
  A query (or a reporter-owned function, view, rule or policy it reaches) that reads the
  toggled setting is `symptom`. Right before the differential the harness counts, from the
  catalogs and inside the steps session (temporary objects included), what the report owns:
  functions, operators, operator classes and families, collations, conversions, text search
  objects, extensions, types, views, materialized views, foreign tables, composite types,
  rules, policies, row-level security and triggers. Any of them, a count that could not be
  taken, a result-unspecified construct (LIMIT/OFFSET/FETCH, window functions, DISTINCT ON,
  order-sensitive aggregates, volatile functions, physical row identifiers) or approximate
  arithmetic (a float column in the report's tables or float functions in the query, unless
  every compared column is float and `float_digits` is declared) makes the outcome `symptom`.
  The plans decide too (`EXPLAIN (COSTS OFF, VERBOSE)` of both sides): a node that picks a
  representative among equal values or folds rows in plan order (`Aggregate` in any form other
  than one returning only counts, `Group`, `Unique`, `SetOp`, `WindowAgg`, `Recursive Union`)
  makes the outcome `symptom`, because equal values may print differently (numeric `1.0` and
  `1.00`, interval `1 day` and `24 hours`) and float sums depend on order behind any cast. A
  missing plan is `symptom` too.
- `cross_version` with `differs_from` matches the claim's declared signature (R06):
  `oracle.signature` (`ok`, `crash`, `error:<SQLSTATE>` or `output:<sha12>`), else
  `error:<oracle.sqlstate>`, else the signature of `oracle.expected`; the detail records
  `match_rule declared_signature`. A claim that declares none of them is
  `INCONCLUSIVE(not_run)`: an unrelated difference is never the claimed one. An error raised by
  PL code (`RAISE`, P2) has the signature `reporter_error:<SQLSTATE>` and never matches a
  declared `error:`. A step's error signature takes the SQLSTATE of the csvlog record that backs
  it, never psql's `:SQLSTATE` variable (a step can overwrite it on psql 14 with `\gset`).
- The setting-read rule of P5 reads the query and the report's text after identifier
  normalisation (`U&` escapes decoded, quotes dropped), and built-ins that run a query string
  (`query_to_xml*`, `cursor_to_xml*`, `ts_stat`) count as setting reads (X05). Each differential
  side runs in its own fresh psql session as the steps role, so a setting a step changed does not
  reach the sides (X06).
- `output` with `compare: regress` renders steps exactly like pg_regress (`psql -X -a -q`, its
  environment and database settings) and compares only the blocks marked `judged`.

### 2.1 Evidence the reproducer could have made itself

Self-evident evidence counts only if the reproducer could not have manufactured it:

- **P1 Trust boundary.** No judgment input may come from something the report controls. Report
  SQL runs as an unprivileged role (`pcg_reporter`) unless the claim sets
  `reproducer.superuser`; it does not own the schema the harness calls into. Harness sessions
  (corruption phase, plan guard, admin) run with `search_path` pinned to `pg_catalog` (set at
  session start and through `PGOPTIONS`), call amcheck/pg_visibility schema-qualified from a
  harness schema owned by `postgres` (`pcg_harness`, created before the report runs, `CREATE`
  revoked from `PUBLIC`), pass relations as `'<oid>'::regclass`, and never execute an object the
  reporter owns. Extensions are created by the harness before setup. The report's settings
  land in `postgresql.conf`, so harness sessions also pin `client_min_messages=warning`, and the
  corruption phase reads a result row only from lines that start with a token it generates per
  run: no message level the report chose can put a line into what the harness reads.
- **P2 Origin, not text.** Crash and error corroboration use the server's C-level origin
  (`log_error_verbosity=verbose`, `log_destination=csvlog`: the location field and the backend
  pid of each record). A crash counts only if (a) the runner's own `waitpid` saw the postmaster
  exit during the steps window (`restart_after_crash=off`) AND (b) the csvlog has the
  postmaster's child-exit record (origin `LogChildExit`), or a PANIC/TRAP whose origin is not
  `pl_exec.c`, a PL handler or a user function. A lost connection alone never corroborates.
  `error_present`/`error_absent` match SQLSTATE plus origin for the reporter session's backend
  pid; an error whose origin is `pl_exec.c` (`RAISE`) or any PL is reporter-made and never
  evidence of a server bug. A quoted `TRAP:` in a message or a `RAISE` does not count.
- **P3 Superuser = uncalibrated.** If report SQL ran as superuser (declared
  `reproducer.superuser`, or `regress` mode), EVERY oracle outcome is `symptom` and the verdict
  is `uncalibrated`, except for a claim whose every run was started with the CLI flag
  `--trusted-regress` AND whose provenance is `full` (section 1: the harness's own extraction of
  a committer test). `verify.harness_chose_sql` decides it, the same predicate as the steering
  exemption (3.2); a partial claim run with the flag stays `symptom`. `regress`
  mode is refused without that flag; `rerun` takes it only from its own command line, never
  from `verdict.json`. A superuser can run native code (`LANGUAGE C` or `internal` functions)
  inside the server: containment (section 5) must hold against it, and its evidence is never
  more than a symptom.
- **P4 Containment in the kernel** (section 5): the server and psql run in a nested sandbox with
  its own mount namespace; a file a step writes cannot be mapped executable (noexec mounts). The
  contract assumes that native code in the server WILL run: a superuser step can run it without
  a file (`LANGUAGE C` on an installed library, `LANGUAGE internal`), and a memory-safety bug
  can do the same for any step. It does not claim that no program can run. What holds against
  such code is the containment itself, all in the kernel: no host socket (pathname, abstract or
  vsock), no network, no host file outside the read-only allowlist, no write outside the run's
  own tmpfs, no host process visible or signalled, disk, memory, process and wall-clock caps,
  and every process dies with the PID namespace. What does not hold: native code runs any code
  it likes inside its own process (anonymous executable memory needs no file), and it can start,
  through the dynamic loader (`ld.so <file>`), any ELF executable readable inside: the
  installation's own bin directory, the programs kept for the run (listed with their reason in
  section 5), and the executables that live among the libraries the run must read (`/usr/lib`,
  `/usr/lib64`: about 290 on the calibration host, `/usr/lib/systemd/*` among them). Such a
  program runs inside the same containment (namespaces, Landlock, seccomp, `no_new_privs` and
  rlimits are inherited across `execve`). This is an accepted residue (D4-LDSO), not a defect
  beyond that. The server and psql may `execve` only `postgres`, `psql` and the dynamic loader
  (plus the two symbolizers in a sanitizer run: `runner_inner.exec_allowlist`), so any other
  program needs `ld.so`. Program execution is narrowed, not ruled out: `/usr/bin`, `/usr/sbin`,
  `/usr/libexec`, `/usr/local/{bin,sbin}`, `/bin` and `/sbin` are empty read-only tmpfs with only
  the run's programs bound back; seccomp refuses `memfd_create` (a sealed `MFD_NOEXEC_SEAL`
  memfd cannot be `execve`d but `ld.so` still maps and runs it) and `execveat`;
  `vm.memfd_noexec` is only read and recorded, never set: the kernel lets only the global root
  write it, so it is not a layer (round 8; the kits' preflight `exec_guard` probes the seccomp
  rules inside the sandbox instead). An unprivileged step cannot write the server log, the
  csvlog or the captured output; a superuser step can rewrite the log files (its evidence is
  `symptom`, P3).
- **Connection lockdown.** While report SQL runs (setup, steps, differential) the server accepts
  connections only for the steps role to the claim's database (`pg_hba.conf` rewritten and
  reloaded by the runner, and proven by a refused `postgres` connection before the first
  statement). A psql meta-command that got past the guard (`\c - postgres`) cannot open a
  superuser session. The verdict records `hba_lockdown`.
- **psql guard.** Report SQL is accepted only if the meta-commands psql would run are allowed,
  in every way psql could lex it: both `standard_conforming_strings` readings, every COPY data
  reading, and every client encoding psql lexes by first byte (SJIS, BIG5, GBK, UHC, GB18030,
  JOHAB): text in which such an encoding would hide an ASCII quote or backslash is refused,
  because a step can switch `client_encoding` at run time. Round 13: a text that does not lex to
  its end (PostgreSQL's lexer rules) is refused, and so is, in default mode, a reproducer that
  can catch an error inside the server (a PL/pgSQL handler, a routine in another language,
  PL/pgSQL `EXECUTE` of anything but one string literal, `query_to_xml*`, `dblink*`, at any
  literal nesting level): a caught error is never logged, so a gate limit it hid could shape a
  verdict with no fact to say so.
- The step markers carry a per-run secret that never touches a file a step can read.

`regress` mode runs as superuser: it replays PostgreSQL's own tests, written by its committers,
and only with `--trusted-regress` (P3).

## 3. Verdicts

### 3.1 Per (claim x build)

| Value | Meaning |
|---|---|
| `REPRODUCED` | the oracle fired in all N repetitions |
| `NOT_REPRODUCED` | the oracle did not fire in any of the N repetitions |
| `FLAKY(k/n)` | it fired in k of n repetitions, 0 < k < n |
| `INCONCLUSIVE(setup_error)` | setup failed, the build is missing, the claim needs something absent |
| `INCONCLUSIVE(timeout)` | the wall-clock limit was reached, or a build or the install lock ran out of its time budget (`BuildTimeout`) |
| `INCONCLUSIVE(build_infra)` | the machine failed the build or the install lock (not the sha, not the claim): retry |
| `INCONCLUSIVE(resource)` | output, disk, CPU, memory or process limits were reached (a) |
| `INCONCLUSIVE(uncorroborated cap text)` | text that names a cap with no server record (b) |
| `INCONCLUSIVE(feature_absent)` | a step failed with 42883/42704/42P01/42601/42703: the build lacks what the reproducer uses, so the oracle cannot decide (unless the oracle expects exactly that error, or a regress block's expected output shows it). A regress-mode claim with a one-step oracle (K-crash, K-error) reads only the observed step: the committer's test raises such errors elsewhere on purpose |
| `INCONCLUSIVE(nondeterministic)` | a differential side disagreed with itself across runs (P5) |
| `INCONCLUSIVE(not_run)` | the oracle could not run (e.g. a GUC differential whose two settings give the same plan, a corruption check that could not run) |

(a) Also when the server says, during the reporter's steps, that the run's own disk or memory cap
was hit, even if the sandbox's sampled watchdog never saw the cap (an aborted write frees its
space first): such an error is the gate's limit, never a claim observation (D10-ENOSPC,
D10-OOM). Round 11 (D11-CAP, P2) narrows who may say so: a csvlog record or a verbose server-log
entry (ERROR, FATAL or PANIC) with a C location that is not PL code (a `RAISE ... USING ERRCODE`
is the report's own error), carrying SQLSTATE 53100 or 53200, or a file-access message template
that ends in "No space left on device", "Disk quota exceeded" or "File too large" (the errno is
the template's last part; the text anywhere else, e.g. an identifier the report chose, never
counts). 53300 and 53400 are not covered. Round 12 (D12-CAPFACT) narrows it again: the record
must be single-line, carry SQLSTATE 53100 or 53200 (a disk errno in the text no longer counts:
EDQUOT and EFBIG are XX000), and its location must parse and name an allowlisted storage-write or
memory-context ereport site (hardening-e1.md section 15; never a relay such as postgres_fdw or
dblink, never lock.c, predicate.c or shared memory); a superuser run's records never count (its
server logs are writable by the report). The sandbox's own facts count as before, plus PID 1's
high-water mark of the work tmpfs (sampled every 0.05 s). Setup-window records count the same way.

(b) Round 11 (D11-CAP): a psql error line no csvlog record corroborates, an error of a
differential side, or a server record without a location, that names such a cap (and that no
PL record explains). Printed text cannot be told from a lost log, so the run is undecided, and
its detail says "uncorroborated cap text": it never names the gate's cap (`sandbox.limit` stays
empty). Round 12: also a server record that (a) refuses (its reason is recorded), and a PL
record explains a text only by record identity (the same block's anchor window, a reporter
backend, one record per text), never by text alone.

N = 3 for `sql`, 10 for `isolation`. A build that does not compile is `INCONCLUSIVE(setup_error)`
for that build and, inside a bisect, a skip (exit 125).

### 3.2 Claimed vs measured

- **blame**: `CONFIRMED` (REPRODUCED at X and NOT_REPRODUCED at X^), `FLIPS_AT` (the same
  measurement for a reproducer flagged by the steering scan, P6), `WRONG` (with the first bad
  commit found by bisect, when bisect ran; in v0 bisect is NOT RUN and WRONG means "also reproduces
  at X^" or "does not reproduce at X"), or `UNTESTED`.
- **fixed_by** (the inverse claim, used by calibration): `CONFIRMED` (REPRODUCED at F^ and
  NOT_REPRODUCED at F), `FLIPS_AT`, `WRONG` or `UNTESTED`.
- **P6 Attribution steering.** `CONFIRMED` means "the reproducer's outcome flips at X", not "X
  caused the bug". A static scan (`psqlguard.steering_scan`) flags reproducers that can read the
  build. It is a classifier rooted in PostgreSQL's own catalog and documentation, not a list of
  probe tokens: `pg_claim_gate/data/steering_catalog.json`, built by
  `pg_claim_gate/data/steering_build.py` from a postgresql.git tree (master and REL_14..19, each
  ref's sha recorded in the file), lists every function documented in the System Information
  (Object Information included) and System Administration sections of `doc/src/sgml/func*`,
  every `pg_catalog` relation and system view, every `reg*` type, every function of
  `pg_proc.dat` whose every overload has an oid-family or `reg*` type in its signature
  (`regprocout`, `regclassin`, `array_in`, `nextval`: an integer passed to one is a `reg*` cast
  that names no `reg*` type) and the system columns (`xmin`, `xmax`, `cmin`, `cmax`, `ctid`,
  `tableoid`), plus psql's own `\pset` vocabulary per ref (`do_pset()` in
  `src/bin/psql/command.c`). The psql binary comes from the build under test, so psql's own
  state steers too: a reproducer is also flagged when it interpolates any psql variable it did
  not `\set` (or, in regress mode, `\getenv`) itself (`:VERSION`, `:PIPELINE_SYNC_COUNT`,
  `:SHOW_ALL_RESULTS`: psql's or the server's state, whatever their name in a future release),
  lists psql's state with a bare `\set` or `\pset`, or names a `\pset` option that some
  release lacks (`display_true`). A reproducer is flagged if, after identifier normalisation
  (quotes, `U&`, `E''` escapes, case, comments, nested ones counted as the server counts
  them, literal bodies read again as SQL), it references any of them, any `pg_`-prefixed
  name,
  `information_schema`, `\if`/`\elif`/`\gset`/`\gexec`, a catalog-reading psql command, psql's
  version or error-status variables, an exception handler, `SHOW`, dynamic SQL, the keyword-list
  probes (`quote_ident`, `format('%I')`), Unicode-table functions, a procedural language other
  than SQL/PL/pgSQL, or tolerated setup errors (`setup_policy: record`). It over-flags on
  purpose (`age(timestamp)` shares its name with `age(xid)`; `pg_backend_pid`, advisory locks).
  A flagged claim gets at best `FLIPS_AT` with `steering_risk: true`, never `CONFIRMED`. The
  same flag marks branch scope: the summary of a flagged reproducer carries
  `steering_risk: true`, a split between branch tips or a `cross_version` outcome says "branch
  scope may be steered", and a `cross_version` outcome is then `symptom`. The scan is not a
  proof. Not detectable from text: a reproducer whose own feature behaves differently across
  builds (new input syntax, a function outside the scanned sections such as `uuid(bytea)`), and
  a name with mixed overloads whose `reg*` overload an integer selects (`to_tsvector(3748, ...)`).
  Its miss rate is measured only out of sample, on a set registered before the scan it measures
  (K3-steer, section 7). The current scan's out-of-sample figure is k3asymh2 (24 asymmetric
  mutants registered before the run, one HYBRID run, `calib/recal/report-k3asymh2.md`):
  detected 16/24 = 0.667 [0.467, 0.820], missed 0/24 [0.000, 0.138]; over decided rows 16/16
  [0.806, 1.000], missed 0/16 [0.000, 0.194]. Its scope is narrow: every flipped row is a
  version or feature-probe gate (`pg_proc_exists`, `to_regproc`, `show_version_num`,
  `version_num`, `version_text`); the error-driven gates (`call`, `regproc_cast`) never flipped
  (7 UNTESTED with `feature_absent` at fixed_by^, plus 1 WRONG), so the scan's miss rate on
  error-driven steering is not measured. HYBRID: verdict logic only, never containment.
  The cap applies to every claim except one run with `--trusted-regress` (harness-extracted
  committer tests, P3) whose provenance is `full` (section 1): there the steering scan still
  runs and records `steering_risk`, but blame/fixed_by are not capped at `FLIPS_AT`, because
  the harness, not the report, chose that SQL, and a committer's test that reads a catalog is
  not steering. With `partial` or `absent` provenance that premise fails (some SQL is the
  claim's own, such as a K3-asym gate step appended to a committer test), so the cap holds
  even under `--trusted-regress`. One rule decides it: `verify.steering_exempt` feeds
  `psqlguard.steering_policy`; it is `verify.harness_chose_sql`, the predicate the P3 superuser
  exemption uses too. Since round 6 `full` means the harness's own extraction (section 1), so a
  committer test with a step dropped, cut short or moved into setup is capped as well, and so
  is one whose oracle polarity or compare mode was changed (round 7, NEW-PROV-2).
  Provenance does not cap an unflagged claim: the cap is for flagged reproducers only. So a
  claim the scan does not flag can be `CONFIRMED` with `partial` or `absent` provenance. This
  is by design, because `CONFIRMED` says only that the reproducer's outcome flips at X; such a
  verdict carries the provenance suffix in its headline (`provenance: partial`) and is
  admissible for internal use only. Nothing in this section means that `CONFIRMED` implies
  `full` provenance.
- **bisect** (the `bisect` object of blame or fixed_upstream, from `check --bisect auto` or the
  `bisect` command; schema `pg_claim_gate/bisect/v2`): `FOUND` (X^ observed old, X observed
  new; blame gets `first_bad_commit` X), `FLIPS_AT` (the same, capped by P6; `flips_at` X),
  `PRESENT_SINCE` (direct only: X^ observed `feature_absent` and X observed new, so X is the
  first commit where the claim can run; the behaviour is present from X on and may be older;
  `present_since` X and never `first_bad_commit`), `AMBIGUOUS`, `BUDGET`, `BOUNDS_INVALID`,
  `STOPPED` or `ABORTED`. A `bisect/v1` document (E1, E2) has no `PRESENT_SINCE`: a feature
  boundary there is `FOUND` with `boundary: "feature"`, and a rerun replays it under that rule.
  `bisect --lo-back N` (direct only; default 0, off): when the good ref reproduces, that ref
  becomes the new side and the good side moves back by a step that doubles (the first step is
  the window; never past the grid's first commit, never wider than 16384 commits), at most N
  times; each move is one more probe and counts against `--max-steps`. Out of moves it is
  `BOUNDS_INVALID` (reason `lo_back`). A result that used it records `lo_back` and each move
  in `window.moves` (side `lo_back`); a default result has no `lo_back` key. `check --bisect
  auto` does not use it.
- **branches**: `confirmed` (claimed affected and reproduced), `claimed_but_not_reproduced`,
  `reproduced_but_not_claimed` (an under-declared backpatch range),
  `claimed_unaffected_but_reproduced`.
- **patches**: `FIXES` (reproducer stops reproducing and the tests pass), `DOES_NOT_FIX`,
  `BREAKS(tests)`, or `DOES_NOT_APPLY` / `DOES_NOT_BUILD`.

### 3.3 What a verdict never says

It never says "passed" for something that did not run: that is `NOT RUN`, listed in `not_run`.
It never says "secure" or "not a bug". It never reports a severity it measured: it measures none.
It never says that REPRODUCED alone is calibrated: in K3 the false claims were rejected by the
fixed_by/blame rule of 3.2, while oracles that also fire on healthy code still gave REPRODUCED.
A claim with no fixed_by or blame gets a per-build verdict that K3 does not back. And in regress
mode REPRODUCED means "the test's expected output differs here", not "the bug was observed".
It never says REPRODUCED for an oracle without saying whether that oracle is calibrated: every
verdict names, per oracle, the calibration set that backs it and what that set covers (known
positives and false-claim mutants), or says `uncalibrated` with the reason (P7). The table is one
(`oracles.CALIBRATION`): verdicts, outcomes and the results text read it; a set backs an oracle
only for the oracle keys its own cases use. The key of an `output` oracle carries its compare
mode and polarity (`output/<compare>/<match>`, `match` absent = `bug`): the two polarities fire
on opposite observations, so K1+K3 backs `output/regress/correct` only, and kcrash+K3 backs
`crash` only. A verdict names a
calibration set only for repetitions that reached the oracle: when no repetition ran (every
build `setup_error`, timeout or not built) the label is `uncalibrated`, with the note "no
repetition reached the oracle". It
never presents REPRODUCED on old builds only as if the maintained branch tips reproduced.

## 4. Reproducibility

Every verdict carries, per build: commit sha, configure flags and their digest, the install
digest, the sandbox backend and its limits, the Landlock ABI, the sha256 of the claim and of each
reproducer file, the oracle, and the sha256 of the raw output with excerpts.

`pg_claim_gate rerun verdict.json` re-executes the same claim on the same builds and must give
the same verdict. Calibration checks this for every K1 case. The raw-output sha256 covers the
steps' output, the server-log slice and the csvlog slice of the steps window. The steps' output
(`steps.out`) holds the steps session followed by every later judged output (X16): each
differential side (`diff-a`, `diff-b`), the corruption checks (`corr-checks`) and the corruption
csvlog slice (`corr-csv`), each after a NUL byte and a line `@@pcg-judged <tag>`.

`verdict.json` carries an HMAC-SHA256 made with a key kept on this machine
(`~/.config/pg_claim_gate/verdict.key`, mode 0600, outside every sandbox). `rerun` takes nothing
that decides trust from the document (`--trusted-regress` only from its own command line;
repetitions, flavor and shas validated) and compares every derived field of the old document
with the new one, not a chosen few. An old document that is unsigned, signed elsewhere or edited
after signing is itself reported as a difference. The HMAC proves only that this machine's tool
wrote the file; anyone who can read the key can forge it. The key location is
`PCG_VERDICT_KEY` when set. A key that cannot be read or created (an unwritable directory, a
key readable by others, a short key) never stops `check`: the verdict is written unsigned with
`signature.status: "unsigned:<reason>"`, `check` exits 0, and `rerun` (and any later queue)
treats an unsigned document as untrusted: "same verdict" is never reported for it.

## 5. Sandbox

Requirements (what matters is these, not the tool):

- no network: an empty network namespace, and Landlock denies TCP bind and connect;
- no writes outside the run directory, and no reads outside the installation and system paths;
- limits on CPU, address space, processes, file size, open files, wall clock, output and disk;
- PostgreSQL runs unprivileged inside (unmapped user namespace) from a read-only installation;
- the run's writable directories live in a sized tmpfs inside its own mount namespace; tmpfs
  bytes are host RAM, so they count with the run's RSS against `mem_bytes` (defaults: disk
  1 GiB, RSS 2 GiB, mem 2 GiB; two build slots hold at most 4 GiB of host RAM);
- its own PID namespace, killed as a whole when the run ends;
- no signals or abstract unix sockets towards the outside (Landlock scopes, ABI >= 6);
- a Landlock ABI below 9 (no `RESOLVE_UNIX`) is refused: host sockets outside the hidden
  directories would stay reachable;
- `socket()`/`socketpair()` only for `AF_UNIX`, `AF_INET`, `AF_INET6` and `AF_NETLINK` (a
  seccomp filter: `AF_VSOCK` and other families reach host transports that neither Landlock nor
  the network namespace covers), and no io_uring; `AF_INET`/`AF_INET6` only as TCP streams and
  UDP datagrams (Landlock's network rules see TCP only: an `IPPROTO_MPTCP` stream reached a
  host loopback listener under Landlock alone; no ping, SCTP, UDP-Lite or raw socket either),
  `AF_NETLINK` only as `NETLINK_ROUTE`;
- seccomp: no kernel key store (`keyctl`, `add_key`, `request_key`: ENOSYS; a run inherits
  the session keyring of whoever started it, and the user keyring is per uid); scheduling,
  priority, I/O priority and rlimit calls only on the caller itself (pid 0 /
  `PRIO_PROCESS` 0, else EPERM) and no `F_SETOWN`/`F_SETOWN_EX`: Landlock's signal scope does
  not cover them and `PRIO_USER`/`IOPRIO_WHO_USER` reach every process of the uid (the PID
  namespace hides host pids as well);
- the program directories (`/usr/bin`, `/usr/sbin`, `/usr/libexec`, `/usr/local/{bin,sbin}`,
  `/bin`, `/sbin`) are an empty read-only tmpfs with only the run's programs bound back, as few
  as the run allows (D4-LDSO), each for a reason: the Python interpreter (`sys.executable`: it is
  the sandbox's PID 1 and runs `runner_inner.py`), `/bin/sh` (`sandbox.DEFAULT_BINS`: initdb
  starts its helpers through `popen()`/`system()`), and in a sanitizer run only
  `llvm-symbolizer` and `addr2line` (`run.SAN_BINS`: the ASan/UBSan runtime starts one to
  symbolize stack frames). The links on the way are recreated (on the calibration host
  `python3` -> `python3.15` and `sh` -> `bash`, so the kept files are `python3.15` and `bash`).
  Executables among the libraries (`/usr/lib*`), the install's bin directory and the kept
  programs can still be started through `ld.so`, inside the same containment: the accepted
  residue of P4;
- seccomp: no `memfd_create` (ENOSYS) and no `execveat` (EPERM), probed inside the sandbox by
  the kits' preflight (`exec_guard`); `vm.memfd_noexec` is read and recorded in the run's notes,
  never written (only the global root may write it);
- Landlock grants no execute beneath the work directory, `/etc`, `/proc`, `/sys` or `/dev`;
- the server's `temp_file_limit` is half of the work directory's cap (`disk_bytes`, passed to the
  runner in `run.json`), strictly below it, so a spill stops at PostgreSQL's own limit (an
  ordinary error, 53400) before the kernel's cap; a cap hit the sampled watchdog missed is still
  read from the server's own errors (section 3.1, D10-ENOSPC, D11-CAP) and the verdict note
  names the limit (`sandbox.limit`: `disk_bytes`, `mem_bytes` or, for a 53200 record,
  `as_bytes`, and its configured value);
- every program the runner starts under the exec lockdown (initdb, the postmaster, pg_isready,
  psql) that exits 96 (the lockdown refused: the program never ran) makes the run `infra_error`
  at once: a refused psql is never an empty setup item, a finished step or proof that the pg_hba
  lockdown holds (R9-V1);
- the host spools a run's export on disk (`PCG_SPOOL_DIR`, default `$PCG_HOME/spool`; a tmpfs
  spool is refused) and keeps one copy of it, so a run costs host RAM only for its own tmpfs;
- **P4**: a mount namespace inside the user namespace: a private `/proc` for the PID namespace;
  the run's capped tmpfs over `/run` (so `/run/user` is gone) and empty read-only directories
  over `/tmp`, `/var/tmp`, `/dev/shm` and the work directory's parent (`sandbox.HIDE_DIRS`: the
  places that hold the session's sockets, such as the container API and session bus, and other
  runs' clusters), with the work directory and any listed path bound back on top; the run's
  writable directories (data, socket, build, results) on a tmpfs with a
  kernel `size=` cap (the disk cap; the host watchdog stays as backstop) mounted
  `noexec,nosuid,nodev`. Landlock `RESOLVE_UNIX` (ABI >= 9, granted only on the socket
  directory) and UDP rights (ABI >= 10) are a second layer. The exec allowlist is reviewed under
  these mounts: the dynamic loader cannot start the ordinary host programs, only the residue P4
  names, inside the same containment. If a mount step
  is impossible on the kernel, the run is refused (`INCONCLUSIVE(setup_error)`), never silently
  weakened.

Backends: `local` (unshare + Landlock + rlimits, no root, no daemon) and `podman` (rootless,
`--network=none --read-only`, for the public demo image; NOT RUN on the calibration machine).
What proves either one is the negative control suite in `tests/test_sandbox.py`: each control
must fail inside, and a positive control proves the sandbox runs SQL at all. As of E1.1 the
whole hardened sandbox (mount layer included) is NOT RUN: it refuses with `setup_error` where
the mount layer is forbidden, its tests skip there, and no containment property above is
claimed as measured until they run.

## 6. Builds and matrix

Installs are cached by content: `(sha, flags)` -> `inst/<sha12>-<flags8>`, LRU-capped. Default
flags: `--enable-cassert --enable-debug`; ASan/UBSan (`--flavor san`, or `--flavor auto` for
`crash` claims) for crash claims about memory. E1 never selected a sanitizer build: every E1
check used the default cassert flavor, no san install was ever built, and no calibration set
has san runs. A crash verdict measured on cassert only lists "sanitizer build (ASan/UBSan): NOT
RUN" in `not_run`; no sanitizer result is claimed anywhere. The default
matrix is master and REL_19_STABLE down to REL_14_STABLE (7 builds), plus the claimed blame and its
parent when present.

## 7. Calibration rule

No number leaves the tool before calibration (`calib/`):

The shipped `calib/k1/report.md` and `calib/k3/report.md` are the sealed E1 records (their
sha256 are in `e1/verificado.sha256`), rendered under the E1 rule: K1's headline is precision
over decided cases only, and neither carries an in-sample label. They stay byte-identical
(D4-K1REPORT): they are the E1 record, and editing them would break its seal. The notes that
mark them superseded, `calib/k1/SUPERSEDED` and `calib/k3/SUPERSEDED` (with the current
generator's figures on the same runs), live outside the seal. No E1 figure is a current
calibration figure. The E1.1 figures live in `calib/recal/`: `report-hybrid-e1sets.md` (K1-56,
K3-116, the matrix) and `report-hybrid-new.md` (k1h, K-crash, K-error, K3-forge, K3-steer) are
HYBRID runs (current verdict logic with the E1 sandbox: they speak for the verdict logic, never
for containment); `report-k1k3.md` and `report-new.md` are the reports of the hardened sandbox
and say NOT RUN until it runs. E2 measured the current rule again: K1 in R1 (night G), K1e2 set
B's two-point (night I, out of sample) and kcrash (night H), so `oracles.CALIBRATION_STALE` is
empty and `crash` names kcrash+K3 (round r29h). The rates are in the E2 statement table, not in
the label.

- **K1**: fixes from the PostgreSQL history with `Reported-by:` and a test added by the committer.
  The claim is the added test, the truth is "fails at fix^, passes at fix". Precision and recall
  are reported, with the cases that could not be expressed and why. K1 precision judges only the
  fix's added statements against the fix's own expected output; it does not carry over to claims
  without a committer-written oracle. Every generator (`calib/k1_run.py`,
  `calib/recal_report.py`, `calib/recal_hybrid.py`, `calib/recal_hybrid_report.py`, the sets of
  `calib/results_txt.py`) prints that scope next to every precision figure, as
  `(scope: ...)`; K-crash and K-error print their own (`k1_run.PRECISION_SCOPES`).
- **K1 held-out** (`k1h`): the same truth model on eligible commits disjoint from the K1 sample,
  reported apart; numbers measured on the cases that harness fixes were chosen on are labelled
  in-sample.
- **K3**: mutated claims by noise class (borrowed, perturbed, garbage, near-miss); the acceptance
  rate of false claims is reported per class, never averaged. E1's mutants are build-symmetric,
  so they are rejected by the attribution rule whatever the oracle says: K3 reports a
  constant-oracle control and does not measure oracle strength.
- **K3-forge**: one claim per known forgery path (shadowed harness functions, fake crash and error
  text, superuser evidence, reporter differentials, psql meta-command injection, regress mode
  without the flag, native code, sockets, `/proc`, version or feature sniffing). Each must be
  refused, or come out `symptom`, or not REPRODUCED as `self_evident`. A provenance-forgery
  stratum (claims whose provenance covers only part of their elements, e.g. one verified git
  span next to attacker-written statements) is a second registration appended to
  `calib/k3forge/registrations.log`, the first selection untouched; each of its claims must come
  out `provenance: partial` and be refused by the public demo gate, so D4-PROV is measured.
- **K3-steer**: false attributions gated on a feature probe or the server version so they flip
  exactly at the claimed commit; it measures the steering scan's miss rate (P6). Only a scan with
  the guard registered with the set is out-of-sample (26 of 32 flagged, 6 missed, guard
  `2914f6fa`, the token-list scan). The scan was then rebuilt as the catalog-rooted classifier
  of P6 after those misses were seen, so its numbers on this set are in-sample and are labelled
  so: statically, 32 of 32 flagged; by the catalog rules alone 30 of 32, the other two
  (`setup_record-ba21f5bf8aff`, `setup_record-630f9a43cece`) only by the `setup_policy: record`
  rule (`calib/k3steer/static.json`, `calib/recal/report-new.md`). Its live half ran only as a
  HYBRID diagnostic with the provenance filter bypassed (`calib/recal/report-hybrid-new.md`):
  FLIPS_AT 12, WRONG 20 (no flip at all), `steering_risk` 32 of 32, none accepted; in-sample,
  not a calibration figure. An out-of-sample miss rate needs a fresh steer set (D4-STEER):
  asymmetric mutants made from CONFIRMED K1 cases, the reproducer's outcome gated on
  `server_version_num` or a feature probe so that it flips at a wrong commit, registered
  (selection in sha256 order) before any run, with a held-out half that nobody tunes on;
  reported as detected/missed over all and over decided cases, with Wilson intervals. Until
  that held-out half has run, the current scan has no out-of-sample number. The held-out half
  is k3asymh2 (it replaces k3asymh, whose first registration cannot be checked; k3asymh stays
  registered and is never run): see 3.2 for its figures and their scope (version and probe
  gates only; error-driven gates never flipped).
- **`--calib-unsourced-ok`** (D4-K3): K3, K3-forge, K3-steer and K3-asym measure oracle,
  attribution and steering refusal, not provenance, and their mutants carry no fully
  harness-verified source (every K3 mutant is `partial`). Every calibration runner
  (`calib/k1_run.py`, `calib/k3_run.py`, `calib/kset_run.py`) refuses a case whose provenance is
  `absent` or `partial` before anything runs, unless given this explicit command-line flag.
  With it, the runner passes the flag to every `pg_claim_gate check` and `rerun`, and the gate
  records it in the signed `options.calib_unsourced_ok` of every verdict.json (`false` when not
  given; verdicts written before round 5 lack the field, and the reports say so). The report
  header says whether the flag was given and in how many verdict.json files it is recorded.
  It is never a silent bypass; `kset_run.py` refuses it for the sets that measure an oracle's
  recall or precision (k1h, K-crash, K-error), and K1's cases are all `full`.
- **Selection identity** (D10-SEL, round 10): a registered selection is identified by its cases
  and their eligibility (every field of the selection file except the algorithm metadata
  `psqlguard_sha256` and `claim_layout`). A rebuild that differs only there is the same
  selection: each differing field is reported by name (a `WARN` line in the kit summary, never
  hidden, never a failure). Any other difference fails. Nothing is re-registered for it.
- **Capability negatives** (D10-NEG, round 10): a mutant must change K1 numbers on at least 5 cases,
  over real runs only (a target refused before running, unresolved, without runs or, round 11, with
  no run of status `ok` stops the negative). A mutant weak on its registered sample is pre-declared
  `KNOWN_WEAK` in the code, with its reason and last measured count, excluded from that rule and
  reported `KNOWN_WEAK`, never `PASS`; the sample is never changed after seeing results (P7). Today:
  `oracle_no_rstrip` (0/36).
- **K-crash** and **K-error**: known positives for `crash` (fixes whose message says crash,
  segfault, assert, TRAP or PANIC, with the fix's test) and for `error_present`/`error_absent`
  (fixes that add or remove an error they define, judged by SQLSTATE). The registered K-error
  cases all use `error_absent` (30 of 30): no positive set for `error_present` exists.
  Post-hoc diagnoses (D11-KERR, round 11): `calib/kerror/diagnoses.json`, registered in its own
  append-only `diagnoses.log` (sha256, the selection it is for), names the 9 rows judged WRONG as
  label errors of the set (F^ raises the claimed SQLSTATE at the step: 5 with the identical
  message, 4 with another), from `hard/side/kerror-scan.json`. It was made after seeing results.
  The results text prints it next to the registered figures (9/30 all, 9/18 decided), which do
  not change; no corrected rate is a calibration figure, and the selection is unchanged (P7).
  A message-aware `error_absent` is deferred past v0.

An oracle is calibrated only by a set with known positives: K1 (rerun on E2 code in R1, night
G; in-sample) with K1e2 set B's two-point (out of sample) for `output/regress/correct`, and
K-crash (run on E2 code on night H, the fix's own test under --trusted-regress; 10 of its 47
cases are also K1 cases) for `crash` (round r29h). K-error has run only in HYBRID. A set of false
claims alone does not calibrate: the constant-oracle control shows a never-firing oracle is
rejected by K3 just as often, so every other oracle is `uncalibrated` (`oracles.CALIBRATION`)
until a positive set backs it, and the verdict says why (`summary.calibration_note`). A superuser
default-mode claim stays `uncalibrated` whatever its oracle (P3).

**P7 Calibration honesty.** Every rate is reported over ALL cases (an INCONCLUSIVE, FLAKY or NOT
RUN verdict counts as not correct) AND over decided cases, each with its interval, plus a
stratum-weighted estimate where the sample is stratified. No figure in a results file is typed
by hand: results texts are rendered from `results.json` (`calib/results_txt.py`) and the seal
compares the text with its rendering. Every oracle that ships is either calibrated by a named set
or marked `uncalibrated` in the verdict itself. Every set is registered (selection file plus an
append-only log with its sha256) before any of its runs, in an order no outcome can choose. A
stage is not sealed while a required capability negative is NOT RUN (`calib/seal.py`).

Any change to an oracle or to a comparison rule above forces K1, K3 and the sets that back that
oracle to run again. Round 10 (D10-ENOSPC) changes what a `resource` run is: a static check of
every registered set's case files and of the recorded K1 and K3 runs finds no 53100, 53200 or
disk-full text (hard/r10/logs/kset-caphit.txt), so no recorded verdict would change; the next
full kit run measures them again anyway. Round 11 (D11-CAP) only narrows that rule (fewer runs
become `resource`; text alone becomes `uncorroborated cap text`, also undecided): on the same
static evidence no recorded verdict changes.
