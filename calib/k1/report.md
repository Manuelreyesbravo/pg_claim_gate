# K1 calibration report

Selection sha256 `de1e8dc7626b21ddf4ffcbe0be7d8bdb0a0ca207091c68d43c1c3b50d514ec05` (the last line
of registrations.log), 56 cases. Generated 2026-11-05T16:09:25Z by `calib/k1_run.py report` from
`calib/k1/runs/`; every number below is recomputed from those files.

## Definitions

- Truth per case: the bug is present at F^ (`fixed_by^`, the fix's first parent) and absent at F
  (`fixed_by`, the fix commit).
- Per build label, from the per-build verdict of `pg_claim_gate check --branches fixed_by,fixed_by^
  --reps 3`:
  TP = REPRODUCED at F^; FN = NOT_REPRODUCED at F^; FP = REPRODUCED at F; TN = NOT_REPRODUCED at F.
- FLAKY(k/n) and INCONCLUSIVE(reason) are their own columns: they are never TP, TN, FP or FN, and
  never counted as correct. A case that did not run is NOT RUN.
- precision = TP / (TP + FP); recall = TP / (TP + FN); 95% Wilson score intervals (z = 1.959964) on
  those raw counts.
- fixed_by CONFIRMED = REPRODUCED at F^ and NOT_REPRODUCED at F (contract 3.2).
- rerun SAME = `pg_claim_gate rerun verdict.json` exits 0 and prints `SAME verdict`.
- Wall time per verdict = wall clock of the `check` process (builds were prebuilt, so it is runs
  plus cached-install lookups). CPU = user + sys rusage of the `check` process tree as reaped by
  wait4 (processes killed with the sandbox PID namespace may be missing: a lower bound). Medians are
  statistics.median (interpolated for even n); p90 is nearest-rank.
- NOT_EXPRESSIBLE (static) = selection.json exclusions whose first reason is one of
  `non_utf8_test_file`, `needs_test_module`, `disallowed_meta_command`, `runner_guard_rejects`,
  `expected_unalignable`, `ambiguous_expected_alternative`, `no_added_statement` (the claim could
  not be written as a regress-mode claim); the other exclusions are out of scope for E1.

## Exclusions (static, from selection.json)

| reason | count |
|---|---|
| test_only_commit | 27 |
| isolation_only | 17 |
| tap_only | 1 |
| zero_added_test_lines | 4 |
| regress_c_or_data_files | 5 |
| locale_or_icu_only | 13 |
| external_library | 5 |
| new_feature | 2 |
| disallowed_meta_command (NOT_EXPRESSIBLE) | 17 |

NOT_EXPRESSIBLE cases: c652cd3f94d5 \o; aa4c52b808f7 \COPY; a16c31d39c8b \quit; 3045a25ba813 \copy;
d34ce773d2d3 \quit; a8c2547eaac7 \p \r; 4df5fe3833a8 \crosstabview; 3f3280491838 \copy; d21604e17e49
\bind \bind_named \close_prepared \endpipeline \flush \flushrequest \g \gdesc \getresults \gx \parse
\reset \sendpipeline \startpipeline \syncpipeline \watch; 2f1b16e867e7 \copy; 9f4fd119b2cb \quit;
16edc1b94fc2 \bind; 327b7324d071 \copy; 71ea0d679543 \? \C \T \bind \bind_named \c \cd
\close_prepared \conninfo \copy \copyright \crosstabview \e \echo \ef \encoding \endpipeline
\errverbose \ev \f \flush \flushrequest \g \gdesc \getresults \gx \h \html \i \ir \lo \lo_list \o \p
\parse \password \prompt \pset \q \reset \restrict \s \sendpipeline \setenv \startpipeline
\syncpipeline \unrestrict \warn; 90260e2ec6bb \quit; e708ffe79df0 \copy; db22b900244d \copy.

## Builds

ensure_install calls 119: built 119, cached 0, failed calls 0; shas failing at their last call: 0
[].
Fresh build wall: n=119 sum=3431.6 s median=12.4 s p90=67.5 s max=92.9 s.

## Round 0 (first pass)

Cases 56, checked 56.

| per-build verdict | F^ | F |
|---|---|---|
| INCONCLUSIVE(feature_absent) | 5 | 1 |
| INCONCLUSIVE(not_run) | 13 | 9 |
| INCONCLUSIVE(setup_error) | 5 | 5 |
| INCONCLUSIVE(timeout) | 1 | 0 |
| NOT_REPRODUCED | 2 | 41 |
| REPRODUCED | 30 | 0 |

TP 30, FN 2, FP 0, TN 41.
precision 1.0 (Wilson 95% [0.8865, 1.0], 30/30); recall 0.9375 (Wilson 95% [0.7985, 0.9827], 30/32).
fixed_by: {'CONFIRMED': 30, 'UNTESTED': 24, 'WRONG': 2}.
rerun: SAME 56, DIFFERENT 0, NOT RUN 0. Refused at run time (claim_refused): 0.
check wall s {'n': 56, 'median': 6.22, 'p90': 9.73}; check CPU s {'n': 56, 'median': 3.96, 'p90':
7.53}; rerun wall s {'n': 56, 'median': 6.51, 'p90': 10.17}; rerun CPU s {'n': 56, 'median': 4.26,
'p90': 8.07}.

Abbreviations: R = REPRODUCED, NR = NOT_REPRODUCED, I(x) = INCONCLUSIVE(x).

Per-rep details (status, reason, detail) are in results.json `rows[].rep_notes`.

| case | stratum | F^ | F | fixed_by | rerun same | wall s |
|---|---|---|---|---|---|---|
| 0417bf52969a | rules-triggers | R | NR | CONFIRMED | True | 7.0 |
| 0e13b13d26e8 | ddl | I(not_run) | I(not_run) | UNTESTED | True | 3.21 |
| 140fdfcdf12d | dml | I(feature_absent) | NR | UNTESTED | True | 8.22 |
| 21c69dc73f9d | dml | R | NR | CONFIRMED | True | 6.04 |
| 291a4bd2ca1c | foreign_key | R | NR | CONFIRMED | True | 8.63 |
| 2e1d4fdb10e6 | replication | R | NR | CONFIRMED | True | 6.16 |
| 303c9b36205d | planner-query | R | NR | CONFIRMED | True | 5.78 |
| 346fbdcc2a92 | contrib-inspect | I(timeout) | NR | UNTESTED | True | 230.93 |
| 43451a7a2b33 | contrib-index-types | R | NR | CONFIRMED | True | 5.57 |
| 44890442398c | contrib-index-types | I(not_run) | I(not_run) | UNTESTED | True | 3.11 |
| 4618045bee4a | types | I(not_run) | I(not_run) | UNTESTED | True | 3.6 |
| 4fac4c1085ab | security | R | NR | CONFIRMED | True | 7.66 |
| 5069fef1cfae | generated | I(not_run) | I(not_run) | UNTESTED | True | 3.38 |
| 5107398e6d5e | contrib-fdw | I(feature_absent) | NR | UNTESTED | True | 25.06 |
| 519fa0433b37 | json | R | NR | CONFIRMED | True | 5.94 |
| 5548a969b65d | generated | R | NR | CONFIRMED | True | 8.77 |
| 5984ea868eee | replication | I(feature_absent) | NR | UNTESTED | True | 6.65 |
| 5e4fcbe531c6 | stats | R | NR | CONFIRMED | True | 9.73 |
| 610976420a33 | dml | I(not_run) | NR | UNTESTED | True | 7.09 |
| 63920eb099ab | contrib-planner | I(setup_error) | I(setup_error) | UNTESTED | True | 4.17 |
| 648818ba3876 | contrib-fdw | R | NR | CONFIRMED | True | 80.88 |
| 68ace967c16b | foreign_key | R | NR | CONFIRMED | True | 10.34 |
| 6d6348f0329d | stats | R | NR | CONFIRMED | True | 6.38 |
| 720f0f89d696 | graph | I(not_run) | NR | UNTESTED | True | 5.94 |
| 7f4fb058076a | replication | R | NR | CONFIRMED | True | 5.97 |
| 81f72115cf18 | partition | R | NR | CONFIRMED | True | 5.68 |
| 8b29b8da78ea | planner-join | R | NR | CONFIRMED | True | 5.86 |
| 918683d12d84 | contrib-index-types | R | NR | CONFIRMED | True | 6.22 |
| 94d32ce1a63c | types | R | NR | CONFIRMED | True | 6.97 |
| 957ba9ff1406 | contrib-inspect | I(not_run) | NR | UNTESTED | True | 5.09 |
| 96e2af605043 | ddl | NR | NR | WRONG | True | 6.21 |
| 98fc31d64991 | security | I(not_run) | I(not_run) | UNTESTED | True | 3.32 |
| 999ce9bcd808 | rules-triggers | I(not_run) | NR | UNTESTED | True | 7.87 |
| 9d124a14b3d4 | json | R | NR | CONFIRMED | True | 6.48 |
| 9eb6068fb64c | contrib-planner | I(setup_error) | I(setup_error) | UNTESTED | True | 3.18 |
| 9f12da78d953 | stats | I(not_run) | I(not_run) | UNTESTED | True | 3.3 |
| a40fdf658862 | contrib-fdw | R | NR | CONFIRMED | True | 9.04 |
| ac3bcc041c5c | graph | R | NR | CONFIRMED | True | 6.77 |
| b70d5672d0c5 | contrib-inspect | R | NR | CONFIRMED | True | 6.36 |
| bd65cb3cd48a | contrib-decoding | I(not_run) | I(not_run) | UNTESTED | True | 3.56 |
| c1408956e393 | partition | R | NR | CONFIRMED | True | 9.09 |
| c1c5d28f4a2d | contrib-decoding | I(setup_error) | I(setup_error) | UNTESTED | True | 3.83 |
| c6a79be3f3c7 | generated | R | NR | CONFIRMED | True | 8.7 |
| c83a38758d2a | foreign_key | I(not_run) | I(not_run) | UNTESTED | True | 3.42 |
| cd5fd08be7ec | json | R | NR | CONFIRMED | True | 5.79 |
| cd7b204b2df9 | contrib-decoding | I(setup_error) | I(setup_error) | UNTESTED | True | 3.4 |
| cdae794af31b | partition | I(feature_absent) | NR | UNTESTED | True | 7.31 |
| d007800f02a7 | planner-query | R | NR | CONFIRMED | True | 6.43 |
| d0eac3cafb01 | graph | NR | NR | WRONG | True | 5.99 |
| dca6a9e320e0 | security | R | NR | CONFIRMED | True | 8.14 |
| e28cf96e9351 | planner-join | I(feature_absent) | I(feature_absent) | UNTESTED | True | 24.94 |
| e7f4463e869c | ddl | R | NR | CONFIRMED | True | 7.47 |
| f14ea34d6e56 | rules-triggers | R | NR | CONFIRMED | True | 6.22 |
| f87375bfba5c | contrib-planner | I(setup_error) | I(setup_error) | UNTESTED | True | 3.84 |
| fedfcf66506f | planner-query | I(not_run) | I(not_run) | UNTESTED | True | 3.66 |
| ffeda04259bb | planner-join | R | NR | CONFIRMED | True | 6.43 |

## Round 1

Cases 56, checked 56.

| per-build verdict | F^ | F |
|---|---|---|
| INCONCLUSIVE(feature_absent) | 7 | 3 |
| INCONCLUSIVE(timeout) | 1 | 0 |
| NOT_REPRODUCED | 4 | 53 |
| REPRODUCED | 44 | 0 |

TP 44, FN 4, FP 0, TN 53.
precision 1.0 (Wilson 95% [0.9197, 1.0], 44/44); recall 0.9167 (Wilson 95% [0.8045, 0.9671], 44/48).
fixed_by: {'CONFIRMED': 44, 'UNTESTED': 8, 'WRONG': 4}.
rerun: SAME 56, DIFFERENT 0, NOT RUN 0. Refused at run time (claim_refused): 0.
check wall s {'n': 56, 'median': 5.78, 'p90': 8.43}; check CPU s {'n': 56, 'median': 3.45, 'p90':
6.24}; rerun wall s {'n': 56, 'median': 5.72, 'p90': 8.42}; rerun CPU s {'n': 56, 'median': 3.42,
'p90': 6.26}.

Abbreviations: R = REPRODUCED, NR = NOT_REPRODUCED, I(x) = INCONCLUSIVE(x).

Per-rep details (status, reason, detail) are in results.json `rows[].rep_notes`.

| case | stratum | F^ | F | fixed_by | rerun same | wall s |
|---|---|---|---|---|---|---|
| 0417bf52969a | rules-triggers | R | NR | CONFIRMED | True | 5.72 |
| 0e13b13d26e8 | ddl | NR | NR | WRONG | True | 6.52 |
| 140fdfcdf12d | dml | I(feature_absent) | NR | UNTESTED | True | 6.35 |
| 21c69dc73f9d | dml | R | NR | CONFIRMED | True | 5.62 |
| 291a4bd2ca1c | foreign_key | R | NR | CONFIRMED | True | 8.4 |
| 2e1d4fdb10e6 | replication | R | NR | CONFIRMED | True | 5.53 |
| 303c9b36205d | planner-query | R | NR | CONFIRMED | True | 5.77 |
| 346fbdcc2a92 | contrib-inspect | I(timeout) | NR | UNTESTED | True | 230.13 |
| 43451a7a2b33 | contrib-index-types | R | NR | CONFIRMED | True | 5.04 |
| 44890442398c | contrib-index-types | R | NR | CONFIRMED | True | 4.93 |
| 4618045bee4a | types | R | NR | CONFIRMED | True | 5.87 |
| 4fac4c1085ab | security | R | NR | CONFIRMED | True | 6.26 |
| 5069fef1cfae | generated | R | NR | CONFIRMED | True | 6.25 |
| 5107398e6d5e | contrib-fdw | I(feature_absent) | NR | UNTESTED | True | 13.66 |
| 519fa0433b37 | json | R | NR | CONFIRMED | True | 5.72 |
| 5548a969b65d | generated | R | NR | CONFIRMED | True | 6.6 |
| 5984ea868eee | replication | I(feature_absent) | NR | UNTESTED | True | 6.4 |
| 5e4fcbe531c6 | stats | R | NR | CONFIRMED | True | 8.43 |
| 610976420a33 | dml | R | NR | CONFIRMED | True | 6.21 |
| 63920eb099ab | contrib-planner | NR | NR | WRONG | True | 6.3 |
| 648818ba3876 | contrib-fdw | R | NR | CONFIRMED | True | 74.52 |
| 68ace967c16b | foreign_key | R | NR | CONFIRMED | True | 8.41 |
| 6d6348f0329d | stats | R | NR | CONFIRMED | True | 6.07 |
| 720f0f89d696 | graph | R | NR | CONFIRMED | True | 5.67 |
| 7f4fb058076a | replication | R | NR | CONFIRMED | True | 5.56 |
| 81f72115cf18 | partition | R | NR | CONFIRMED | True | 5.47 |
| 8b29b8da78ea | planner-join | R | NR | CONFIRMED | True | 5.66 |
| 918683d12d84 | contrib-index-types | R | NR | CONFIRMED | True | 4.99 |
| 94d32ce1a63c | types | R | NR | CONFIRMED | True | 5.55 |
| 957ba9ff1406 | contrib-inspect | I(feature_absent) | I(feature_absent) | UNTESTED | True | 4.83 |
| 96e2af605043 | ddl | NR | NR | WRONG | True | 5.78 |
| 98fc31d64991 | security | R | NR | CONFIRMED | True | 5.41 |
| 999ce9bcd808 | rules-triggers | R | NR | CONFIRMED | True | 6.65 |
| 9d124a14b3d4 | json | R | NR | CONFIRMED | True | 5.6 |
| 9eb6068fb64c | contrib-planner | R | NR | CONFIRMED | True | 4.95 |
| 9f12da78d953 | stats | R | NR | CONFIRMED | True | 5.56 |
| a40fdf658862 | contrib-fdw | R | NR | CONFIRMED | True | 7.79 |
| ac3bcc041c5c | graph | R | NR | CONFIRMED | True | 5.75 |
| b70d5672d0c5 | contrib-inspect | R | NR | CONFIRMED | True | 5.18 |
| bd65cb3cd48a | contrib-decoding | R | NR | CONFIRMED | True | 4.96 |
| c1408956e393 | partition | R | NR | CONFIRMED | True | 7.2 |
| c1c5d28f4a2d | contrib-decoding | R | NR | CONFIRMED | True | 5.01 |
| c6a79be3f3c7 | generated | R | NR | CONFIRMED | True | 6.6 |
| c83a38758d2a | foreign_key | R | NR | CONFIRMED | True | 6.9 |
| cd5fd08be7ec | json | R | NR | CONFIRMED | True | 5.62 |
| cd7b204b2df9 | contrib-decoding | R | NR | CONFIRMED | True | 5.22 |
| cdae794af31b | partition | I(feature_absent) | NR | UNTESTED | True | 6.48 |
| d007800f02a7 | planner-query | R | NR | CONFIRMED | True | 6.21 |
| d0eac3cafb01 | graph | NR | NR | WRONG | True | 5.6 |
| dca6a9e320e0 | security | R | NR | CONFIRMED | True | 6.71 |
| e28cf96e9351 | planner-join | I(feature_absent) | I(feature_absent) | UNTESTED | True | 21.15 |
| e7f4463e869c | ddl | R | NR | CONFIRMED | True | 6.09 |
| f14ea34d6e56 | rules-triggers | R | NR | CONFIRMED | True | 5.56 |
| f87375bfba5c | contrib-planner | R | NR | CONFIRMED | True | 4.95 |
| fedfcf66506f | planner-query | I(feature_absent) | I(feature_absent) | UNTESTED | True | 21.48 |
| ffeda04259bb | planner-join | R | NR | CONFIRMED | True | 5.62 |

## Harness fixes

<!-- harness-fixes:begin -->
Round 1 = the first-pass build set and claims, unchanged, after three harness fixes. The
registered selection, the case files and the builds were not touched. runner_inner.py sha256
1e45b040cf85... -> 756af7a9ebb7..., oracles.py 15e6a1ce1e69... -> 083151b640ec...

1. Install libpq (runner_inner.py, `client_env`, `install_libdir`). Root cause: builds are
   configured with a constant `--prefix` and relocated with `make install prefix=<inst>`, so
   every binary's RUNPATH is `~/lab-pg/report-gate/prefix/cassert/lib` (empty). The loader
   fell back to the system `/lib64/libpq.so.5` (libpq-18.4-4.fc45): `ldd inst/fedfcf66506f-*/
   bin/psql` -> `/lib64/libpq.so.5`; with `LD_LIBRARY_PATH=<inst>/lib` -> `<inst>/lib/libpq.so.5`.
   Psql builds needing a newer libpq died before any SQL ("undefined symbol: PQservice"); the
   others ran with a foreign libpq. Fix: the runner sets `LD_LIBRARY_PATH=<prefix>/lib` for
   initdb, postgres, psql and pg_isready. Before: 9 cases INCONCLUSIVE(not_run) at both F and
   F^ (18 builds). After: 0. Test: `RegressMode.test_binaries_use_the_install_libpq`.
2. Lost connection in regress compare (oracles.py `_regress`). Root cause: when a judged step
   crashed the backend, the later judged steps never ran and the oracle answered "judged step
   N did not run" (not_run), while pg_regress reports the same situation as a failing test
   (every later block of the .out differs). Fix: a judged step that did not run AFTER an
   executed step that lost the connection is a differing block; without a lost connection
   before it, it stays NOT RUN, and timeouts/resource stops are never converted. Before:
   720f0f89d696 and 957ba9ff1406 F^ INCONCLUSIVE(not_run) with a TRAP / signal 11 in the
   steps window, 610976420a33 and 999ce9bcd808 F^ INCONCLUSIVE(not_run) too (round 0 also had
   the libpq problem). After: 720f0f89d696, 610976420a33, 999ce9bcd808 REPRODUCED at F^;
   957ba9ff1406 see fix 3. Test: `PureRules.test_regress_lost_connection_makes_later_judged_
   blocks_differ`. This changes a comparison rule: K3 must run again (contract section 7).
3. Regress mode does not pre-create extensions (runner_inner.py `modules_available`). Root
   cause: the harness ran `CREATE EXTENSION IF NOT EXISTS` for every module of a contrib
   claim; pg_regress does not (the test creates its own, a second CREATE EXTENSION is an
   "already exists" block), and some modules are not extensions (auto_explain is LOADed,
   test_decoding is an output plugin, pg_plan_advice). Fix: in regress mode the harness only
   checks that each module is an available extension or a loadable library. Before: 5 cases
   INCONCLUSIVE(setup_error) "extension ... is not available" at both F and F^ (9eb6068fb64c
   auto_explain, c1c5d28f4a2d and cd7b204b2df9 test_decoding, 63920eb099ab and f87375bfba5c
   pg_plan_advice). After: 0 setup_error; 9eb6068fb64c, c1c5d28f4a2d, cd7b204b2df9,
   f87375bfba5c CONFIRMED, 63920eb099ab NOT_REPRODUCED at both (FN). Side effect, reported
   rather than hidden: 957ba9ff1406 (pageinspect brin.sql) became INCONCLUSIVE(feature_absent)
   at both F and F^ (`extension "pageinspect" does not exist`): under pg_regress the extension
   is created by page.sql, an earlier test of the same REGRESS list, so round 0's F verdict
   came from the harness pre-creating it. This is the schedule-dependency issue below.
   Tests: `RegressMode.test_regress_mode_does_not_precreate_extensions`,
   `test_regress_mode_module_that_is_not_an_extension`, `test_regress_mode_missing_module_is_
   setup_error`.

Not fixed (no second round): schedule dependencies. pg_regress runs a test after the earlier
tests of its schedule (parallel_schedule, or the contrib REGRESS list); a claim replays only
test_setup.sql. 3 cases are INCONCLUSIVE(feature_absent) at both builds in round 1 for that
reason: e28cf96e9351 (`b_star`, created by create_table.sql), fedfcf66506f (`newavg`, from
create_aggregate.sql), 957ba9ff1406 (pageinspect, from page.sql). 3/56 does not dominate, and a
fix belongs to the extractor (setup = the preceding schedule) rather than to the runner.

### Round 1 cases that are not CONFIRMED (12), read case by case after the run

None of these was excluded or changed; they stay in every count above.

- FN (4). In all four, every judged block at F^ equals the expected output. Two causes, after
  an independent audit that read `git show` of each fix:
  - Real non-reproduction in regress mode (2): 0e13b13d26e8 (pg_dump fix; the bug shows only
    in the TAP test, the regress statements only create objects) and 63920eb099ab
    (pg_plan_advice: the fix restricts the syntax and the test only switches to the
    schema-qualified form, which F^ accepts too).
  - Judging-rule flaw (2): 96e2af605043 and d0eac3cafb01. The discriminating change is in the
    expected output of an UNCHANGED statement (`ADD CONSTRAINT nn NOT NULL a` gains an ERROR;
    an error text changes "vertexes" -> "vertices"). Only added statements are judged
    (`k1_build.py`, judged-block rule), so those blocks are context and never compared;
    pg_regress would fail at F^. d0eac3cafb01 is also a wording change, not a bug, which the
    Reported-by universe let in. Fix planned for E2: judge every block whose expected output
    the fix changed. That changes a compare rule, so K1 and K3 are recalibrated after it.
- INCONCLUSIVE(feature_absent) at F^ only (the F^ build lacks what the fix's test uses, contract
  rule 42601/42704/42P01): 5984ea868eee (new EXCEPT TABLE syntax), 5107398e6d5e (postgres_fdw
  syntax at step 2086), cdae794af31b (`tp_all`), 140fdfcdf12d (42704 "no value found for
  parameter 1", which is the bug's own error under EXPLAIN; the rule makes it undecided).
- INCONCLUSIVE(timeout) at F^: 346fbdcc2a92 "pg_surgery: Fix infinite loop on large TID
  arrays" — the bug is a hang, and a hang is a timeout by contract, never REPRODUCED.
- INCONCLUSIVE(feature_absent) at both builds: e28cf96e9351, fedfcf66506f, 957ba9ff1406
  (schedule dependency, above).

### Matrix sample notes

The matrix ran with the round-1 harness. No cell fired on a branch that contains the fix
(0 VIOLATION). The 19 "undecided" cells are INCONCLUSIVE, not NOT_REPRODUCED: the
master-era test does not run unchanged on older branches (functions and roles from other
tests are missing: pg_get_acl(regclass, oid, integer) on 16/17, regress_priv_user2 on 14/15),
and on master/REL_19 tips `UPDATE ... FOR PORTION OF` is a syntax error (it exists at F and is
gone at the tips), so 648818ba3876 and 4fac4c1085ab are feature_absent there; 648818ba3876
(postgres_fdw, 2129 steps) reaches the 60 s steps limit on REL_14..REL_18. 63920eb099ab is
INCONCLUSIVE(setup_error) where pg_plan_advice does not exist (REL_14..REL_18), and there the
fix is not on the branch either.

### Independent audit (after the run; nothing re-run or excluded)

- Every count in this report was recomputed from `calib/k1/runs/` by a separate script and
  matches. The selection was registered (06:47:02Z) before the first run (06:55:56Z), and the
  run set equals the selection in both rounds.
- TP spot-check, the first 5 round-1 TPs in sha256 order, each re-run at F^ and compared with
  `git show` of the fix: 4 of 5 differ because of the bug (720f0f89d696, 5069fef1cfae,
  519fa0433b37, ffeda04259bb). 648818ba3876 differs only by an error message the same commit
  reworded ("was lost" -> "cannot be used due to abort cleanup failure"); the crash path
  (FETCH c) equals the expected output at F^. It is a TP under the K1 truth model (the fix's
  test fails at F^, as pg_regress would) but not evidence of the bug. So "REPRODUCED at F^"
  means "the fix's test fails at F^", not "the bug was observed".
- Not detected by K1: disabling the trailing-whitespace normalisation changes 0 of 36
  eligible K1 cases (calib/negatives/report.md); only 2 unit tests guard that rule.
<!-- harness-fixes:end -->

## Matrix sample

The first 6 cases in sha256(full sha hex) order whose commit message carries `Backpatch-through:`,
on master and REL_19_STABLE..REL_14_STABLE tips, 3 reps. Partial truth: a branch that contains the
fix (F is an ancestor, or a commit with F's subject and Reported-by trailers within 60 days of F)
must be NOT_REPRODUCED, or INCONCLUSIVE(setup_error) when the test cannot run there. truth: ok =
that; VIOLATION = REPRODUCED or FLAKY on a branch with the fix; undecided = any other INCONCLUSIVE
on a branch with the fix; no truth = the fix is not on the branch (nothing is known there).

Totals over the 42 (case, branch) cells: no truth: 15; ok: 8; undecided: 19.

### 291a4bd2ca1c (rerun SAME: True)

| branch | sha | verdict | contains fix | fix commit | truth |
|---|---|---|---|---|---|
| master | 627c4df3b73a | NR | True | 291a4bd2ca1c F itself | ok |
| REL_19_STABLE | 2f2c923c3350 | NR | True | acdfaee1b947 backpatch | ok |
| REL_18_STABLE | 7150d0fd4941 | NR | False |  - | no truth |
| REL_17_STABLE | 31af62f380c6 | I(feature_absent) | False |  - | no truth |
| REL_16_STABLE | 2dd680013e75 | I(feature_absent) | False |  - | no truth |
| REL_15_STABLE | 861a9c4026e6 | I(feature_absent) | False |  - | no truth |
| REL_14_STABLE | 9e77656a91f4 | I(feature_absent) | False |  - | no truth |

### 4fac4c1085ab (rerun SAME: True)

| branch | sha | verdict | contains fix | fix commit | truth |
|---|---|---|---|---|---|
| master | 627c4df3b73a | I(feature_absent) | True | 4fac4c1085ab F itself | undecided |
| REL_19_STABLE | 2f2c923c3350 | I(feature_absent) | True | 424fb7160bc5 backpatch | undecided |
| REL_18_STABLE | 7150d0fd4941 | I(feature_absent) | True | 2780538433fc backpatch | undecided |
| REL_17_STABLE | 31af62f380c6 | I(feature_absent) | True | d1c8aa0b09f1 backpatch | undecided |
| REL_16_STABLE | 2dd680013e75 | I(feature_absent) | True | 7ce056b1798b backpatch | undecided |
| REL_15_STABLE | 861a9c4026e6 | I(feature_absent) | True | 6dbedd48b7c5 backpatch | undecided |
| REL_14_STABLE | 9e77656a91f4 | I(feature_absent) | True | 1a358b8f2a28 backpatch | undecided |

### 519fa0433b37 (rerun SAME: True)

| branch | sha | verdict | contains fix | fix commit | truth |
|---|---|---|---|---|---|
| master | 627c4df3b73a | NR | True | 519fa0433b37 F itself | ok |
| REL_19_STABLE | 2f2c923c3350 | NR | True | 519fa0433b37 F itself | ok |
| REL_18_STABLE | 7150d0fd4941 | NR | True | 15ba0702c1ae backpatch | ok |
| REL_17_STABLE | 31af62f380c6 | NR | True | b5511fed500e backpatch | ok |
| REL_16_STABLE | 2dd680013e75 | I(feature_absent) | False |  - | no truth |
| REL_15_STABLE | 861a9c4026e6 | I(feature_absent) | False |  - | no truth |
| REL_14_STABLE | 9e77656a91f4 | I(feature_absent) | False |  - | no truth |

### 63920eb099ab (rerun SAME: True)

| branch | sha | verdict | contains fix | fix commit | truth |
|---|---|---|---|---|---|
| master | 627c4df3b73a | NR | True | 63920eb099ab F itself | ok |
| REL_19_STABLE | 2f2c923c3350 | NR | True | 3201ea8f171a backpatch | ok |
| REL_18_STABLE | 7150d0fd4941 | I(setup_error) | False |  - | no truth |
| REL_17_STABLE | 31af62f380c6 | I(setup_error) | False |  - | no truth |
| REL_16_STABLE | 2dd680013e75 | I(setup_error) | False |  - | no truth |
| REL_15_STABLE | 861a9c4026e6 | I(setup_error) | False |  - | no truth |
| REL_14_STABLE | 9e77656a91f4 | I(setup_error) | False |  - | no truth |

### 648818ba3876 (rerun SAME: True)

| branch | sha | verdict | contains fix | fix commit | truth |
|---|---|---|---|---|---|
| master | 627c4df3b73a | I(feature_absent) | True | 648818ba3876 F itself | undecided |
| REL_19_STABLE | 2f2c923c3350 | I(feature_absent) | True | 648818ba3876 F itself | undecided |
| REL_18_STABLE | 7150d0fd4941 | I(timeout) | True | c318777da8b8 backpatch | undecided |
| REL_17_STABLE | 31af62f380c6 | I(timeout) | True | af8f9248fbe7 backpatch | undecided |
| REL_16_STABLE | 2dd680013e75 | I(timeout) | True | 1352651c21ab backpatch | undecided |
| REL_15_STABLE | 861a9c4026e6 | I(timeout) | True | 34c18a22556e backpatch | undecided |
| REL_14_STABLE | 9e77656a91f4 | I(timeout) | True | fd5b36ab1891 backpatch | undecided |

### e28cf96e9351 (rerun SAME: True)

| branch | sha | verdict | contains fix | fix commit | truth |
|---|---|---|---|---|---|
| master | 627c4df3b73a | I(feature_absent) | True | e28cf96e9351 F itself | undecided |
| REL_19_STABLE | 2f2c923c3350 | I(feature_absent) | True | 2d48d0f153dc backpatch | undecided |
| REL_18_STABLE | 7150d0fd4941 | I(feature_absent) | True | 37b6e2657c09 backpatch | undecided |
| REL_17_STABLE | 31af62f380c6 | I(feature_absent) | True | ccb7d9dba1c3 backpatch | undecided |
| REL_16_STABLE | 2dd680013e75 | I(feature_absent) | True | 54ac06f31b75 backpatch | undecided |
| REL_15_STABLE | 861a9c4026e6 | I(feature_absent) | False |  - | no truth |
| REL_14_STABLE | 9e77656a91f4 | I(feature_absent) | False |  - | no truth |

