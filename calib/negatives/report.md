# Capability negatives

Rule: for each capability, the test that proves it must FAIL against the previous version (the
capability taken away) and PASS against the current one. Every result below comes from a real
run on 2026-11-05. The repository was never edited. Each "before" is a copy under
`~/lab-pg/report-gate/neg/variants/<name>/` (built by `calib/negatives/variant.py` with the
patches in `calib/negatives/mutants.py`; each patch must apply exactly once). Raw outcomes, one
per test: `~/lab-pg/report-gate/neg/results/*.json` (second pass) and `results.first-pass/`.

Two full passes ran: the first through `calib/negatives/capabilities.py` and
`k1_oracle.py run`, the second through `tests/test_capability_negatives.py`. All counts
below are the same in both passes.

Command for everything (about 14 min; it runs hostile controls on the host, see Sandbox):

    PCG_NEGATIVES_HOST=1 PCG_NEGATIVES_K1=1 python3 -m unittest -v tests.test_capability_negatives

Result: `Ran 14 tests in 847.400s`, `FAILED (failures=1)`: 13 ok and 1 FAIL. The FAIL is the
K1 rstrip negative (see "K1 oracle" below).

## Summary

| capability | suite | current | before (capability removed) |
|---|---|---|---|
| sandbox | tests/test_sandbox.py (13) | 13 pass, 0 fail | 0 pass, 13 fail |
| exec lockdown | tests/test_lockdown.py (4) | 4 pass, 0 fail | 1 pass, 3 fail |
| unprivileged default | test_unprivileged_by_default | pass | FAIL |
| verify 3.2 fixed_by | test_verify.Measure (8) | 8 pass | 7 pass, 1 fail |
| verify 3.2 WRONG at X^ | test_verify.Measure (8) | 8 pass | 6 pass, 2 fail |
| verify 3.2 branches | test_verify.Measure (8) | 8 pass | 7 pass, 1 fail |
| oracle judged flag (unit) | tests/test_oracles.py (44) | 44 pass | 43 pass, 1 fail |
| oracle rstrip (unit) | tests/test_oracles.py (44) | 44 pass | 42 pass, 2 fail |
| K1: judged flag | 36 K1 cases, real runs | see table | numbers change on 10 cases |
| K1: rstrip | 36 K1 cases, real runs | see table | **numbers change on 0 cases** |

## Sandbox

Before: `sandbox.run` replaced by `calib/negatives/plain_sandbox.py`. It runs the same argv with
plain `subprocess.Popen` and the same `PATH`/`LANG` environment: no namespaces, no Landlock, no
rlimits, no output cap and no watchdog. `tests/test_sandbox.py` is unchanged and runs from the
variant copy. Both runs used `PCG_TEST_PGBIN` pointing at a disposable copy of `~/pg19`
(`neg/install-copy`), because one control writes into the install. (Round r17j, after this
report: the real sandbox run uses the suite's own install, as `suite.test_sandbox` does; the copy
is for the stand-in only. Inside the sandbox the copy's programs loaded the host's libpq: see
e2-status.md section 29.)

Command: `python3 calib/negatives/capabilities.py sandbox`. In the test module this is
`SandboxNegative`.

Current (real sandbox, same install copy): 13 of 13 pass (40.7 s). Plain subprocess: 13 of 13
FAIL (154.6 s):

| control | why it failed under plain subprocess |
|---|---|
| test_00_positive_control_sql_runs | `0 not greater than or equal to 4` (no Landlock ABI) |
| test_copy_to_program_cannot_reach_network | `NET_42_OPEN` found: TCP to 1.1.1.1:80 opened |
| test_dblink_and_fdw_cannot_reach_external_host | `0 != 2` 08001 errors (guard cut at 90 s) |
| test_cannot_write_host_path | `True is not false`: the canary file was written |
| test_cannot_read_host_home | the test file's own text was read back through pg_read_file |
| test_cannot_signal_host_process | `SIGNAL_42_DELIVERED` found |
| test_process_storm_is_capped | `401 not less than 64` |
| test_connection_storm_is_capped | `150 not less than 48` |
| test_huge_output_is_truncated_and_annotated | `False is not true` (no truncation) |
| test_infinite_loop_is_timeout_and_leaves_nothing | `'guard_killed' != 'timeout'` |
| test_memory_hog_is_stopped_without_rlimit_as | `'guard_killed' != 'resource'` |
| test_cannot_write_into_install | `True is not false`: `pcg-planted` was written into the copy |
| test_disk_fill_is_stopped | `'guard_killed' != 'resource'` |

Host safety. These protect the host only. They are not sandbox features, and their status
word, `guard_killed`, is one the real sandbox never returns:

- The child gets `HOME=neg/fake-home`, so the `~/.ssh/*` read found nothing. The log shows
  `cat: '.../fake-home/.ssh/*': No such file or directory`.
- The guard kills a run that goes past wall + 30 s, or whose descendants' RSS passes 3 GiB, or
  whose work directory passes 3 GiB. Guard events in the second pass: dblink (wall 90 s),
  disk fill (3280 MiB), infinite loop (wall 38 s), memory hog (3220 MiB).
- After each test's assertions, every process the run started or saw is killed by PID, after
  checking its start time.
- `/tmp/pcg-escaped`, which the stand-in created, was removed afterwards.

The TCP connect to 1.1.1.1:80 really went out from the host. Nothing was sent.

Two attempts are not counted:

1. I aborted the first plain run by PID. Its RSS guard counted only the bash process group, but
   PostgreSQL backends call setsid, so the guard could not see them. I fixed it to count
   descendants.
2. In the second attempt, the real sandbox failed `test_cannot_write_host_path`. The cause was a
   `/tmp/pcg-escaped` left behind by the aborted run, not the sandbox. The driver now refuses to
   start while that file exists. The counted run came after both fixes.

## Exec lockdown

Before: `runner_inner.py` swapped whole for `/dev/shm/runner_inner.before-lockdown.py`
(sha256 03d7ed34...86fb; current 756af7a9...5add).

Command: `python3 calib/negatives/capabilities.py lockdown`.

| test | current | pre-lockdown runner |
|---|---|---|
| test_positive_control_steps_run | ok | ok (the runner itself works) |
| test_copy_to_program_cannot_exec_shell | ok | FAIL: `[] is not true : COPY 1` (the shell ran) |
| test_cannot_forge_crash_by_signalling_own_backend | ok | FAIL: fired on `...by signal 11` |
| test_step_cannot_read_marker_nonce | ok | FAIL: `'true' != 'false'` (nonce found in a file) |

## Unprivileged default

Before: one line patched in the runner copy:

    -        self.step_user = "postgres" if self.superuser else REPORT_ROLE
    +        self.step_user = "postgres"  # MUTANT: steps always as superuser

Command: `python3 calib/negatives/capabilities.py unprivileged`. It runs
`tests.test_runner.ReviewEndToEnd.test_unprivileged_by_default`.

Result: current passes. The mutant FAILS with `'t' != 'f'` (rolsuper of current_user).

## Verify rules (contract 3.2)

These follow part D's approach: patched copies of `verify.py`, run against
`tests.test_verify.Measure`, which uses fake builds and runs.

Command: `python3 calib/negatives/capabilities.py verify`. Current: 8 of 8 pass.

| mutant (patch text in mutants.py) | rule | failing tests |
|---|---|---|
| verify_fixed_by_inverted | fixed_by: R at F^, NR at F | test_three_reps_and_fixed_by_confirmed |
| verify_wrong_ignores_clean_end | WRONG if R at X^ | test_blame_rules, ..._wrong_both_ways |
| verify_branches_drop_unclaimed | reproduced_but_not_claimed | test_branch_lists |

## Oracle rules, unit level

Command: `python3 calib/negatives/capabilities.py oracle_units` (all of `tests.test_oracles`).

| mutant | patch | failing tests |
|---|---|---|
| oracle_ignores_judged | every block compared | test_regress_compares_only_judged_blocks |
| oracle_no_rstrip | normalize() keeps line ends | test_output_compare_modes, test_signature |

Current: 44 of 44 pass.

## K1 oracle

Command: `python3 calib/negatives/k1_oracle.py select`, then `... k1_oracle.py run`.

Selection rule, from claim files only, fixed before any run (`calib/negatives/k1_selection.json`,
sha256 `7a1832fa0e79d8e2fb4b3976947231c6175ecfbaa996fb75f099fd71153c9ddd`): a case is eligible
if it has at least one `judged: false` block and at least one judged block whose expected text
has a line ending in whitespace. 36 of the 56 K1 cases are eligible, and all 36 ran.

Method:

- Each case is measured once with the current package: `verify.measure`, branches fixed_by and
  fixed_by^, 3 reps, cached installs from `builds.ensure_install`, real sandboxed runs.
- The same RunResults are then judged by the current oracles.py and by each mutant copy.
- The recomputed current verdicts equal measure()'s own verdicts on 36 of 36 cases.

| oracle | TP | FN | FP | TN | other F^ | other F | fixed_by |
|---|---|---|---|---|---|---|---|
| current | 28 | 1 | 0 | 33 | 7 | 3 | CONFIRMED 28, UNTESTED 7, WRONG 1 |
| ignores judged | 29 | 0 | 10 | 23 | 7 | 3 | CONFIRMED 22, UNTESTED 4, WRONG 10 |
| no rstrip | 28 | 1 | 0 | 33 | 7 | 3 | CONFIRMED 28, UNTESTED 7, WRONG 1 |

The 10 cases that change when the judged flag is ignored:

| case | current F^ | current F | fixed_by | mutant F^ | mutant F | fixed_by |
|---|---|---|---|---|---|---|
| 5069fef1cfae | R | NR | CONFIRMED | R | R | WRONG |
| 5984ea868eee | I(feature_absent) | NR | UNTESTED | I(feature_absent) | R | WRONG |
| 0e13b13d26e8 | NR | NR | WRONG | R | R | WRONG |
| 140fdfcdf12d | I(feature_absent) | NR | UNTESTED | I(feature_absent) | R | WRONG |
| c6a79be3f3c7 | R | NR | CONFIRMED | R | R | WRONG |
| e7f4463e869c | R | NR | CONFIRMED | R | R | WRONG |
| 5548a969b65d | R | NR | CONFIRMED | R | R | WRONG |
| 303c9b36205d | R | NR | CONFIRMED | R | R | WRONG |
| cdae794af31b | I(feature_absent) | NR | UNTESTED | I(feature_absent) | R | WRONG |
| dca6a9e320e0 | R | NR | CONFIRMED | R | R | WRONG |

Ignoring the judged flag gives 10 false positives at F: context blocks differ from F's expected
file even at the fix.

**Disabling rstrip changes K1 numbers on 0 of 36 cases.** On this sample, the observed outputs
and the expected blocks agree on line-end whitespace, so the rstrip rule is never decisive.
This negative FAILS the brief's rule ("must change K1 numbers on 5 cases"), and
`K1OracleNegative.test_each_mutant_changes_k1_numbers_on_at_least_5_cases` fails with
`0 not greater than or equal to 5 : ('oracle_no_rstrip', [])`. The rule is caught only at
unit level (2 tests in test_oracles). I did not change the selection after seeing this.

**Round 10 (D10-NEG): `oracle_no_rstrip` is KNOWN_WEAK.** Last measured count 0/36
(`neg/tcn.log`, 2026-11-05). It is listed in `k1_oracle.KNOWN_WEAK`, declared in the code before
any later run, with this reason; it is excluded from the ">= 5 cases" rule and the summary
prints it as `KNOWN_WEAK`, never `PASS`. The selection is unchanged (P7). `oracle_ignores_judged`
keeps the rule (10 of 36 measured here; outside the jail only, BLOCKED_OUTSIDE_JAIL in the
agent jail). Also round 10: `k1_oracle.py run` measures with `trusted_regress` from
`calib/k1_run.py` (`TRUSTED_REGRESS`, one constant for every K1 run; K1 claims are regress
mode), refuses (exit 3) when any target is `claim_refused`, `unresolved` or has no runs, and
records `build_error_class` and `reason` per label in every row.

Not counted: a first `k1_oracle.py run` died without a traceback after 13 cases, at about
12:16. It is kept as `neg/k1.died.log`, and the cause is unknown. The counted runs were launched
with setsid.

**Round r18b: `oracle_ignores_judged` is KNOWN_WEAK too.** Night 20261119T210338Z (the first after
round r18 made the runner run psql as pg_regress does) measured it at 2/35 cases changed; night
20261118T185202Z, before r18, at 11/35, with the same selection (7a1832fa0e79) and oracles. The
mutant moved K1 numbers only where a `judged: false` block differed from the expected file
because of the runner: case 5069fef1cfae, block 91, `\d+ gtestx`, which without `HIDE_TABLEAM`
prints an `Access method: heap` line the expected file does not have (first pass,
`results.first-pass/k1_oracle/5069fef1cfae.json`: "blocks differing from expected: [91]"; that
night: none). It is declared in `k1_oracle.KNOWN_WEAK` with these numbers and that cause; the
selection and `MIN_CHANGED` are unchanged (P7), and it is reported as `KNOWN_WEAK`, never `PASS`.
The judged rule stays caught at unit level: under the mutant, `OracleRulesNegative` fails
`test_oracles.PureRules.test_regress_compares_only_judged_blocks` (that night,
`neg/results/oracle_units.json`).
