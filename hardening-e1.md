# pg_claim_gate: E1 hardening plan (closure of the 2026-11-05 review)

Input: the independent E1 review (36 findings, verdict-logic, sandbox, calibration,
builds-matrix and critic sections). Every finding was re-read against the current tree. The
current `pg_claim_gate/*.py` and `tests/*.py` are byte-identical to the E1 freeze
(`/home/manu/lab-pg/report-gate/e1-freeze`), so "confirmed" below means the cited code is still
there. Re-checks were reading plus small pure-Python runs (guard, regexes, the K1 results file).
Nothing was built or run against PostgreSQL for this plan: every live test named here is
NOT RUN until a package lands it.

Rule for every test below: it must FAIL against the E1 freeze and PASS after the fix. A test
that needs an install and has none is reported NOT RUN, never passed.

## 1. Root principles (decided; fixes must not bypass them)

- **P1 Trust boundary.** No judgment input may come from something the report controls.
  Harness sessions (corruption phase, plan guard, admin) run with search_path pinned to
  pg_catalog (SET at session start and via PGOPTIONS), call amcheck/pg_visibility
  schema-qualified from a harness schema owned by postgres (`pcg_harness`, created before the
  report runs, CREATE revoked from PUBLIC), pass relations as `'<oid>'::regclass`, and never
  execute objects the reporter owns. The reporter must not own the schema the harness calls into.
- **P2 Origin, not text.** Crash and error corroboration use the server's C-level origin:
  `log_error_verbosity=verbose`, `log_destination=csvlog` (REL_14..master), parse the csvlog
  location field and backend pid. A crash counts only if (a) the runner's own waitpid saw the
  postmaster exit during the steps window (`restart_after_crash=off`) AND (b) the csvlog has the
  postmaster's child-exit record whose location is LogChildExit (or a PANIC/TRAP whose origin is
  not pl_exec.c, a PL handler or a user function). `lost_connection` alone never corroborates.
  error_present/error_absent match SQLSTATE plus origin for the reporter session's backend pid;
  an error whose origin is pl_exec.c (RAISE) or any PL is reporter-made, never evidence.
- **P3 Superuser = uncalibrated.** If report SQL ran as superuser (declared
  `reproducer.superuser`, or regress mode), EVERY oracle outcome is `symptom`, except runs
  started with the CLI flag `--trusted-regress` (harness-extracted committer tests). Regress
  mode is refused without that flag; rerun takes it only from its own CLI, never from
  verdict.json. The per-outcome class is carried into `builds[].reps[]` and the summary class
  is derived from those outcomes, never from the oracle kind alone.
- **P4 Containment in the kernel.** Mount namespace inside the user ns: private /proc for the
  PID ns; empty tmpfs over /run/user, /tmp, /var/tmp, /dev/shm (except the run workdir) and any
  other host dir with sockets; the run's writable dirs on a tmpfs with a kernel `size=` cap (the
  disk cap; the watchdog stays as backstop) mounted noexec,nosuid,nodev. Landlock RESOLVE_UNIX
  (ABI >= 9, granted only on `sock/`) and UDP rights (ABI >= 10) as a second layer. The ld.so
  exec allowlist is reviewed under these mounts. A mount step that is impossible means
  `setup_error`, never a silent downgrade.
- **P5 Differential.** `self_evident` only for harness-generated equivalence: the same SQL text
  under toggles from an allowlist of semantics-preserving planner/executor GUCs, each with a
  source citation. Reporter q1 vs q2 is `symptom` ("equivalence not checked"). Each side runs
  twice; a side that disagrees with itself is INCONCLUSIVE(nondeterministic). Float columns need
  a declared normalisation or the outcome is `symptom`. A GUC the build lacks is
  INCONCLUSIVE(feature_absent), never NOT_REPRODUCED.
- **P6 Attribution steering.** `psqlguard.steering_scan` flags reproducers that read the server
  version or probe features/catalog. Flagged claims get blame/fixed_by at best `FLIPS_AT` with
  `steering_risk=true`, never CONFIRMED. CONFIRMED means "the reproducer's outcome flips at X",
  not "X caused the bug". K3-steer measures the scan's miss rate.
- **P7 Calibration honesty.** Every rate over all cases (INCONCLUSIVE = not correct) AND over
  decided cases, plus stratum-weighted estimates; no hand-written number in a results file;
  every shipped oracle is calibrated by a named set or marked `uncalibrated` in the verdict.

## 2. Per-package tables

Status: conf = confirmed in current code, part = partly (some of the claim holds), ref =
refuted. Tests are named `file::test`; details of each fix follow the table.

### 2.1 sandbox (sandbox.py, tests/test_sandbox.py)

| id | finding | status | P | test |
|---|---|---|---|---|
| R08 | pathname unix sockets reachable | conf | P4 | test_cannot_connect_host_unix_socket |
| R09 | lo_export + LOAD native code | conf | P4 | test_written_so_cannot_map_exec |
| R12 | host /proc visible inside | conf | P4 | test_proc_shows_only_sandbox_pids |
| R13 | net / home controls pass for wrong reason | conf | P4 | test_net_control_selftest |
| R14 | disk watchdog blind to 000 dirs | conf | P4 | test_hidden_dir_fill_hits_cap |
| R15 | podman: no disk cap, unbounded output | part | P4 | test_podman_cmd_sized_tmpfs |

- R08 (sandbox.py:58-63, :78, :93-94). `unshare --mount` (plus `--mount-proc`) inside the
  user ns; tmpfs over /run/user, /tmp, /var/tmp, /dev/shm, the workdir re-bound; Landlock
  RESOLVE_UNIX on `sock/` only when ABI >= 9 and UDP rights when ABI >= 10; any failed
  mount -> `setup_error`. Test: a host AF_UNIX listener under /run/user/<uid> and one under
  /dev/shm; a sandboxed python connect() must fail and the listener must accept nothing.
- R09 (runner_inner.py:168-207). Writable dirs (data, sock, build, results) on a sized tmpfs
  mounted noexec,nosuid,nodev, so mmap(PROT_EXEC) of a written file fails. Test: inside the
  sandbox write an ELF to the workdir, mmap it PROT_EXEC and ctypes.CDLL it: both must fail.
  This closes lo_export + LOAD only; see extra X11/X12 for native code that needs no file.
- R12 (sandbox.py:126). Private procfs for the PID ns; /proc in DEFAULT_RO is then the
  sandbox's. Test: a host sleeper with a marker argv; inside, no /proc/*/cmdline holds it.
- R13 (test_sandbox.py:133-146). The network control targets a listener the test opens on
  host loopback and asserts zero accepted connections; a selftest runs the same body without
  the sandbox and asserts one accepted connection (the freeze's 1.1.1.1/08001 control gives the
  same result both ways, so the selftest fails on it). Home control reads an absolute host path
  (a canary the test creates), never `~`.
- R14 (sandbox.py:183-191, :139-142). The sized tmpfs is the cap (ENOSPC in kernel); `_du`
  treats an unreadable directory as a breach (status resource). Test with disk_bytes=64 MiB:
  fill a directory, chmod 000 it, keep writing: status `resource`, not `ok`.
- R15 (sandbox.py:327-358). Podman: writable dirs as `--mount type=tmpfs,size=...,noexec`
  instead of a rw bind of the host workdir; stream output with the same cap as local. Pure test
  of a new `_podman_cmd()`; the podman run itself stays NOT RUN on this machine.

### 2.2 runner (run.py, runner_inner.py, tests/test_runner.py, tests/test_lockdown.py)

| id | finding | status | P | test |
|---|---|---|---|---|
| R02 | reporter shadows verify_heapam/pg_check_* | conf | P1 | test_corruption_sql_qualified |
| R05 | float columns compared byte for byte | part | P5 | test_diff_runs_twice_with_gdesc |
| R07 | error corroboration by message only | conf | P2 | test_fake_error_cannot_take_record |
| R30 | any claim picks regress -> superuser | conf | P3 | test_regress_needs_trusted_flag |

- R02 (runner_inner.py:416, :634-662). create_db: database pcg owned by postgres, reporter
  gets CREATE on it and owns public; schema `pcg_harness` owned by postgres with
  `REVOKE ALL ... FROM PUBLIC`; `CREATE EXTENSION amcheck/pg_visibility SCHEMA pcg_harness`
  before setup. Harness sessions: `PGOPTIONS=-c search_path=pg_catalog` and a leading
  `SET search_path = pg_catalog`; calls are `pcg_harness.verify_heapam('<oid>'::regclass)`,
  `pcg_harness.bt_index_check('<oid>'::regclass, true)`, `pcg_harness.pg_check_*`. Pure test:
  fake psql records every harness script and env; each call is qualified with ::regclass and
  PGOPTIONS pins search_path. Live test (test_lockdown): a claim defining public.verify_heapam
  and schema "postgres" shadows; verdict NOT_REPRODUCED and the shadow's side table stays empty.
- R05 (runner_inner.py:60-61). The runner runs each side twice and a `\gdesc` of q in a
  harness block; float4/float8 columns without a declared `oracle.float_digits` set
  `variants[*].approx=true` (oracles maps that to symptom). The '|' collision part is refuted
  (record_out quotes). Test: steps_script for a settings differential has 2 value blocks per
  side and one describe block.
- R07 (run.py:286-302). P2 plumbing lives here: `log_destination=csvlog`,
  `log_error_verbosity=verbose`, both reserved; run.py parses csvlog records (pid, severity,
  sqlstate, message, location, backend_type, user_name); the runner records the steps session's
  backend pid (`SELECT pg_backend_pid()` in a harness block before step 0) and `pm_pid`. A psql
  error is kept only if a csvlog ERROR from that pid with the same SQLSTATE exists, matched
  one-to-one in order; records whose location is pl_exec.c or a PL handler are tagged
  `reporter_made`. Test: step 0 echoes 'ERROR:  22012: division by zero', step 1 runs 1/0,
  one csv record: step 1 keeps 22012, step 0's text is dropped.
- R30 (run.py:121-126, runner_inner.py:242). `build_spec(..., trusted_regress=False)` raises
  SpecError for mode regress without the flag; result records `trusted_regress`. CLI wiring
  (`check --trusted-regress`, rerun reads it only from argv) is in the verdict package. Test:
  build_spec on a regress claim raises; with trusted_regress=True it passes.

### 2.3 oracles (oracles.py, tests/test_oracles.py)

| id | finding | status | P | test |
|---|---|---|---|---|
| R03 | RAISE LOG text + self-kill = crash | conf | P2 | test_raise_log_selfkill_not_crash |
| R04 | missing GUC -> NOT_REPRODUCED | conf | P5 | test_missing_guc_feature_absent |
| R06 | differs_from fires on any difference | part | P7 | test_differs_from_normalized_flagged |
| R11 | superuser crash stays self_evident | conf | P3 | test_superuser_downgrades_all |
| R27 | q1/q2 differential self_evident | conf | P5 | test_q1q2_is_symptom |
| R33 | claim regex in host, no time limit | conf | P1 | test_catastrophic_regex_bounded |

- R03 (oracles.py:40-44, :157-159). `_crash` fires only with `postmaster_exited_in_steps`
  (runner waitpid) AND a csvlog child-exit record from the postmaster pid with location
  LogChildExit, or a PANIC/TRAP whose location is not pl_exec.c/PL/user code; text lines in the
  log are excerpts only. Test: evidence lost_connection=True, crash text present,
  postmaster_exited_in_steps=False, csv record origin pl_exec.c: fired is False.
- R04 (runner_inner.py:506-509, oracles.py:288-290, :133-148). The runner probes
  `pg_settings` for every toggle GUC in a harness block and wraps SET LOCAL inside its own
  marker block; `_differential` returns None/feature_absent for a missing GUC or a 25P02 that
  follows a failed SET LOCAL, before the "error is not a wrong answer" rule. Test: variant b
  error ERR:25P02 with guc_absent: outcome fired None, reason feature_absent.
- R06 (oracles.py:397-415). Normalise branch names with verify.normalize_branch; differs_from
  outcomes carry `match_rule: any_difference` and `calibration: uncalibrated`; only
  expect_by_branch can say "the way the claim says". Test: affected_branches ['18'] decides
  against REL_18_STABLE and the outcome carries match_rule.
- R11 (oracles.py:55, :312-316). `evaluate()` downgrades every fired outcome to `symptom` when
  `r.superuser and not r.trusted_regress` (cross_version included). Test: crash, differential
  and corruption outcomes with superuser=True are symptom; with trusted_regress they keep class.
- R27 (oracles.py:299-302, runner_inner.py:608-611). q1/q2 -> `symptom`, detail "equivalence
  not checked". Settings mode is `self_evident` only when every toggled GUC is in
  `DIFF_SAFE_GUCS` (enable_*, jit*, parallel/gather costs and limits, plan_cache_mode...),
  each entry with a citation (guc_tables.c description + docs runtime-config-query section).
  Test: "SELECT 1" vs "SELECT 2" gives symptom; a toggle of work_mem (not in the list) too.
- R33 (oracles.py:236, :265-267). Claim regexes are pre-checked (length cap, no
  backreferences, no nested unbounded quantifiers, via sre_parse) and matched in a child
  process with a 2 s budget on input capped at 64 KiB; budget exceeded -> None/not_run. Test
  runs the oracle in a subprocess with a 10 s timeout so the freeze fails instead of hanging.

### 2.4 guard (psqlguard.py, tests/test_psqlguard.py, psqlguard.steering_scan)

| id | finding | status | P | test |
|---|---|---|---|---|
| R10 | meta-commands inside \set / \gset values | conf | P1 | test_var_value_meta_refused |
| R28 | version/feature sniffing steers blame | conf | P6 | test_steering_scan_flags_probes |

- R10 (psqlguard.py:44-57, :252-263). Re-run here: `\set x '\\c - postgres'` then `:x` and
  `select '\c - postgres' as x \gset` then `:x` are both accepted today. Fix = design-e2 G1:
  default mode refuses plain `:name` in SQL context (quoted forms `:'x'`, `:"x"`, `:{?x}`
  stay), `\gexec` refused, `\set`/`\unset` of psql special variables refused (see X08).
  Defense in depth is the runner's pg_hba A1 and measured superuser (X14). Test: both vectors
  give ok=False with a reason naming the variable.
- R28 (verify.py:334-350). `steering_scan(reproducer) -> list[str]`: version(),
  server_version*, pg_settings, current_setting/SHOW of version and feature GUCs,
  pg_proc/pg_attribute/pg_type/pg_class lookups, to_reg*, `\if`/`\elif`, exception handlers
  around DDL or function calls, current_user/session_user tests. verify._commit_check (verdict
  package, same freeze) turns a flagged CONFIRMED into `FLIPS_AT` with `steering_risk=true`.
  Test: each probe form is flagged; a plain reproducer is not.

### 2.5 verdict (verify.py, verdict.py, cli.py, claim.schema.json, bin/, tests/test_verify.py)

| id | finding | status | P | test |
|---|---|---|---|---|
| R01 | per-rep downgrade lost in summary | conf | P3 | test_summary_class_from_reps |
| R24 | measure ignores reproducer.extensions | conf | P7 | test_measure_requests_extensions |
| R25 | hold() BuildTimeout aborts the check | conf | P7 | test_hold_timeout_inconclusive |
| R29 | REPRODUCED from role builds only | conf | P7 | test_summary_from_branch_tips |
| R31 | provenance rule not enforced | conf | P1 | test_no_provenance_listed |
| R32 | verdict.json fields trusted by rerun | conf | P3 | test_rerun_ignores_trust_fields |
| R34 | shipped oracles uncalibrated, unmarked | conf | P7 | test_verdict_marks_uncalibrated |
| R35 | ASan never selected, not in not_run | conf | P7 | test_crash_lists_san_not_run |

- R01 (verify.py:187-199, verdict.py:76-77, :92-93, :114). `_brief_rep` keeps
  `evidence_class`; `_summary` takes the weakest class among the fired reps of the reproduced
  builds; `self_evident` only if all of them are. Test: fake run_one returns a superuser
  corruption finding: reps carry symptom, summary.self_evident is False.
- R24 (verify.py:248-249, builds.py:614). Default ensure passes
  `contrib = DEFAULT_CONTRIB + extensions mapped to contrib dirs`. Test: monkeypatched
  builds.ensure_install records contrib; a pageinspect claim asks for pageinspect.
- R25 (verify.py:305, builds.py:611). `with hold(inst)` inside try; BuildTimeout ->
  INCONCLUSIVE(build_infra) for that target, the loop continues. Test: fake hold raises for one
  target; measure returns and the other targets have verdicts.
- R29 (verdict.py:78-85). Summary state from branch-tip builds only; role builds (blame,
  blame^, fixed_by, fixed_by^) go to `historical`; `already_fixed_upstream=true` when every
  decided tip is NOT_REPRODUCED and fixed_by is CONFIRMED; self_evident triage needs a tip.
- R31 (verdict.py:69-71, :242-245). Drop the `if prov` guard; render
  statements_without_provenance in verdict.md; summary carries `provenance: absent|partial|full`.
  Span checking needs the source text in the claim (schema field), else `spans: unchecked`.
- R32 (verdict.py:255-290). rerun reads reps (bounded 1..50), flavor (in builds.FLAVORS) and
  targets (40-hex shas re-resolved) with validation, never trusted_regress; optional local HMAC
  (key under PCG_HOME, never leaves the machine) reported as signed/unsigned/mismatch;
  source.author/kind rendered "self-declared". Test: a verdict.json with reps 10**6 and
  trusted_regress true is refused or clamped and the flag is not honoured.
- R34 (k3_build.py:24 evidence; verify.py). A table `CALIBRATION` in verify.py names the set
  backing each oracle (output: K1+K3; error_present: K3, 4 mutants; crash: K3, 4 mutants;
  differential, corruption, cross_version, error_absent: none); the verdict carries
  `summary.calibration` and verdict.md prints "uncalibrated" for the latter.
- R35 (verify.py:217, cli.py:110, verdict.py:118-136). A crash claim measured on cassert only
  gets "sanitizer build: NOT RUN" in not_run; `--flavor auto` adds san targets for crash claims.

### 2.6 builds (builds.py, tests/test_builds.py)

| id | finding | status | P | test |
|---|---|---|---|---|
| R26 | clean-after-reconfigure lost on failure | conf | P7 | test_clean_survives_failed_build |

- R26 (builds.py:693, :711-713). Write a `.pcg-needs-clean` marker in the tree when configure
  changed the stamp, before the build stage; `reconfigured` = marker present; remove the marker
  only after the build stage succeeds. Test: fake _run_logged raises BuildTimeout in the build
  stage after a stamp change; the next call's build script contains `make -s clean`.

### 2.7 calib (calib/**, tests/test_k1_build.py, tests/test_k3_build.py,
### tests/test_capability_negatives.py, .gitignore, contract.md)

| id | finding | status | P | test |
|---|---|---|---|---|
| R16 | K1 recall drops INCONCLUSIVE at F^ | conf | P7 | test_recall_over_all_cases |
| R17 | round-1 numbers are in-sample | part | P7 | test_heldout_disjoint_registered |
| R18 | K3 mutants build-symmetric | conf | P7 | test_constant_oracle_control |
| R19 | K3 Wilson n includes INCONCLUSIVE | part | P7 | test_class_table_decided_bounds |
| R20 | K1 precision close to structural | part | P7 | test_precision_scope_fields |
| R21 | hand-written figure in results.txt | conf | P7 | test_results_text_generated |
| R22 | matrix ok cells from inert reproducer | conf | P7 | test_matrix_ok_needs_fired |
| R23 | K1 rates unweighted over strata | conf | P7 | test_weighted_estimates |
| R36 | negatives untracked; sealed NOT RUN | conf | P7 | test_negatives_tracked |

- R16 (k1_run.py:456-457). Recomputed: round 1 F^ = R 44, NR 4, I 8 (7 feature_absent, 1
  timeout): recall 44/48 decided, 44/56 = 0.786 over all; round 0 30/32 vs 30/56. Summary gets
  `recall_all`, `recall_decided`, both with Wilson, same for precision.
- R17 (k1/report.md:228). Disclosed; two of three fixes are infra bugs, the lost-connection
  rule in `_regress` is a judging change. R1 adds a held-out sample (registered sha, disjoint
  from the 56) and reports it apart; round 1 is labelled in-sample.
- R18 (k3_build.py:18-38). K3 re-evaluates its stored runs with constant oracles (always /
  never fired) and reports that they also get 0 accepted; the class table is titled "rejected by
  the attribution rule"; oracle strength needs asymmetric mutants (unrelated change inside F)
  and K3-steer (P6), both in R1.
- R19 (k3/report.md:21-31). Every class row shows over-all and decided-only bounds; the
  headline uses decided-only (borrowed 0.259, garbage 0.243, near_miss 0.094).
- R20 (k1_build.py:1164, selection.json). results.json gets `precision_scope:
  "added statements of F, F's own expected output"` and `precision_all_blocks` from the
  negatives run (10 FP of 36 at F when every block is judged).
- R21 (e1/results.txt:6, :40; e1/verificar.sh:29, not :51). Recomputed: 22 not_run plus 10
  setup_error builds = 32 harness INCONCLUSIVE builds in round 0, not 22. e1/ stays sealed:
  the erratum goes into E2 results, which a calib renderer generates from results.json, and
  verificar compares the rendered text too.
- R22 (k1/report.md:306, results.json matrix). A matrix 'ok' cell counts only for cases
  REPRODUCED at F^; 63920eb099ab's cells become `uninformative`.
- R23 (k1_build.py:1118, selection.json strata). Add stratum-weighted recall/precision
  (weights = eligible stratum share of 269) with a stratified interval next to the raw ones.
- R36 (.gitignore:45, e1/verificado.sha256). Add `!/calib/negatives/` (sources only); add
  LICENSE (Apache-2.0, root; outside the package list, flagged to the lead) (relicensed under the
  PostgreSQL License on 2026-12-11; see NOTICE); the E2 seal script
  refuses to seal while a required negative is NOT RUN. Test: `git check-ignore` (local) says
  calib/negatives/capabilities.py is not ignored.

## 3. Holes of the same family the review missed

Numbered X01..X21; each names its package.

- X01 (runner) POSSIBLE SECURITY: the corruption phase builds its check list by splitting the
  admin output of a pg_class listing on '|' and newlines and interpolates a field into SQL that
  runs as superuser; a reporter-chosen relation name can change that SQL. Fix: select only
  c.oid and relkind, require `^\d+$` and a known relkind, pass `'<oid>'::regclass`, never parse
  names from output. Test: a fake admin output with a crafted name yields no extra statement.
- X02 (runner+oracles) bt_index_check(heapallindexed) and partial/expression indexes evaluate
  reporter-owned functions during the harness phase; a reporter PL function can raise
  XX001/XX002 and forge a corruption finding. Fix: findings only with origin
  verify_nbtree.c/verify_heapam.c (P2); heapallindexed off for indexes whose indexprs/indpred
  reference functions outside pg_catalog.
- X03 (runner) `CREATE EXTENSION IF NOT EXISTS amcheck/pg_visibility` runs as superuser in the
  corruption phase, inside the reporter's database, with "$user"/public first in search_path.
  Fix: create in pcg_harness before setup (part of R02).
- X04 (runner) the reporter owns database pcg, so `ALTER DATABASE pcg SET ...` (search_path,
  statement_timeout, default_transaction_read_only...) applies to later harness sessions. Fix:
  postgres owns pcg; harness asserts pg_db_role_setting has no row for pcg.
- X05 (oracles) settings differential: q (or a reporter view, rule, RLS policy or function it
  reaches) can read the toggled GUC (current_setting, pg_settings, SHOW), which forges a
  difference even with harness toggles. self_evident only if the reporter owns no functions,
  operators, policies or rules and q has no setting reads; else symptom.
- X06 (runner) the differential runs in the reporter's session after its steps (session GUCs,
  temp objects, an open transaction persist). Run sides in fresh sessions as pcg_reporter with
  PGOPTIONS-pinned settings.
- X07 (runner) `lost_connection` comes from `_LOST_RE` over the whole psql output, which a step
  can print; it feeds signature "crash" (cross_version), the `_regress` lost_at rule and
  error_absent/output not_run. Derive it from psql's exit status, the missing harness end
  marker and waitpid only.
- X08 (guard) `\set VERBOSITY terse` strips SQLSTATE from psql error lines, so a 42883 at X^
  escapes feature_absent and becomes NOT_REPRODUCED (steered CONFIRMED); `\set SQLSTATE`
  forges the end-marker SQLSTATE used in regress mode. Refuse \set/\unset of psql special
  variables; P2 csvlog SQLSTATE is authoritative.
- X09 (runner) claim settings that shape evidence are not reserved: lc_messages (non-English
  log text defeats the regexes), log_error_verbosity (P2 needs verbose), exit_on_error,
  backtrace_functions, zero_damaged_pages and ignore_checksum_failure (mask corruption),
  allow_system_table_mods, jit_provider. Reserve log_* and lc_messages; refuse the maskers.
- X10 (oracles) resource-exhaustion PANICs with genuine C origin (ENOSPC on WAL once the P4
  tmpfs cap is hit, out of memory in a critical section under RLIMIT_AS) end the postmaster and
  would pass P2. SQLSTATE class 53 / ENOSPC PANICs -> INCONCLUSIVE(resource). Test: fill the
  capped tmpfs; verdict resource, not crash.
- X11 (sandbox) superuser native code needs no file: `LANGUAGE C` bound to a symbol of an
  existing system library, or `LANGUAGE internal` with mismatched types, works on noexec
  mounts. P3 makes the evidence symptom, and containment must hold against native code; the
  contract 2.1 sentence "no program a report brings can run, even as superuser" must go.
- X12 (sandbox) Landlock checks EXECUTE on the ELF interpreter, so ld.so most likely cannot
  leave the allowlist (to verify on this kernel). With native code it runs any readable binary:
  overmount /usr/bin, /usr/sbin, /usr/libexec, /bin, /sbin with empty tmpfs in the mount ns and
  bind back only the runner's python. Test: `ld.so /bin/sh` from the nested domain -> ENOENT.
- X13 (runner) initdb and pg_isready run outside exec_lockdown (design-e2 2.6; Yama
  ptrace_scope 0).
- X14 (runner) `res["superuser"]` is the declared flag, not what happened. Add
  `log_connections=on`; a steps-window connection whose csvlog user_name is not pcg_reporter
  marks the run superuser AND fails it; plus pg_hba A1 (design-e2 2.5).
- X15 (oracles) cross_version ignores superuser; covered by R11 once evaluate's downgrade also
  wraps cross_version().
- X16 (runner) raw_sha256 hashes `steps.out`, a file the runner never writes (output travels
  by pipe): the recorded raw hash covers only the log slice. Hash the step output carried in
  result.json, or fix the docstring and contract 4.
- X17 (verdict) rerun takes reps unbounded from verdict.json (check bounds 1..50 only on
  `check`); part of R32.
- X18 (calib/contract) presentation scope: crash and error_present have 4 K3 mutants each and
  no K1 positive; only output (regress/exact/regex) has a known-positive set. "Calibrated" for
  crash/error must read "4 false-claim mutants, no known-positive set".
- X19 (oracles) on san builds a UBSan line fires without corroboration (oracles.py:160-161);
  design-e2 C3 plus P2 origin.
- X20 (runner) test_lockdown tries only COPY TO PROGRAM; add native-code controls (a superuser
  LANGUAGE C function over libc exists = positive control; containment controls run from it).
- X21 (runner) q is pasted into WRAP: a step ending inside a block comment, or with a trailing
  meta-command, can swallow the harness end marker. Accept q only if the guard ends it in the
  neutral state with no meta-commands.

## 4. Order

1. sandbox (R08, R09, R12, R14, X11, X12) and runner P1/P2 plumbing (R02, R07, X01, X03, X04,
   X07, X09, X13, X14): the oracles depend on these records.
2. guard (R10, X08, R28), oracles (R03, R04, R11, R27, X02, X05, X10), verdict (R01, R30
   wiring, R29, R34). E2 bisect waits for steps 1-2: it reuses these oracles.
3. calib R1 with the hardened code (R16-R23, R36), then an independent re-review.

Presentation of E1 until then: output oracle (K1+K3) with the fixed_by/blame rule; crash and
error_present as thinly calibrated (X18); everything else "uncalibrated".

## 5. Closure status (integrator round 1, 2026-11-05; superseded by section 7)

Status: **closed** = fixed, with a test that fails against the E1 freeze (and, for fixes made in
this round, against the round-0 code) and passes now; **open** = with the reason. "NOT RUN"
means the check was not executed, never that it passed. Live tests ran against ~/pg19/bin
(19beta2) in a copy of the current tree whose sandbox.py is the E1 one, because the hardened
sandbox refuses to run inside the agent jail (its Landlock domain forbids mount(2)); in the real
tree they are skipped as NOT RUN (tests/_live.py; PCG_REQUIRE_SANDBOX=1 makes them fail
instead). Scratch and logs: /home/manu/lab-pg/report-gate/hard/integ1/.

### 5.1 Review rows

| id | status | note |
|---|---|---|
| R01 | closed | per-rep class; a rep that decided nothing now carries class none |
| R02 | closed | live shadow test passes; X01 X03 X04 closed with it; round 2: report-set client_min_messages no longer forges findings (A01) |
| R03 | closed | P2 crash origin; live RAISE LOG + self-kill gives no crash |
| R04 | closed | feature_absent for absent or refused toggles |
| R05 | closed | two runs per side, \gdesc types, float_digits |
| R06 | closed | match_rule, branch normalisation |
| R07 | closed | csvlog corroboration; observed_sha256 now ignores anchor tokens and run paths |
| R08 | open | Landlock RESOLVE_UNIX/UDP layer verified live; round 2: ABI < 9 refused, seccomp socket-family filter (vsock, io_uring) verified live (A09, A12); mount layer NOT RUN (jail) |
| R09 | open | noexec workdir coded; NOT RUN (jail). Only noexec stops lo_export+LOAD (H09) |
| R10 | closed | G1 plus this round: client-encoding rule (H01) and pg_hba lockdown (A1) |
| R11 | closed | P3 downgrade of every outcome |
| R12 | open | private /proc coded; NOT RUN (jail); /proc readable under Landlock alone |
| R13 | closed | loopback listeners with plain-run selftests |
| R14 | open | watchdog part closed; kernel size= cap NOT RUN (jail) |
| R15 | open | podman command tested (pure); the podman run itself NOT RUN |
| R16 | closed | rates over all and over decided cases |
| R17 | closed | k1h registered before any run; its runs NOT RUN |
| R18 | closed | constant-oracle control; FLIPS_AT now counts as accepted (H17) |
| R19 | closed | decided-only bounds; "not rejected over all" added (H22) |
| R20 | closed | precision_scope, precision_all_blocks |
| R21 | closed | results text rendered; E1 erratum 22 -> 32 identified |
| R22 | closed | matrix ok needs a REPRODUCED F^ |
| R23 | closed | stratum-weighted estimates |
| R24 | closed | builds.ensure_install(extensions=) maps names to contrib dirs (one table) |
| R25 | closed | BuildTimeout -> INCONCLUSIVE(timeout) (interface); other infra -> build_infra |
| R26 | closed | marker beside the tree (rev_arbol cleans in-tree files) |
| R27 | closed | catalog count of reporter objects, window, approx (H03); round 2: plan rule on EXPLAIN VERBOSE nodes (A02) |
| R28 | closed | scan widened (H04); round 2: quoted/U& identifiers (A03), branch scope (A04); K3-steer static 32/32 is IN-SAMPLE, out-of-sample 26/32 with the registered guard (A14); runs NOT RUN |
| R29 | closed | summary from branch tips |
| R30 | closed | regress refused without --trusted-regress, CLI and runner |
| R31 | closed | provenance listed and checked |
| R32 | closed | plus this round: unsigned old document and every derived field compared (H05) |
| R33 | closed | bounded regex |
| R34 | closed | one table (oracles.CALIBRATION); round 2: only sets with known positives calibrate, K3-only oracles are uncalibrated with the reason (A13) |
| R35 | closed | san build listed NOT RUN; --flavor auto; no san build was run |
| R36 | closed | plus this round: seal counts a class skipped in setUpClass as NOT RUN (H16) |

### 5.2 Holes of the same family (section 3)

| id | status | note |
|---|---|---|
| X01 | closed | listing carries oid/relkind/hex name only |
| X02 | closed | heapallindexed off for expression/partial indexes; PL-origin XX001 rejected |
| X03 | closed | extensions created in pcg_harness before setup |
| X04 | closed | postgres owns pcg; pg_db_role_setting asserted empty |
| X05 | closed | this round: reporter-owned objects counted from the catalogs inside the session |
| X06 | open | differential still in the reporter's session; mitigated by X05 (temp objects counted) and SET LOCAL toggles; fresh sessions are E2 work |
| X07 | open | lost_connection still regex-derived; it no longer corroborates a crash (P2), it only makes error_absent/output not_run or the cross_version signature lost_connection |
| X08 | closed | \set/\unset of specials refused |
| X09 | closed | this round: allow_system_table_mods, backtrace_functions, client_encoding reserved |
| X10 | closed | resource PANICs and kill signals -> resource |
| X11 | closed (doc) | contract no longer claims "no program can run"; native code is symptom (P3) |
| X12 | open | ld.so runs any readable /usr program (and a memfd ELF) from native code; that program stays in the same Landlock/ns domain (verified), so it is not a domain escape; a per-process view for the server is E2 work |
| X13 | open | initdb/pg_isready outside exec_lockdown |
| X14 | closed | superuser_effective from csvlog roles plus, this round, the pg_hba lockdown (A1) |
| X15 | closed | cross_version under superuser is symptom |
| X16 | closed | raw_sha256 covers steps.out, log slice and csv slice; contract 4 says so |
| X17 | closed | rerun bounds reps |
| X18 | closed | round 2: crash/error_present/output exact,regex are "uncalibrated" with the reason (K3 only; kcrash NOT RUN) (A13) |
| X19 | closed | UBSan line alone never fires |
| X20 | open | native-code containment controls ran in scratch (hard/escape-sec), not in the suite |
| X21 | open | q pasted into WRAP: a step ending in a comment or meta-command is not yet checked for q |

### 5.3 Integrator round 1 findings (hostile and correctness reviewers)

| id | finding | status | test (fails on freeze and on round 0, passes now) |
|---|---|---|---|
| H01 | SJIS client_encoding desyncs the guard: `\c - postgres` runs | closed | test_psqlguard ClientEncoding; test_lockdown ConnectionLockdown (live) |
| H02 | guard bypass + csvlog rewrite + LANGUAGE internal forge self_evident | closed | ConnectionLockdown: a guard hole can no longer open a postgres session (A1, proven per run) |
| H03 | settings differential self_evident: view LIMIT, OVER (), float::text, create/**/function | closed | HardeningE1.test_settings_differential_hidden_unspecified; HostileReviewLive (live) |
| H04 | steering scan misses EXECUTE-built reads and version-dependent pg_* reads | closed | SteeringScan.test_dynamic_sql_and_version_dependent_reads_flagged |
| H05 | rerun of an unsigned, relabelled verdict.json: no difference | closed | test_verify Hardening.test_rerun_flags_unsigned_forged_fields |
| H06 | message_regex matched by a C error quoting report text | closed | HostileReviewLive.test_error_message_echoing_report_text_is_not_evidence |
| H07 | 42883 in any step -> feature_absent chosen by the reporter; invalid index skipped silently | first part not a forgery (an INCONCLUSIVE build can make no CONFIRMED or REPRODUCED); second closed | RunnerHardening.test_invalid_index_is_not_run |
| H08 | mount-layer protections not verifiable here | open | NOT RUN: the jail forbids mount(2) |
| H09 | lo_export + LOAD stopped only by noexec | open | RUN profile and podman are noexec (pure test); NOT RUN live; BUILD profile runs no report SQL |
| H10 | ld.so / memfd exec from native code | open | see X12 |
| H11 | CREATE SUBSCRIPTION reaches host sockets without a sandbox | open | superuser only; Landlock stops it (verified); real host sockets NOT VERIFIED |
| H12 | host /proc readable under Landlock alone | open | R12 NOT RUN |
| H13 | /etc readable by a superuser step | not a defect | by design (DEFAULT_RO); no secret lives there |
| H14 | tmpfs bytes not in the RSS cap | open | bounded by the size= cap (NOT RUN); documented |
| H15 | processes outliving the run | open | NOT RUN (PID ns needs the mount layer here) |
| H16 | seal counts setUpClass skips as pass | closed | TrackedSources.test_seal_class_level_skip_is_not_run |
| H17 | K3 counts FLIPS_AT as rejected | closed | test_k3_build Reporting.test_flips_at_counts_as_accepted |
| H18 | error_present "calibrated by kerror" (kerror has none) | closed | test_k1_build Reporting.test_set_calibrates_only_its_own_kinds |
| H19 | three calibration tables; summary overstates | closed | same test, HardeningE1.test_calibration_table |
| H20 | kcrash/kerror overlap K1 undisclosed | closed | rows already carried in_k1_sample; the results text now prints the overlap |
| H21 | suites fail together; regress block test passes for the wrong reason | closed | EndToEnd.test_output_regress_blocks (assertIs); live tests gated NOT RUN |
| H22 | K3 has no over-all "not rejected" rate | closed | Reporting.test_not_rejected_over_all |
| H23 | registration guard blind to --runs-dir | closed | NewSets.test_register_refuses_after_runs |
| H24 | a rep that never ran carries self_evident | closed | covered by rep_evidence_class: fired None -> none |
| H25 | opt-in K1 rebuild test fails on the guard digest only | open | decision: re-register with a reason, or compare without the digest |

### 5.4 Decisions left to the lead

- Steering (P6) applies to every claim with blame/fixed_by, --trusted-regress ones included:
  with the widened scan 54 of 56 K1 cases and 100 of 116 K3 mutants are flagged, so most K1
  attributions read FLIPS_AT. K3 counts FLIPS_AT as accepted, so its rate does not drop by label.
- The hardened sandbox cannot run inside the agent jail. Every live number (K1, K3, R1, E2) must
  be produced where mount(2) is allowed, with PCG_REQUIRE_SANDBOX=1.

### 5.5 Replays and harness fixes of this round

- The hostile scripts were replayed against the current code (hard/integ1/atk/runall.out,
  chainbp.out): the SJIS claims are refused before any run; the corruption/crash chain with the
  guard replaced by accept-all gets "no pg_hba.conf entry ... user postgres" at `\c`, its later
  steps run nowhere, hba_lockdown=true, no finding; RAISE LOG + self-kill does not fire; a
  superuser internal-function SIGSEGV is symptom; the 22P02 message echo does not fire; the
  invalid CIC index is listed in not_run.
- calib/negatives: the lockdown mutant swapped in a whole pre-lockdown runner file, which no
  longer matched the runner interface (no LOG_DIR), so even its positive control failed and it
  measured nothing; it now makes exec_lockdown a no-op in the current runner, and the lockdown
  suite is tests.test_lockdown.ExecLockdown only. The nonce control is not a lockdown control.
- HostLoopbackControls.test_unix_listeners_outside_sock_unreachable fails in the hybrid tree
  (E1 sandbox, no RESOLVE_UNIX) as it must; against the hardened sandbox it is NOT RUN here.

## 6. Closure status (integrator round 2, 2026-11-05; superseded by section 7)

Second hostile and correctness review of the round-1 code. Each "closed" row has a test that
fails against the E1 freeze and against the round-1 code (snapshot hard/integ2/r1, matching
hard/freeze-r1.sha256) and passes now; outputs in hard/integ2/ids_frz.txt, ids_r1.txt,
ids_sb_before.txt, ids_hyb.txt, ids_sb_now.txt. Live checks ran against ~/pg19/bin (19beta2) in
hard/integ2/hyb (current code, E1 sandbox.py: the hardened sandbox refuses in this jail); the
attack scripts were replayed there (hard/integ2/atk/runall.log). Scratch: hard/integ2/.

| id | finding | status | test / note |
|---|---|---|---|
| A01 | settings {client_min_messages: debug1} reach postgresql.conf; bt_index_check DEBUG lines became self_evident corruption findings (superuser=false) | closed | root: P1 for messages. Harness sessions pin client_min_messages (PGOPTIONS and SET); result rows only from lines that start with a per-phase token. RunnerHardening.test_debug_lines_are_not_corruption_findings (real capture tests/fixtures/runner/corr_debug1.out); HostileReviewLive.test_r2_server_debug_level_forges_no_corruption (live) |
| A02 | settings differential self_evident through equal values that print differently (numeric 1.0/1.00, interval) behind DISTINCT/GROUP BY, and a float sum behind p[0]::numeric | closed | root: the plans decide, not text rules. EXPLAIN (COSTS OFF, VERBOSE); any Aggregate (except count-only), Group, Unique, SetOp, WindowAgg or Recursive Union node, or a missing plan, makes it symptom. HardeningE1.test_plan_order_dependent_nodes_are_not_self_evident (real plans, tests/fixtures/plans); HostileReviewLive.test_r2_equal_values_printed_differently_not_self_evident (live). Cost: an aggregate differential is never self_evident |
| A03 | steering scan blind to pg_catalog."version"(), U&"\0076ersion"(), U&"\0070g_proc" | closed | identifiers are decoded and unquoted before the probe patterns. SteeringScan.test_quoted_and_unicode_identifiers_flagged |
| A04 | version sniffing manufactures branch scope and cross_version regression (no steering field) | closed | summary.steering_risk/steering for every claim; a flagged cross_version outcome is symptom and a tip split says "branch scope may be steered". CrossVersion.test_version_sniffing_cross_version_is_symptom_with_steering_risk; live replay e2e_cv |
| A05 | review forgeries replayed (shadow verify_heapam, RAISE LOG + self-kill, guard, regress, q1/q2) | not a defect | confirmations; replayed again this round, all still closed |
| A06 | no superuser escalation or crash forgery achieved | not a defect | confirmation |
| A07 | HMAC forgery and host ReDoS not achieved; no queue implementation | not a defect | confirmation; "queue" checking is NOT RUN because there is no queue (E2) |
| A08 | hardened sandbox cannot run in the jail | open | BLOCKER: needs a host where mount(2) is allowed, with PCG_REQUIRE_SANDBOX=1 |
| A09 | AF_VSOCK (and other families) not contained by Landlock or the netns | closed | seccomp filter in the target (apply_kernel_layers): socket()/socketpair() only AF_UNIX/INET/INET6/NETLINK (else EAFNOSUPPORT), io_uring ENOSYS. HostContainment.test_seccomp_refuses_vsock_and_io_uring (live layer; on round 1 VSOCK and BLUETOOTH sockets were created and io_uring_setup succeeded). Inside the full sandbox: NOT RUN (jail) |
| A10 | X12 ld.so / memfd exec from native code | open | same as X12: the program stays in the domain (verified by the reviewer); a per-process view for the server is E2 work |
| A11 | host RAM amplification: export spool and a second full copy next to the workdir (/dev/shm) | closed | _extract validates then copies from the spool (no second copy); the spool is on disk (PCG_SPOOL_DIR or $PCG_HOME/spool; tmpfs refused before anything starts). HostContainment.test_extract_makes_no_second_copy_and_spool_is_on_disk. The run's own tmpfs and the rebuilt workdir in /dev/shm remain (disk_bytes each) |
| A12 | Landlock ABI < 9 degrades unix containment silently; workdir parent not hidden when a listed path sits next to it | closed | apply_landlock refuses ABI < 9; mount_plan always hides the parent and binds listed paths back. HostContainment.test_landlock_abi_below_9_is_refused, test_mount_plan |
| A13 | CALIBRATION names K3 for crash, error_present, output exact/regex although K3 cannot tell a constant oracle | closed | only output/regress (K1+K3) is calibrated; the rest is "uncalibrated" with summary.calibration_note saying why; results text says "uncalibrated: false-claim sets only". HardeningE1.test_calibration_table, Hardening.test_verdict_marks_uncalibrated, Reporting.test_set_calibrates_only_its_own_kinds. Consequence: E1 has no calibrated crash or error oracle until kcrash/kerror run |
| A14 | K3-steer 32/32 is in-sample; static.json stale (guard 2914f6fa) | closed | static.json regenerated with the current guard, in_sample=true, out_of_sample 26/6 kept from the registered guard; results text prints both and STALE when the guard moves. Reporting.test_k3steer_static_is_current_and_in_sample. A fresh held-out steer set is needed for a miss rate |
| A15 | results text omits K3 not-rejected over all n | closed | new column with Wilson interval. Reporting.test_rendered_text_carries_every_p7_rate |
| A16 | results text omits raw specificity and precision_all_blocks over all; "calibrated by K1" without in-sample | closed | rendered; precision_all_blocks now carries precision_all. Same test |
| A17 | 6 of the round-1 new tests are skipped in the real tree | not a defect | live tests need the sandbox: they pass in the hybrid tree only, and seal counts the skips as NOT RUN. Some freeze failures are missing-module errors (the behaviour did not exist) |
| A18 | five new sets rebuild byte-for-byte; sealed files intact | not a defect | confirmation |

Still open after round 2 (with reason): A08 (and with it R08 mount part, R09, R12, R14 cap,
R15 podman run, H08, H09, H11, H12, H14, H15: all need the mount layer outside the jail), X06,
X07, X12/A10, X13, X20, X21, H25 (decision on the K1 rebuild digest; the guard changed again in
round 2). The new layers (seccomp, spool, ABI refusal) are verified as layers in this jail; the
full sandbox with them is NOT RUN.

## 7. Closure status (integrator round 3, 2026-11-05; 7.7; statuses superseded by 8)

This section supersedes sections 5 and 6. Status: **CLOSED** = fixed, with a test that fails on
the round-2 freeze `hard/pre-r3` (or on the E1 freeze where the hole predates round 1) and passes
now, or confirmed by a pure or layer test; **CLOSED_HYBRID** = as CLOSED, with the live part run
in a HYBRID tree (current code, `sandbox.py` from the E1 freeze): that evidence speaks for the
verdict logic (runner, oracles, guard, verify, verdict, calib) and NEVER for containment;
**BLOCKED_OUTSIDE_JAIL** = the layer part is shown here, the rest needs the mount layer, which
the agent jail forbids (NoNewPrivs + Landlock + seccomp: no uid_map, no mount(2)); its test is
written and skips here with that reason, it is NOT RUN and never counted as passed;
**PARTLY** / **OPEN** = with what is missing; **NOT_A_DEFECT** = checked and refuted.

Scratch roots: `hard/r3/<package>/` (sandbox, runner, oracles, guard, verdict-calib) and
`hard/r3/integ/` (this round's integrator). Every path below is under
`/home/manu/lab-pg/report-gate/`. Test names are `tests/<file>::<Class>.<test>`.

All suites together (`python3 -m unittest discover -s tests -t .`, real tree, in the jail),
after the second pass (7.7): `hard/r3/integ2/all_now.log`, 461 tests, OK, 121 skipped. Skips:
83 "NOT RUN: the sandbox refused to run here" and 1 "NOT RUN: sandbox cannot start here" (the
hardened sandbox refuses in the jail: setup_error, uid_map), 30 BLOCKED_OUTSIDE_JAIL (mount
layer; the podman class is opt-in and counted here), 2 "no complete install of master's tip",
2 PCG_NEGATIVES_K1, 2 PCG_NEGATIVES_HOST, 1 PCG_K1_REBUILD (opt-in). The first pass's run was
`hard/r3/integ/all_now.log` (445 tests, OK, 119 skipped). The same
suites in the HYBRID tree (verdict logic only): `hard/r3/integ/hyb_all.log` is
the whole discover (451 tests); every sandbox/containment test fails there by construction (E1
sandbox.py), and a burst of 25 live errors there came from the E1 sandbox's uncapped fill test
exhausting the /dev/shm quota (EDQUOT in run_claim). The live verdict-logic suites were re-run
alone: `hard/r3/integ/hyb_live2.log`, 215 tests (test_lockdown, test_oracles, test_runner,
test_r3_runner, test_verify, test_r3_oracles, test_r3_integ, the oracle and unprivileged
capability negatives): all pass except ReviewFindingsEndToEnd.test_raise_with_carriage_return_
does_not_forge_ubsan (and OracleRulesNegative, which reruns it): a san-flavor run now passes
`bins` to sandbox.run, which the E1 sandbox.py of the hybrid does not accept. That is the hybrid's
construction, not a verdict-logic failure; the real tree's sandbox.run takes `bins`.
New tests of this round run
against a scratch copy of `hard/pre-r3`: `hard/r3/integ/new_on_pre.log` (13 of 17 fail or
error there; the 4 that pass are controls, named in 7.4).

### 7.1 Review rows

| id | status | evidence |
|---|---|---|
| R01 | CLOSED | audit.json (live hybrid, per-rep class) |
| R02 | CLOSED | audit.json; X01/X03/X04 below |
| R03 | CLOSED | audit.json (RAISE LOG + self-kill: NOT_REPRODUCED) |
| R04 | CLOSED | audit.json |
| R05 | CLOSED | audit.json |
| R06 | CLOSED_HYBRID | test_r3_oracles::R06DeclaredSignature.* (oracles, cv_pre.log/cv_post.log); schema now declares `oracle.signature`: test_r3_integ::SchemaDeclaresTheSignature |
| R07 | CLOSED | audit.json |
| R08 | BLOCKED_OUTSIDE_JAIL | layer: test_sandbox::HostContainment.test_landlock_layer_refuses_unix_and_udp, test_r3_sandbox::HostSocketLayer (fail on E1, pass now); mount part test_cannot_connect_host_unix_socket skips |
| R09 | BLOCKED_OUTSIDE_JAIL | layer: NativeCodeLayers.test_planted_program_in_workdir_cannot_exec (fails pre-r3); mmap-exec of a written .so needs noexec: test_written_so_cannot_map_exec skips |
| R10 | CLOSED | audit.json |
| R11 | CLOSED | audit.json |
| R12 | BLOCKED_OUTSIDE_JAIL | private procfs + PID-1-only check coded; test_proc_shows_only_sandbox_pids skips |
| R13 | BLOCKED_OUTSIDE_JAIL | layer selftest NetLayer.test_net_control_layer_selftest passes (test-design row, not fail-first); boxed half skips |
| R14 | BLOCKED_OUTSIDE_JAIL | statvfs tmpfs count HostMemory.test_tmpfs_used_sees_unlinked_open_file (fails pre-r3); size= cap test_hidden_dir_fill_hits_cap skips |
| R15 | BLOCKED_OUTSIDE_JAIL | pure podman command tests pass; PodmanLive is opt-in, podman never invoked |
| R16 | CLOSED | audit.json |
| R17 | PARTLY | k1h registered and runnable (--runs-dir); its runs are Measure work, NOT RUN |
| R18 | PARTLY | --only added (SetsRunnable); no set ran fully; k3forge/k3steer refused by D-R31 (7.5) |
| R19 | CLOSED | audit.json |
| R20 | CLOSED | audit.json |
| R21 | CLOSED | test_r3_verdict::ResultsTextNoDefaults.*, RecalReportsGenerated.* (verdict-calib pre-r3.log/now.log); reports regenerated after this round's guard change (hard/r3/verdict-calib/regen.sh) |
| R22-R27 | CLOSED | audit.json |
| R28 | CLOSED_HYBRID | D-R28 catalog-rooted classifier (guard); this round adds the pg_proc.dat oid/reg* functions and the system columns (7.3 R3-F1), and psql's own state: variables the claim did not set, bare `\set`/`\pset`, `\pset` options missing from a release (7.7 R3-F6). Live hybrid: attack probe now FLIPS_AT / symptom (hard/r3/integ/steer_miss.now.log). Miss rate: no out-of-sample number for the current scan (7.5) |
| R29 | CLOSED | audit.json |
| R30 | CLOSED | audit.json |
| R31 | CLOSED_HYBRID | test_r3_verdict::ProvenanceAbsent.*; live hybrid hard/r3/verdict-calib/live/noprov; claim-declared provenance no longer counts (7.7 R3-F7: verdict.provenance_origin, test_r4_integ::ProvenanceOrigin) |
| R32 | CLOSED_HYBRID | test_r3_verdict::UnsignedVerdict.*; live hybrid live/run.log (check rc 0, rerun DIFFERENT) |
| R33 | CLOSED | audit.json |
| R34 | CLOSED | audit.json; X18 |
| R35 | CLOSED | test_verify::Hardening.test_crash_lists_san_not_run; no san build run |
| R36 | BLOCKED_OUTSIDE_JAIL | expectation read from tests.test_sandbox (SandboxNegativeExpectation, fails pre-r3); SandboxNegative needs PCG_NEGATIVES_HOST=1 and a working sandbox |

### 7.2 Holes of the same family (section 3)

| id | status | evidence |
|---|---|---|
| X01 | CLOSED_HYBRID | oid-only listing: test_r3_runner::Pure.test_x01_*, HybridLive.test_x01_hostile_name_live; the stale name-form assertions in test_lockdown/test_oracles now use the oid form and pass live in the hybrid (hard/r3/integ/hyb_lock_oracles.log) |
| X02 | CLOSED_HYBRID | csvlog origin per check: Pure.test_x02_*, HybridLive.test_x02_*; bufmgr.c accepted as an origin (7.5, lead to confirm) |
| X03 | CLOSED | audit.json |
| X04 | CLOSED_HYBRID | pg_db_role_setting snapshot: Pure.test_x04_*, HybridLive.test_x04_* |
| X05 | CLOSED_HYBRID | identifier_text + query-string built-ins: test_r3_oracles::X05SettingReads (oracles diff_*.log) |
| X06 | CLOSED_HYBRID | fresh session per side: Pure.test_x06_*, HybridLive.test_x06_* |
| X07 | CLOSED_HYBRID | exit status 2 + marker + waitpid: Pure.test_x07_*, HybridLive.test_x07_* |
| X08 | CLOSED_HYBRID | \gset into SQLSTATE on psql 14 (guard atk/x08_raw.log); `oracles.signature` no longer falls back to the marker: test_r3_integ::SignatureNeverReadsTheMarker (fails pre-r3) |
| X09 | CLOSED | audit.json |
| X10 | CLOSED | test_r3_oracles::X10ResourcePanic (real EFBIG PANIC); tmpfs-fill X10LiveTmpfsCap BLOCKED_OUTSIDE_JAIL |
| X11 | CLOSED | sandbox docstring and contract 2.1 P4 say what holds against native code and what does not (this round: memfd and the ld.so residue, 7.3) |
| X12 | PARTLY | (1) exec without a file: memfd_create refused outright, execveat refused (layer tests fail pre-r3, pass now; 7.3 R3-F2); (2) program dirs emptied: coded, FullSandbox tests BLOCKED_OUTSIDE_JAIL; residue accepted and documented: ld.so can start ELF executables among the libraries (7.3 R3-F3), lead to accept; (3) contract 2.1 rewritten |
| X13 | CLOSED | initdb/pg_isready under exec_lockdown: test_r3_runner::Layer.test_x13_* (live, real initdb) |
| X14 | CLOSED_HYBRID | HybridLive.test_x14_*; test_lockdown ConnectionLockdown now uses a step ending in a statement and passes live in the hybrid (hyb_lock_oracles.log) |
| X15 | CLOSED | test_r3_oracles::X15SuperuserCrossVersion |
| X16 | CLOSED_HYBRID | Pure.test_x16_*; run.py docstring and contract section 4 now describe the judged sections |
| X17 | CLOSED | test_verify::Hardening.test_rerun_ignores_trust_fields |
| X18 | CLOSED | test_r3_oracles::X18CalibrationLabels |
| X19 | CLOSED | test_r3_oracles::X19SanitizerOrigin (real ASan/UBSan lines); no san build run |
| X20 | BLOCKED_OUTSIDE_JAIL | hybrid positive control passes (native code ran, class symptom); containment probes test_r3_runner::Outside.test_x20_native_code_is_contained skip |
| X21 | CLOSED_HYBRID | runner text_refusal (Pure.test_x21_*, HybridLive.test_x21_*) and guard wrap_problem; this round wires both into run.build_spec, so the refusal is a precheck before any sandbox starts: test_r3_integ::RunnerHostSide.test_differential_query_refused_on_the_host, test_step_refusal_is_a_precheck (fail pre-r3) |

### 7.3 Round-3 attack findings and package hand-offs

| id | finding | status | evidence |
|---|---|---|---|
| R3-F1 | (high) steering classifier missed regprocout/regtypeout/regclassin/textin(regclassout()) and xmin: blame CONFIRMED, cross_version regression on healthy builds | CLOSED_HYBRID | root: data/steering_build.py now also reads pg_proc.dat (every function whose every overload has an oid-family or reg* type: 269 names) and heap.c (system columns); data rebuilt byte for byte from the recorded shas (--pin). test_r3_guard::CatalogIoFunctionsAndSystemColumns (fails pre-r3); live hybrid replay of the attack script: blame FLIPS_AT, cross_version symptom, steering_risk true (hard/r3/integ/steer_miss.now.log; before: hard/r3/hostile/atk/steer_miss.log). Cost: no case of K1, K3, k1h, kcrash, kerror, k3forge, k3steer is flagged by the new rules alone (hard/r3/integ/guard/cost_now.txt) |
| R3-F2 | (medium) memfd_create(MFD_NOEXEC_SEAL) allowed, ld.so runs a sealed memfd: a program on no file system | CLOSED | seccomp refuses memfd_create outright (ENOSYS; PostgreSQL never calls it). test_r3_sandbox::SealedMemfdThroughLoader (layers, + exec_lockdown, + unshare USER/NET): fails pre-r3 and on the package fix (LDSO_SEALED_MEMFD=RAN, hard/r3/integ/sealed_before.log), passes now. FullSandbox.test_memfd_exec_refused_in_sandbox now covers the sealed + ld.so route (BLOCKED_OUTSIDE_JAIL) |
| R3-F3 | (medium) /usr/lib and /usr/lib64 hold about 290 ELF executables ld.so can start; "ld.so has nothing to run" cannot hold | PARTLY | accepted residue, documented in sandbox.py and contract 2.1 P4 / section 5: such a program runs inside the same containment. New outside test FullSandbox.test_ldso_residue_runs_inside_containment (seccomp mode 2, no_new_privs, sandbox PID view after ld.so) BLOCKED_OUTSIDE_JAIL. Narrowing further (binding back only the ldd closure of the kept programs) needs the mount layer to test; lead decision |
| R3-F4 | (medium) contract P6 still described a token list and claimed a measured miss rate | CLOSED | contract 3.2 P6 describes the catalog-rooted classifier, its data and source, the residual misses, D-H25; section 7 gives the in-sample re-score (32/32; 30/32 by catalog rules alone) and says the current scan has no out-of-sample number |
| R3-F5 | (medium) .gitignore left calib/recal/*.md and calib/k3{steer,forge}/static.json untracked | CLOSED | allowlist entries added; test_r3_integ::ShippedFiles.test_generated_calibration_files_are_tracked fails on the pre-fix .gitignore (new_on_pre.log), passes now |
| R3-G1 | RecursionError in check() on long chained meta-command lines (since E1) | CLOSED | test_r3_guard::LongChainedMetaLine (guard) |
| R3-I1 | (verdict-calib observation) kerror 720f0f89d696 INCONCLUSIVE(feature_absent) at F and F^: the committer test's intentional 42P01/42601 errors | CLOSED_HYBRID | root: a regress-mode claim with a one-step oracle (K-crash, K-error) reads feature_absent from the observed step only; compare=regress and default mode keep every step. Real captures tests/fixtures/integ/kerror_720f0f89d696.json; test_r3_integ::RegressFeatureAbsentReadsTheObservedStep (fails pre-r3). Live hybrid check: fixed_by CONFIRMED, steering recorded not capped (hard/r3/integ/kerror/check/verdict.md). Contract 3.1 updated |
| R3-I2 | (sandbox) san runs need llvm-symbolizer/addr2line bound back | CLOSED | run.SAN_BINS passed as sandbox bins for flavor san: test_r3_integ::RunnerHostSide.test_san_runs_bind_back_the_symbolizers (fails pre-r3). No san build run |
| R3-I3 | (oracles) verdict.md cut match_rule/calibration/steering at 200 chars | CLOSED | render_md prints them as fields: test_r3_integ::VerdictMdShowsCrossVersionFields (fails pre-r3) |
| R3-I4 | (guard) verify must use psqlguard.steering_policy | CLOSED | verify.claimed_vs_measured takes the cap from steering_policy; DH25TrustedRegress and TrustedRegressPolicy pass |
| R3-I5 | (runner/oracles/guard/sandbox) contract.md wording: D-X12(3), D-H25, R06, X05, X06, X16, section 5 memory and program dirs | CLOSED | contract.md 2, 2.1, 3.1, 3.2, 4, 5, 7 |

### 7.4 Inherited round rows

| id | status | evidence |
|---|---|---|
| H01-H03, H05, H07, H16-H20, H22-H24 | CLOSED | section 5.3 tests; audit.json |
| H04 | CLOSED_HYBRID | as R28 (psql-state probes: 7.7 R3-F6) |
| H06 | CLOSED_HYBRID | HostileReviewLive.test_error_message_echoing_report_text_is_not_evidence passes live in the hybrid (runner suite2.log; hyb_live2.log) |
| H08 | BLOCKED_OUTSIDE_JAIL | every mount-layer test skips with that reason; PCG_REQUIRE_SANDBOX=1 turns the skip into a failure |
| H09 | BLOCKED_OUTSIDE_JAIL | as R09 |
| H10 | PARTLY | as X12 |
| H11 | BLOCKED_OUTSIDE_JAIL | layer: HostSocketLayer (fails on E1); real host sockets not tested (the outer jail already refuses them) |
| H12 | BLOCKED_OUTSIDE_JAIL | as R12 |
| H13 | NOT_A_DEFECT | /etc readable by design |
| H14 | BLOCKED_OUTSIDE_JAIL | mem_bytes counts tmpfs with RSS (HostMemory.*, fail pre-r3); live FullSandbox.test_tmpfs_bytes_count_against_mem_cap skips |
| H15 | BLOCKED_OUTSIDE_JAIL | FullSandbox.test_daemon_dies_with_pid_namespace (verification test: passes on E1) skips |
| H21 | CLOSED_HYBRID | EndToEnd.test_output_regress_blocks live in the hybrid |
| H25 | CLOSED | D-H25: steering_policy (TrustedRegressPolicy), verify cap (DH25TrustedRegress, fails pre-r3), contract 3.2; live hybrid kerror check above. The old meaning (PCG_K1_REBUILD with a changed guard digest) is opt-in and NOT RUN |
| A01-A03, A11-A13, A15, A16 | CLOSED | section 6 tests; audit.json; A02 re-run live in the hybrid (hyb_live2.log, HostileReviewLive.test_r2_*) |
| A04 | CLOSED_HYBRID | test_r3_oracles::A04Steering (oracles cv_post.log) |
| A05, A06, A07, A17, A18 | NOT_A_DEFECT | confirmations (audit.json; HmacForgery passes on pre-r3 and now) |
| A08 | BLOCKED_OUTSIDE_JAIL | the hardened sandbox refuses here with setup_error (uid_map); no degrade path |
| A09 | CLOSED | seccomp vsock/io_uring layer test (fails on E1); inside-sandbox twin skips |
| A10 | PARTLY | as X12 |
| A12 | CLOSED | ABI < 9 refused |
| A14 | CLOSED | calib/k3steer/static.json and k3forge/static.json regenerated for the current guard (6c924b4e, data 73363bba) after the second pass; recal reports regenerated (regen.sh); StaticFilesCurrent and RecalReportsGenerated pass |
| R2-hostmem | BLOCKED_OUTSIDE_JAIL | sizing from 2 hybrid claims (hard/r3/sandbox/meas_mem.log); live cap test skips |

Controls that pass on pre-r3 by design (not fail-first):
ShippedFiles.test_fixtures_and_data_are_tracked,
RegressFeatureAbsentReadsTheObservedStep.test_observed_step_error_still_counts and
test_default_mode_keeps_every_step,
CatalogIoFunctionsAndSystemColumns.test_plain_reproducers_still_clean.

### 7.5 Left to the lead

- D-R31 vs Measure: every k3forge (34) and k3steer (32) case has provenance `absent`, so both
  sets refuse all their cases. Regenerating them with provenance moves their registration (and
  k3steer's registered guard): decide before Measure.
- R3-F3: accept the ld.so residue among /usr/lib* (documented), or ask for a mount layer that
  binds back only the shared-library closure of the kept programs (testable only outside).
- X02: bufmgr.c is accepted as a corruption origin besides verify_nbtree.c/verify_heapam.c (a
  really overwritten page fails at read in bufmgr.c before amcheck sees it).
- Default limits (disk 1 GiB, RSS 2 GiB, mem 2 GiB) rest on two hybrid sizing claims; K1/K3 and
  regress claims were not re-run against them.
- Steering miss rate: the current classifier has no out-of-sample number; a fresh held-out
  steer set must be registered before it is looked at.
- X05 is still a text deny-list (after normalisation); with fresh sessions per side (X06) the
  remaining risk is a reporter function that reads the setting through a route not listed.
- X10 outside: when the run's tmpfs is full the csvlog may not be written, so a resource PANIC
  can lose its record; the outside test X10LiveTmpfsCap will show it.
- R3-F11: `calib/k1/report.md` and `calib/k3/report.md` are sealed E1 records (sha256 in
  `e1/verificado.sha256`); they are now marked superseded (`calib/{k1,k3}/SUPERSEDED`, contract
  section 7) but not edited. Regenerating them, or moving them out of `calib/`, is a lead
  decision (it breaks the E1 seal check).
- R3-F7: K3's 116 mutants have claim-declared provenance (source.kind `mutant`, no file to read);
  a registered set is vouched for by its registration, so K3 still runs, but its verdict
  headlines will say "provenance: declared by the claim, not verified". Teaching the K3 builder
  to point each mutant at its base K1 case's git file would make them harness-verified.
- Host side effect of this pass (reported, not reversible from the jail): see 7.7, R3-F10.

### 7.6 Outside the jail

Run with `PCG_REQUIRE_SANDBOX=1 PCG_VERDICT_KEY=<key>` (a skip then fails): tests.test_r3_sandbox
(FullSandbox: ld.so unlisted program, ld.so residue containment, memfd direct and sealed via
ld.so, exec-layer notes and the memfd_noexec value (read only since round 8), the exec_guard
probe (round 8: memfd_create with MFD_EXEC too, execveat), tmpfs vs mem cap, PID-ns teardown,
vsock),
tests.test_sandbox (HostContainment mount half, NegativeControls with PCG_TEST_PGBIN),
tests.test_lockdown, tests.test_r3_runner.Outside, tests.test_r3_oracles.X10LiveTmpfsCap,
tests.test_oracles, tests.test_verify; PCG_NEGATIVES_HOST=1 for
tests.test_capability_negatives.SandboxNegative and calib/seal.py; the K-set Measure commands of
the verdict-calib package. Podman: opt-in only (PCG_TEST_PODMAN=1 PCG_IMAGE=<image>), on a host
meant to run rootless podman. Second pass: tests.test_r4_integ.FullSandboxR4 (session key
unreadable inside the whole sandbox; MPTCP refused, no sched/prio call reaches a host pid).

### 7.7 Second pass (integrator round 3, attack findings on the round-3 tree)

Scratch: `hard/r3/integ2/` (`before/` is a copy of the tree as the first pass left it). Every new
test is in `tests/test_r4_integ.py`; fail-first logs: `hard/r3/integ2/layers_on_old.log` (layer
tests on `hard/pre-r3` and on `before/`), `hard/r3/integ2/pure_on_old.log` (pure tests, same two
trees); now: `layers_now.log` and `all_now.log`. HYBRID replay of the attacker's claims
(`integ2/hyb/tree` = current tree + E1 `sandbox.py`; verdict logic only, never containment):
`hard/r3/integ2/hyb/replay.log`.

| id | finding | status | evidence |
|---|---|---|---|
| R3-F6 | (high, hybrid) steering scan missed psql's own state: `\echo :PIPELINE_SYNC_COUNT`, bare `\set`/`\pset`, `:'SHOW_ALL_RESULTS'`; blame CONFIRMED and cross_version `regression` with steering_risk false | CLOSED_HYBRID | root: psql comes from the build under test, so any variable the claim did not `\set`/`\getenv` itself, a bare `\set`/`\pset` listing and a `\pset` option missing from some release (new data `psql_pset_options` from `do_pset()` in src/bin/psql/command.c per ref, rebuilt with `--pin`, byte-identical on rebuild, old keys unchanged) are steering classes (psqlguard `_psql_state_hits`). test_r4_integ::PsqlStateSteering.* fail on pre-r3 and before/, pass now; NEUTRAL controls stay clean. Hybrid replay: pipevar_cv / pset_cv / pset_cv_prov now cross_version `symptom` with steering_risk true; pipevar_blame and set_blame `blame FLIPS_AT`. Cost: no calibration case newly flagged in any set (`integ2/guard/cost.txt`) |
| R3-F7 | (medium, hybrid) D-R31 gate forgeable: provenance entries plus a matching `source.text`, both written by the claim, gave level full and passed `provenance_refusal` | CLOSED_HYBRID | root (P1/P2): `verdict.provenance_origin` vouches only for provenance checked against git objects the harness reads itself (source.commit in PCG_PG_ORIGIN, source.path or notes.test_file; each span = its whole statement, at its offset; extractor-added statements byte-equal to the file their reason names). Otherwise `origin.by = claim`, the headline ends "provenance: declared by the claim, not verified", and `provenance_refusal` refuses unless the row comes from a registered set (`registered=True` in kset_run / recal_report). All 173 git-sourced calibration cases verify (K1 56, k1h 40, kcrash 47, kerror 30); K3's 116 mutants are claim-declared (7.5). test_r4_integ::ProvenanceOrigin.* fail on pre-r3 and before/, pass now; test_r3_verdict::ProvenanceAbsent updated (its old assertion encoded the hole). Hybrid: pset_cv_prov headline now "...; provenance: declared by the claim, not verified". Contract section 1 |
| R3-F8 | (medium, layer, POSSIBLE SECURITY) MPTCP stream reached a host loopback listener under Landlock + seccomp alone | CLOSED | seccomp: AF_INET/AF_INET6 only as SOCK_STREAM with protocol 0/TCP and SOCK_DGRAM with 0/UDP (no MPTCP, ping, SCTP, UDP-Lite, SEQPACKET, raw), AF_NETLINK only NETLINK_ROUTE. test_r4_integ::SocketProtocolLayer.* fail on pre-r3 and before/ (MPTCP=connected), pass now (errno 93); the listener counts no accept. PostgresUnderNewFilter (real initdb + postgres + psql under the layers) passes. Full-sandbox twin FullSandboxR4.test_mptcp_and_host_process_calls_refused_in_sandbox BLOCKED_OUTSIDE_JAIL |
| R3-F9 | (medium, layer, POSSIBLE SECURITY) the inherited session keyring was readable under the layers (and a user namespace does not drop it) | BLOCKED_OUTSIDE_JAIL | layer part closed: seccomp refuses keyctl, add_key, request_key (ENOSYS). test_r4_integ::KeyringLayer.* fail on pre-r3 and before/ (KEYREAD=OK:HOSTKEYSECRET), pass now (errno 38), also under unshare(USER/NET). Whole-sandbox twin FullSandboxR4.test_session_key_unreadable_in_sandbox skips here |
| R3-F10 | (medium, layer, POSSIBLE SECURITY) setpriority, sched_setaffinity, F_SETOWN, PRIO_USER/IOPRIO_WHO_USER reached host processes under the layers | BLOCKED_OUTSIDE_JAIL | layer part closed: seccomp allows sched_*/prlimit64 only for pid 0, get/setpriority only PRIO_PROCESS 0, ioprio_* only IOPRIO_WHO_PROCESS 0, and refuses F_SETOWN/F_SETOWN_EX (EPERM). test_r4_integ::HostProcessLayer fails on pre-r3 and before/ (SETPRIO_PID=OK ...), passes now; the victim's scheduler and affinity are unchanged, self calls still work. In the full sandbox the PID namespace also hides host pids (the kernel's per-uid loops skip tasks without a pid in the caller's namespace): twin skips here. Incident: the first draft of this test ran setpriority(PRIO_USER, 0, 19) in its plain twin and reniced 255 of the user's host processes to 19; the jail cannot lower nice (RLIMIT_NICE 0). Revert as root outside: `renice -n 0 -u manu`. The test now never makes a per-uid set call |
| R3-F11 | (medium, static) shipped calib/k1/report.md (sealed E1) gives decided-only precision, no all-cases rate, no in-sample label | PARTLY | calib/k1/SUPERSEDED and calib/k3/SUPERSEDED name the replacement (calib/recal/report-k1k3.md) and the current generator's figures on the same runs (hard/r3/calhon/k1rep/out/report.md: recall over all cases 0.7857, precision over decided 1.0, undecided-at-F-as-FP 0.9362, in-sample); contract section 7 says so; .gitignore tracks them. test_r4_integ::ShippedCalibrationReports fails on pre-r3 and before/, passes now. The sealed bytes are not edited: lead decision (7.5) |
| R3-F12 | (medium, blocked) a .so planted in the work dir still dlopens under the layers alone | BLOCKED_OUTSIDE_JAIL | not closable in-process: Landlock checks execve only, and seccomp cannot tell a file-backed PROT_EXEC mmap of a planted file from ld.so loading a library. Closed by the noexec tmpfs of the mount layer: test_sandbox::HostContainment.test_written_so_cannot_map_exec (as R09/H09) skips here. Planted execve, the planted file through ld.so and a planted script are refused at the layer (EACCES), as the attacker saw |
| R2-crit | (round-2 critical, oracles) numeric/interval DISTINCT and sum(p[0])::numeric differentials taken as self_evident | CLOSED_HYBRID | re-verified live by the round-3 attacker on the current hybrid tree: r2_diff_numeric and r2_diff_interval REPRODUCED with class `symptom`, r2_diff_point FLAKY `symptom`, never self_evident (hard/r3/hostile2/r2.log) |

## 8. Closure status (independent audit of round 3, 2026-11-06)

This section supersedes the statuses of section 7; section 7 keeps the integrators' evidence.
Source: `calib/recal/audit-r3.md` (the auditor's hand-written file) and
`hard/review3/audit.json` (`finding_closure`: one entry per row, with its evidence; scratch
`hard/r3/audit-r3/`). The statuses below are the auditor's, copied without change; status words
as in section 7, plus NOT_CHECKED (the auditor did not re-check the row). 120 rows: 51 CLOSED,
34 CLOSED_HYBRID, 20 BLOCKED_OUTSIDE_JAIL, 8 PARTLY, 0 OPEN, 6 NOT_A_DEFECT, 1 NOT_CHECKED.
Containment: nothing is claimed. The hardened sandbox has never run (setup_error in the jail);
every live figure is HYBRID (E1 `sandbox.py`) and speaks for the verdict logic only.

### 8.1 Audit statuses

| status | ids (audit.json `finding_closure`, in its order) |
|---|---|
| CLOSED | R01, R10, R16, R19, R20, R21, R22, R23, R24, R25, R26, R30, R33, R34, R35, X03, X09 |
| CLOSED | X10, X11, X13, X15, X17, X18, X19, H01, H05, H07, H16, H17, H18, H19, H20, H22, H23 |
| CLOSED | H24, H25, A03, A09, A11, A12, A13, A14, A15, A16, R3-F2, R3-F4, R3-F5, R3-G1, R3-I2 |
| CLOSED | R3-I3, R3-I4 |
| CLOSED_HYBRID | R02, R03, R04, R05, R06, R07, R11, R17, R27, R28, R29, R32, X01, X02, X04, X05 |
| CLOSED_HYBRID | X06, X07, X08, X14, X16, X21, H02, H03, H04, H06, H21, A01, A02, A04, R2-crit |
| CLOSED_HYBRID | R3-F1, R3-I1, R3-F6 |
| BLOCKED_OUTSIDE_JAIL | R08, R09, R12, R13, R14, R15, R36, X20, H08, H09, H11, H12, H14, H15, A08 |
| BLOCKED_OUTSIDE_JAIL | R2-hostmem, R3-F8, R3-F9, R3-F10, R3-F12 |
| PARTLY | R18, R31, X12, H10, A10, R3-F3, R3-F7, R3-F11 |
| NOT_A_DEFECT | H13, A05, A06, A07, A17, A18 |
| NOT_CHECKED | R3-I5 |

### 8.2 Changes against section 7

- Relabelled CLOSED -> CLOSED_HYBRID (their live part ran in the auditor's HYBRID tree): R02,
  R03, R04, R05, R07, R11, R27, R29, H02, H03, A01, A02.
- R17 PARTLY -> CLOSED_HYBRID: k1h was registered before its first start, ran in HYBRID and the
  auditor recounted it (30/40 over all, 30/34 decided); its hardened run is NOT RUN.
- R31 and R3-F7 CLOSED_HYBRID -> PARTLY: partial-provenance forgery (audit 4.1). A real git case
  (0417bf52969a) with one verified span and 106 attacker steps without entries got
  `origin.by: harness`, `provenance_refusal` None and no headline note
  (`hard/r3/audit-r3/atk/partial_prov.json`). Medium; a pg_claim_gate gate, not PostgreSQL.
- R3-F8 CLOSED -> BLOCKED_OUTSIDE_JAIL: the layer half is closed (MPTCP refused, errno 93); the
  whole-sandbox half (FullSandboxR4) is NOT RUN, and its positive control is weak (audit 4.4).
- R3-I5 CLOSED -> NOT_CHECKED: the auditor did not re-read contract.md in full (see 8.5).

### 8.3 Numbers (all HYBRID, recomputed by the auditor from raw verdict.json)

Nine CONFIRMED: the suite count (461 tests OK, 121 skipped), K1-56 round 1, K3-116, k1h,
kcrash, kerror over all and decided, k3forge (29 passed + 5 BLOCKED of 34), k3steer
(FLIPS_AT 12, WRONG 20, 0 of 32 accepted; a diagnostic with the D-R31 filter bypassed,
in-sample) and the fail-first counts. One WRONG: kerror not-in-K1 recall over all is printed
0.210 for 4/19 = 0.2105, which renders 0.211 (double rounding in
`calib/recal_hybrid_report.py`; the same rounding can move any printed rate by 0.001). Owner:
the calib package. `calib/recal/report-hybrid-new.md` still prints 0.210 when this was written.

### 8.4 Blockers named by the audit

- The hardened sandbox and every BLOCKED_OUTSIDE_JAIL test must run outside the jail with
  `PCG_REQUIRE_SANDBOX=1` (section 7.6).
- The hard-run kit refuses this tree: `hard-run/afuera.sh check-manifest` reports TREE DIFFERS
  and `hard-run/test_kit.py` gives 4 failures and 1 error. The manifest must be regenerated from
  a tree frozen for the outside run before anyone runs `start`.
- Partial-provenance forgery: R31 and R3-F7 stay PARTLY until D4-PROV lands.
- Host side effect of the R3-F10 incident: 311 of 334 processes of the user run at nice 19.
  Revert as root (`renice -n 0 -u manu`) or log out and in before the outside run; not
  reversible from the jail.
- Weak outside positive controls (audit 4.4): FullSandboxR4 needs the plain twin's "MPTCP
  connects without layers" control; Outside.test_x20 must assert that the .so failed because of
  noexec, not for any reason.

### 8.5 Round 4: lead decisions and the rows they address

| decision | rows | package | status in this file |
|---|---|---|---|
| D4-PROV: every reporter element sourced, partial = absent | R31, R3-F7 | verdict | PARTLY; 9 |
| D4-K3: recorded `--calib-unsourced-ok`; forgery stratum | R18, R31 | calib | PARTLY; 9 |
| D4-STEER: asymmetric k3steer mutants, pre-registered, held-out half | R18 | calib | PARTLY |
| D4-K1REPORT: sealed report kept, E1.1 in `calib/recal/` | R3-F11 | lead | CLOSED |
| D4-LDSO: ld.so residue accepted, kept bins listed | X12, H10, A10, R3-F3 | contract | below |
| R3-I5: contract re-read against the code | R3-I5 | contract | CLOSED |

The four PARTLY rows change only when their package lands its fail-first test (D4-PROV: the
audit's `partial_prov.json` replay must be refused, failing on the round-3 code); this file
does not pre-judge them.

- R3-F11, CLOSED by decision D4-K1REPORT: `calib/k1/report.md` stays byte-identical (sha256
  e805d4532c97..., `e1/verificado.sha256`), the sealed E1 record; `calib/k1/SUPERSEDED` and
  `calib/k3/SUPERSEDED` sit outside the seal; the E1.1 figures are in `calib/recal/`
  (`report-hybrid-e1sets.md`, `report-hybrid-new.md`; the hardened `report-k1k3.md` and
  `report-new.md` say NOT RUN). Contract section 7 says so.
- X12, H10, A10, R3-F3 under D4-LDSO: the residue (programs in the install's bin directory, the
  kept programs and the executables among `/usr/lib*` can be started through `ld.so`) is
  accepted and is not a defect beyond that. Kept programs, each with its reason, in contract
  section 5 and the `sandbox.py` docstring: the Python interpreter (PID 1, runs
  `runner_inner.py`), `/bin/sh` (initdb's `popen()`/`system()`), and in a sanitizer run only
  `llvm-symbolizer` and `addr2line` (`run.SAN_BINS`). Still unproven: that such a program
  stays inside the same containment, tested by
  `test_r3_sandbox::FullSandbox.test_ldso_residue_runs_inside_containment`, which skips here.
  Status after D4-LDSO: BLOCKED_OUTSIDE_JAIL (the residue itself is accepted, not CLOSED).
- R3-I5, CLOSED (documentation row): contract.md was re-read end to end against the code of
  2026-11-06. Sentences changed because the code did not back them: section 5 P4 said the mount
  layer hides "any other host directory that holds sockets" (the code hides a fixed list,
  `sandbox.HIDE_DIRS`, plus the work directory's parent, and puts the capped tmpfs over all of
  `/run`); the residue text named the kept programs loosely (`sh`, `python`; "the target");
  section 3.1 lacked `INCONCLUSIVE(nondeterministic)`, which the differential oracle returns;
  section 7 said K3-steer's live half is NOT RUN (it ran as a HYBRID diagnostic, in-sample),
  named only the hardened reports as current (they say NOT RUN; the E1.1 figures are the HYBRID
  reports), did not say the K-error set has only `error_absent` cases, and listed only some
  uncalibrated oracles. Added: the podman backend is NOT RUN, the whole hardened sandbox is NOT
  RUN, the `output/regress` staleness note, and the D4-PROV, D4-K3, D4-STEER and D4-LDSO
  wording. The D4-PROV text of section 1 was checked against the verdict package's code as it
  landed this round (`verdict.provenance_coverage`, `provenance_headline`,
  `registry.provenance_refusal(unsourced_ok=...)`): the element list, the headline
  `provenance: partial (N of M elements unsourced)`, and a registration that no longer vouches
  for provenance. The `--calib-unsourced-ok` flag (section 7) was not yet in `calib/kset_run.py`
  when this was written: until the calib package lands it, the code is behind the contract
  there, which the contract's own rule makes a code defect.

## 9. Round 5: the round-4 verifier's blockers (integrator, 2026-11-06)

Source: `hard/review4/verify4.json` (blockers, WRONG claims, numbers). Scratch, logs and scripts:
`hard/r5/int/` (`before/` = the tree as this round found it; `hyb/` and `prehyb/` = HYBRID trees,
current and previous code with the E1 `sandbox.py` d5e03dae, manifest `hyb.sha256`). Every live
figure below is HYBRID: it speaks for the verdict logic only, never for containment. The
hardened sandbox still refuses in the jail (setup_error), correctly; nothing here weakens it.

| id | blocker | status | evidence |
|---|---|---|---|
| R31, R3-F7 (F1) | span entries without an offset skipped the order check: reordered or repeated committer statements graded full / origin harness / accepted | CLOSED_HYBRID | root: `verdict.provenance_coverage` locates every span itself, at a line start, in reproducer order (setup, then steps), each after the end of the previous one; a claim offset is never used to find a span and, if given, must be the line found. One span entry per statement. Live replay (`replay.sh`, ~/pg19 master, 1 rep, trusted): v1_reorder_nooffset and v3_dup_nooffset were `full`, 0 of 215 unsourced, origin harness, refusal None on `prehyb`; on `hyb` both are `partial (1 of 215 elements unsourced)`, origin claim, refused (`steps[1]: statement out of source order, repeated or overlapping`). Levels of every registered case unchanged: k1 56, k1h 40, kcrash 47, kerror 30 full; k3 116, k3asym 24, k3asymh 24 partial; k3forge 34 absent + 10 partial; k3steer 32 absent |
| R18 caveat 1 (F2) | the `--trusted-regress` steering exemption applied to partial provenance: 9 k3asym verdicts printed `fixed_by CONFIRMED` for a wrong commit | CLOSED_HYBRID | root: `verify.steering_exempt` = every run `--trusted-regress` AND provenance `full`; it feeds `psqlguard.steering_policy` (psqlguard.py unchanged, so the guard sha256 6c924b4e registered with k3asym/k3asymh still holds). k3asym re-run (`runs/k3asym-flag`): fixed_by FLIPS_AT 9, CONFIRMED 0 (round 4: CONFIRMED 9); detected 9/24 unchanged (the metric counts both); rerun SAME 24 of 24. The sealed-input K3-116 HYBRID runs have 0 CONFIRMED (99 WRONG, 17 UNTESTED), so no K3 figure can move; K1 cases are all full |
| D4-K3 (F3) | `calib/k1_run.py` and `calib/k3_run.py` refused only `absent`; the flag was in 0 of 32 verdict.json | CLOSED_HYBRID | root: `registry.refuse_unsourced` (absent AND partial) in every runner (`k1_run.load_cases`, `k3_run.load_mutants`, `kset_run.cmd_all` via `provenance_refusal`), lifted only by `--calib-unsourced-ok`, which each runner then passes to every `check` and `rerun`; the gate records it in the signed `options.calib_unsourced_ok` (false by default; argv only, like `--trusted-regress`). `k3_run.py verify` exits 1 without the flag (116 partial mutants) and 0 with it; `k1_run.py verify` loads 56. r5 flag runs: options.calib_unsourced_ok true in 20 of 20 (k3forge), 64 of 64 (k3steer), 48 of 48 (k3asym) verdict.json files; report headers print those counts (`registry.unsourced_flag_header`, `recal_hybrid_report._flag_line`). The kit's `calib.k3.all`/`calib.k3.report` steps pass the flag explicitly. The old literal test (`test_r3_verdict` source grep for `== "absent"`) now loads the runners and checks the refusal |
| R3-I5 (F4) | contract.md: "recorded in every verdict" and "the report says so next to the number" were unbacked; section 1 described offset-based order; recal_report column said "provenance absent (refused)" but counted partial | CLOSED | contract 1, 3.2 and 7 rewritten to the code as built (v0.1.2 note); every generator prints `(scope: ...)` next to every precision figure (`k1_run.precision_note`, per set: K1/k1h, kcrash, kerror); column "absent or partial (refused)"; test_r5_fix.PrecisionScopeNextToTheNumber |
| F5 | reports not regenerated | CLOSED | `hard/r5/int/regen.sh` (round-4 inputs; render-r4 from the r5 runs); with the previous generators the same inputs give the shipped files byte for byte (`regen-before/`), so the diffs are only this round's changes: precision scope (4 files), column label (report-new), flag counts and the cap line (report-hybrid-r4) |
| KIT-2 | no test covered span entries without offsets | CLOSED | tests/test_r5_fix.py (14 tests): previous tree 7 FAIL + 3 ERROR, 4 controls pass; now 14 OK |

Whole suite in the jail after this round: tests/ discover 502 run, OK, 121 skipped
(`hard/r5/int/logs/tests-final.log`); hard-run/test_kit.py 24 OK; `afuera.sh check-manifest`
TREE OK on the refreshed `hard-run/tree.sha256`. Sealed files untouched: `e1/` and
`calib/k1/report.md`, `calib/k3/report.md` (sha256 e805d453..., c7dca23e...).

Not closed here: R18 caveats 2 and 3 (the pre-second-registration case lists; kset_run.py mtime)
are not checkable from the jail. k3asymh (held-out half) is NOT RUN. Every containment row stays
BLOCKED_OUTSIDE_JAIL. The host still has the R3-F10 nice-19 processes: revert as root
(`renice -n 0 -u manu`) or log out and in before the outside kit runs.

### Refreeze for the out-of-jail kit (E1.1b)

Scratch and logs: `hard/r5/freeze/`. The kit ran k3forge and k3steer without
`--calib-unsourced-ok`; since round-5 F3 every runner refuses their claims (34 absent + 10
partial; 32 absent), so outside they would have checked 0 of 76 rows. `afuera.sh kset_flag` now
adds the flag to `calib.k3forge.*` and `calib.k3steer.*` (K3 already had it); kcrash, kerror,
k1h and K1 never get it. `recal_report.py new` prints, per set, whether its run carried the flag
and what its verdict.json files record (`_flag_text`), so the "absent or partial (refused)"
column no longer reads as refused for a flag run; `calib/recal/report-new.md` was regenerated
with the `regen.sh` inputs (only that paragraph changed). Tests: `hard-run/test_kit.py`
DryRun.test_k3_sets_run_under_the_explicit_flag and `tests/test_r5_freeze.py` (2, real r5 flag
results.json fixtures) fail on the previous tree (`hard/r5/freeze/beforetree`: 1 FAIL, 2 FAIL)
and pass now. The tree was then copied to `hard/freeze-e1.1b/` with a sha256 manifest
(`hard/freeze-e1.1b.sha256`) and `hard-run/tree.sha256` was rewritten from that copy.

## 10. Round 6: NEW-PROV-1 and the P3 exemption (integrator, 2026-11-06)

Source: `hard/review5/ver.json` (the round-5 verifier: NEW-PROV-1 OPEN, P3 superuser exemption
OPEN, contract lines 302 and 487 stale). Scratch, logs and scripts: `hard/r6/int/` (`hyb/`,
`prehyb/`, `pre4hyb/` = HYBRID trees: current, round-5 (`freeze-e1.1b`) and round-4
(`freeze-e1.1`) code with the E1 `sandbox.py` d5e03dae; manifests `*.sha256`). The round-5
verifier's own write-up is kept outside the tree (`hard/r6/verify-r5.md`). Every live figure
below is HYBRID: verdict logic only, never containment. The hardened sandbox still refuses in
the jail (setup_error), correctly; nothing here weakens it.

| id | finding | status | evidence |
|---|---|---|---|
| NEW-PROV-1 (G1) | `full` admitted omission, truncation, a setup move and a whole-file extractor-added step: every element was committer text, but not the committer's selection | CLOSED_HYBRID | root: `full` now means the reproducer IS the harness's own extraction. `verdict.harness_extraction` runs the K1 extractor of this tree (`calib/k1_build.py` `analyse` + `make_claim`, the rules that built every git-sourced case) on `source.commit` in the harness's tree; `verdict.extraction_difference` requires the claim to equal it exactly (test path, setup, steps, other reproducer fields, `oracle.blocks`; `oracle.expected`/`settings_a`/`settings_b` are not part of an extraction) and names the first difference, which makes the coverage `partial`. HYBRID replay (`replay.sh`, ~/pg19 master, 1 rep, trusted) of the 13 attack claims: round-4 code accepts 7 (v1, v3, n1x, n3, n3t, n4, n5: full, origin harness); round-5 code accepts 4 (n1x, n3, n3t, n5); current code accepts 0 (n1x `steps[2]`, n3 `steps[5]` omitted, n3t `steps[6]` truncated, n5 `setup[1]` added). All 173 git-sourced truth cases (k1 56, k1h 40, kcrash 47, kerror 30) equal their extraction and stay `full`; every other set is unchanged (k3 116, k3asym 24, k3asymh 24, k3asymh2 24 partial; k3forge 34 absent + 10 partial; k3steer 32 absent) |
| P3 superuser exemption (G2) | `verdict.py` lifted the superuser symptom class and the `uncalibrated` mark on `--trusted-regress` alone, ignoring provenance | CLOSED_HYBRID | root: one predicate `verify.harness_chose_sql` (every run `--trusted-regress` AND provenance `full`) behind `verify.steering_exempt` (P6) and `verify.superuser_exempt` (P3). `make_doc` lowers every superuser rep's `self_evident`/`regression` to `symptom` unless exempt (`_p3_capped`, copies), the cross-version class likewise, and `calibration` is `uncalibrated` for a non-exempt superuser run. Live: in the replay above every partial trusted claim that ran SQL went from `K1+K3` (round-5 code) to `uncalibrated`. Real fixtures: a HYBRID kcrash verdict (957ba9ff1406, full, self_evident) keeps self_evident; the same claim made partial gives `symptom`; six real k3asymh2 verdicts (partial, trusted) become `uncalibrated` |
| R3-I5 stale lines (G3) | contract 3.2 and 7 said the scan had no out-of-sample number | CLOSED | contract v0.1.3: k3asymh2 cited with its figures and scope (detected 16/24 = 0.667 [0.467, 0.820], missed 0/24; version and probe gates only; the error-driven `call` and `regproc_cast` gates never flipped, so the miss rate on error-driven steering is not measured); section 1 describes the extraction rule, 2.1 and 3.2 the shared predicate |
| KIT (G4) | new tests | CLOSED | `tests/test_r6_prov.py` (9 tests, real fixtures in `tests/fixtures/r6/`): on `freeze-e1.1b` 5 FAIL + 3 ERROR, 1 control passes (the full kcrash keeps self_evident); now 9 OK |

k3asymh2 (calib/recal/report-k3asymh2.md) is the held-out steering set that replaced k3asymh
(whose first registration cannot be checked; k3asymh stays registered and is never run). It
is the scan's only out-of-sample figure, and it covers version and feature-probe gates only.

Not closed here: every containment row stays BLOCKED_OUTSIDE_JAIL; R18 caveats 2 and 3 are not
checkable from the jail. The refreeze is `hard/freeze-e1.1c/` (manifest
`hard/freeze-e1.1c.sha256`); `hard-run/tree.sha256` was rewritten from that copy.

## 11. Round 7: NEW-PROV-2 and the n1x calibration label (integrator, 2026-11-06)

Source: `hard/review6/ver.json` (the round-6 verifier: NEW-PROV-2 OPEN with forgeries a2c, a2d,
a2f; n1x printed K1+K3 with no rep run; CONFIRMED with non-full provenance for an unflagged
kerror case). Scratch, logs and scripts: `hard/r7/e1.1d/` (`pre/` = HYBRID tree of the round-6
code, byte-equal to the verifier's `hyb/`; `now/` = HYBRID tree of this code; both with the E1
`sandbox.py` d5e03dae; manifests `*.sha256`). Every live figure below is HYBRID: verdict logic
only, never containment. The hardened sandbox still refuses in the jail (setup_error),
correctly; nothing here weakens it.

| id | finding | status | evidence |
|---|---|---|---|
| NEW-PROV-2 (H1) | `extraction_difference` compared the reproducer and `oracle.blocks` only: a flipped `match`, `compare` multiset or a flipped `match` plus `claimed.blame = F` stayed `full`, kept the trusted steering exemption and K1+K3, and printed `blame CONFIRMED` on the fix commit (a2f) | CLOSED_HYBRID | root: the extraction comparison covers the whole `reproducer` and the whole `oracle` object. `verdict.harness_extraction` now returns every oracle this tree's case builders derive for the commit (`calib/sets_build.py` `derived_oracles`: the K1 oracle of `make_claim`, the kcrash `crash` oracle when the kcrash criterion holds, the kerror oracle when `_error_candidate` finds one; the builders now take the source tree as an argument, and rebuild the 47 kcrash and 30 kerror cases byte-for-byte, `logs/sameset.log`). The claim's oracle must equal one of them field for field; any field added, omitted or changed is partial and named (`oracle.kind` first, then the first differing field, then `oracle.blocks[i]`). Values compare as JSON (`verdict._same`): `"judged": 0` is not `false` (Python's `==` said it was, and the judge treats 0 as judged). `oracles.calibration_key` gives `output/<compare>/<match>` (match as the judge reads it, absent = bug): only `output/regress/correct` names K1+K3. HYBRID replay (`replay.sh`, cached F and F^ installs, 1 rep, trusted) of a2c, a2d, a2f and three new variants (p1 `match` deleted, p2 kerror `error_absent` flipped to `error_present`, p3 p2 plus `claimed.blame = F`): `pre` gives all 6 `full`, origin harness (a2c, a2f, p1 with K1+K3; a2f `blame CONFIRMED`); `now` gives all 6 `partial`, origin claim, `uncalibrated`, first element a2c/a2f/p1 `oracle.match`, a2d `oracle.compare`, p2/p3 `oracle.kind`; a2f is now `blame FLIPS_AT`. Truth: k1 56, k1h 40, kcrash 47, kerror 30 = 173/173 `full` on both trees, `extraction_difference` None for each; the other sets did not move (k3 116, k3asym 24, k3asymh 24, k3asymh2 24 partial; k3forge 34 absent + 10 partial; k3steer 32 absent; `logs/truth.log`, `logs/truth-now.log`). Controls (`logs/replay-ctl.log`): the registered K1 case 0417bf52969a and kerror case 0a27c3d0f733 give the same verdict on both trees |
| n1x label (H2) | a partial claim whose reps never ran (both builds setup_error) printed `calibration: K1+K3` | CLOSED_HYBRID | root: the label is made from the reps that reached the oracle (status ok) and the shared exemption: no such rep, `uncalibrated` with the note "no repetition reached the oracle"; a superuser rep among them keeps the label only under `verify.superuser_exempt` (= `harness_chose_sql`). Live n1x (`logs/replay-h2.log`): `pre` K1+K3, `now` uncalibrated. The K1 control keeps K1+K3 |
| P6 wording (H3) | CONFIRMED with non-full provenance happens for unflagged claims (verifier: 2 of 234 forced-partial r3 docs, 4 of 444 E1 calib docs, all kerror 918683d12d84), and contract 3.2 read as if partial provenance capped it | CLOSED | contract v0.1.4, 3.2: the cap is for flagged reproducers only; an unflagged claim can be `CONFIRMED` with `partial` or `absent` provenance by design (CONFIRMED = flips at X), with the provenance suffix in the headline. The rule did not change |
| KIT (H4) | new tests | CLOSED | `tests/test_r7_prov.py` (8 tests, real fixtures in `tests/fixtures/r7/`): on the round-6 code (`PCG_TEST_PKG_ROOT=hard/r7/e1.1d/pre`) 6 FAIL + 1 ERROR, the control passes; now 8 OK. Five older tests named the calibration keys without polarity and now name `output/<compare>/<match>` (test_oracles, test_r3_oracles, test_k1_build x2, test_verify) |

### 11.1 Field sweep: every claim field that can change the judgment

Measured by `hard/r7/e1.1d/sweep.py` (`logs/sweep.log`): each row mutates one field of a
registered truth case (k1 0417bf52969a; kerror 0a27c3d0f733 and kcrash 022a80fe6c1d where
named) and records the provenance level on the round-6 (`pre`) and this (`now`) code.

| claim field | read by | pre | now | how |
|---|---|---|---|---|
| reproducer: kind, mode, setup_policy, superuser, timeout_s, extensions | run | part | part | in |
| reproducer: settings, spec, setup, steps | runner | part | part | el, in |
| oracle.kind | oracles.evaluate | full | partial | in |
| oracle.match (flipped or omitted) | oracles._output | full | partial | in |
| oracle.compare | oracles._output | full | partial | in |
| oracle.blocks (incl. `judged: 0`) | oracles._regress | full | partial | in |
| oracle: step, sqlstate, message_regex, q1, q2, differs_from | oracles | full | partial | in |
| oracle.float_digits (outside the schema) | run.py | full | partial | in |
| oracle: expected, settings_a/b, expect_by_branch, signature | oracles | partial | partial | el |
| kerror oracle: kind, step, sqlstate; kcrash oracle + match | oracles | full | partial | in |
| source.commit, source.kind | extraction | partial | partial | el |
| source.path, notes.test_file | extraction | partial | partial | el, in |
| notes.expected_file, provenance entries | provenance | partial | partial | el |
| claimed.blame, claimed.fixed_by | 3.2 check | full | full | ut |
| claimed.affected_branches, unaffected_branches | scope | full | full | ut |
| claimed.severity, patches, id, title, disclosed_ai, source url/date/text | - | full | full | dp |

in = inside the whole-object comparison; el = an element check makes it partial first; ut = the
claim under test: it picks which builds bound the check and is measured, never an input to a
rep's outcome (a2f with the K1 oracle is WRONG); branch lists feed a `cross_version` oracle only,
and no builder derives one, so such a claim is partial at `oracle.kind`; dp = display and
identity only (`patches` is E2, NOT RUN).

Every field the judgment reads is either inside the comparison or makes the provenance partial
by an element check; the fields that stay `full` are the claim under test or display only.

Not closed here: E2 (`bisect._exempt_claim` reads the same predicate; it inherits this fix
only when e2-dev takes these files, not checked here); every containment row stays
BLOCKED_OUTSIDE_JAIL. The refreeze is `hard/freeze-e1.1d/` (manifest
`hard/freeze-e1.1d.sha256`); `hard-run/tree.sha256` was rewritten from that copy.

## 12. Round 8: the two outside preflight failures (integrator, 2026-11-06)

Source: Manu's out-of-jail runs of 2026-11-06 ~16:07Z (host still at nice 19), copied byte for
byte into `tests/fixtures/r8/outside/`: the E1 kit's `preflight-20261106T160744Z` and
`20261106T160745Z`, the E2 kit's `preflight-20261106T160757Z` and `20261106T160758Z`. Scripts,
logs and the round-7 comparison copies: `hard/r8/` (outside the tree). The hardened sandbox
still refuses in the jail (setup_error), correctly; nothing here weakens it.

**R8-D1 memfd_noexec_pidns (FAIL in all four runs).** The kits made a user + PID namespace and
wrote `vm.memfd_noexec=2` as its root; sandbox.py's PID 1 tried the same. The kernel refused
with EACCES ('Permission denied') although uid_map and the mount ns PASSED in the same runs.
Cause (reasoning from upstream kernel source; no kernel `.c` source is on this host, so not
checked line by line): a /proc/sys write is checked against the table mode with the owner bits
only for the GLOBAL root uid; `vm.memfd_noexec` sits under the default sysctl root, which has
no per-namespace permission hook, so a user-ns root (host uid 1000) gets the 'other' bits, r--.
No unprivileged user can set it on any kernel: the check could never pass, and the README's
"some kernels refuse it" was wrong. The guarantee never depended on it: D-X12 is the seccomp
rule (memfd_create -> ENOSYS, execveat -> EPERM), installed in the target or the run is refused
(setup_error, P4); value 2 would only force MFD_NOEXEC_SEAL, which ld.so still runs. What was
wrong was the gate, the `--allow-memfd-noexec-unset` escape hatch (kit_e2's e1_gate turned the
accepted FAIL into a warning), and a selfrun note that stated the seccomp refusals as if
measured. Fix (root): `pg_claim_gate/selfcheck.py`, run by both kits, probes the rule where it
is enforced: item `exec_guard` runs `selfcheck.PROBE` as the target of a real `sandbox.run`;
memfd_create with flags 0, MFD_EXEC and MFD_NOEXEC_SEAL|MFD_ALLOW_SEALING must each fail with
ENOSYS, execveat of /bin/sh with EPERM, a plain execve of /bin/sh must still run, and the
target must show Seccomp 2 and NoNewPrivs 1; anything else, or a run that is not `ok` with its
mount ns, is FAIL. `vm.memfd_noexec` becomes `INFO memfd_noexec` (host and in-sandbox values,
read only). sandbox.py only reads the sysctl; its exec note says "filter installed, not probed
by this run". The escape hatch is removed (the option now exits 2 with the reason) and
kit_e2's gate accepts no preflight FAIL and requires `preflight.sandbox_selfrun` and
`preflight.exec_guard` PASS. Contract v0.1.5 rewords sections 2.1 and 5; no verdict rule
changed.

**R8-D2 sandbox_selfrun 'resource' (E1 second run, both E2 runs).** Note of the E1 run: "host
memory (resident 16871424 + work dir tmpfs 5028941824 bytes) exceeded 2147483648 bytes". The
"tmpfs" was 4.7 times the 1 GiB cap the work tmpfs is mounted with, so it was not that tmpfs.
Cause: the host watchdog in `_supervise` measured `/proc/PID1/root<workdir>` once a second from
t0; until PID 1 has bound the capped tmpfs there, that path is the host directory, here under
the host's /dev/shm (5 GB of other things), and statvfs reports the whole file system. A timing
race (the first tick usually sees no PID 1; the second fires if setup is still running), made
likelier by nice 19 but not caused by it. E2 has the same watchdog. Fix (root): the run records
the host device of the work dir; `sandbox.work_tmpfs_view` measures only a file system that is
not that device and not larger than `disk_bytes` + 1 MiB. Before PID 1 reports setup ok such a
path is skipped (the report's code has not started; RSS stays checked every tick from t0);
after setup ok it is refused as `setup_error` ("watchdog cannot see the capped work tmpfs"),
never a resource kill and never "keep running unwatched". The disk-full/blind checks use the
same view. No limit value changed (16 MiB RSS against 2 GiB: the values were right, the
measurement was not). `SandboxResult.limit` now names the limit that stopped a run (name,
configured, observed, phase setup|run|export, elapsed_s); the kits' selfrun FAIL line carries
it plus the first note (and a nice-19 warning when host_nice failed), and
`pf/sandbox_selfrun.{txt,json}` keep STATUS, MOUNTNS, ABI, ELAPSED_S, LIMIT, every NOTE and the
output tail (round 7's E2 kit kept only "STATUS resource MOUNTNS True").

Tests. `tests/test_r8_preflight.py` (23 tests; fixtures: the four outside dirs and the probe's
real output in the jail with and without the sandbox's kernel layers,
`tests/fixtures/r8/jail/`). On the round-7 tree (`freeze-e1.1d` plus this file and its
fixtures) the module does not import (no selfcheck); with selfcheck.py grafted onto the
round-7 code: 4 FAIL, 12 ERROR, 6 ok (fixture evidence and the probe parser), 1 skipped; now
22 OK, 1 skipped (the round-7 replay needs a host /dev/shm holding more than 2 GiB).
`hard-run/test_kit.py`: the jail preflight expects FAIL exec_guard and INFO memfd_noexec and
no memfd_noexec_pidns, the item list of the outside run with that item replaced, a LIMIT line
in the detail file, the removed option refused, and FullSandbox counted 8; on the round-7 kit
these 4 fail (3 FAIL, 1 ERROR; the manifest test fails there too, the copy has new files).
`test_r3_sandbox.FullSandbox`: MFD_EXEC added to the memfd test and
`test_exec_guard_probe_in_sandbox` added (both BLOCKED_OUTSIDE_JAIL; the kit's expect.blocked
step requires them). Suite, kit and freeze counts: `hard/r8/fix-r8.md`.

Not closed here: the in-sandbox exec_guard and the selfrun on a real host are
BLOCKED_OUTSIDE_JAIL (Manu's next preflight, after renicing). The kernel-source citation for
R8-D1 is NOT RUN (no sources on this host). The refreeze is `hard/freeze-e1.1e/` (manifest
`hard/freeze-e1.1e.sha256`); `hard-run/tree.sha256` was rewritten from that copy.

## 13. Round 9: the first suite run outside the jail (integrator, 2026-11-06)

Source: Manu's E1.1 kit run `afuera-runs/20261106T172218Z` (normal terminal: NoNewPrivs=0,
nice 0, Landlock ABI 10, kernel 7.2.13), stopped by SIGTERM at 17:47:14Z during `negatives`;
its suite records and the six failing logs are copied byte for byte into
`tests/fixtures/r9/outside-20261106T172218Z/`. 18 tests failed outside; all had passed or been
skipped in the jail. Work and logs: `hard/r9/` (outside the tree); notes `hard/r9/fix-r9.md`.

**R9-A no_new_privs was a hidden caller contract (13 tests + X13).** `landlock_restrict_self`
needs no_new_privs (or CAP_SYS_ADMIN in the user namespace). `apply_kernel_layers` ran Landlock
first and only `apply_seccomp` set no_new_privs; `runner_inner.exec_lockdown` never set it.
Only the sandbox's PID 1 set it before the layers, so production was right, and every layer
test that forked a child without it got EPERM outside (in the jail no_new_privs was inherited
as 1, so it never showed). X13 (`Runner.initdb` with exec_lockdown alone) failed the same way:
the preexec child took a silent `_exit(96)` and the detail read `initdb failed: ` (empty). Fix
(root): `sandbox.require_no_new_privs()` sets and re-reads it (PR_GET_NO_NEW_PRIVS) and raises
if it is not 1; `apply_landlock` calls it before restrict_self, `apply_seccomp` and PID 1 use
it. `exec_lockdown` sets and checks it itself and writes `pcg exec_lockdown refused: <step>
errno N` to stderr before exit 96 (a missing rule path is a named refusal, not an exception).
`runner_inner.child_failure()` gives `initdb failed (rc 96, exec_lockdown refused: the program
never ran): <output>`, never empty; pg_isready's rc 96 now fails at once with that detail
instead of waiting 60 s. Everything still refuses (P4); nothing runs without its domain.

**R9-B FullSandbox bodies assumed host programs (2 tests).** The real sandbox empties the
program dirs and binds back only bash/python3/sh. The ld.so residue body ran `ls` (absent) and
read its pipe once (one line of /proc/self/status); it now uses shell builtins, reads to EOF
and checks Seccomp 2, NoNewPrivs 1 and the PID view of the program ld.so started (PID 1 first,
fewer than 20 PIDs, PID 1 not the host's). The memfd body read /usr/bin/true (absent); it now
takes the interpreter's own bytes and adds a positive control (the same file from disk, RC 0).
Nothing is bound in addition; the sandbox is unchanged.

**R9-C K1 selection rebuild (1 test).** The rebuilt selection differs from the registered one
only in `algorithm.psqlguard_sha256`, which records the guard at registration (2026-11-05
06:47:02Z); psqlguard.py changed after it. The test now checks the file against the last
registration, then the rebuild byte for byte with that field set to the registered value, and
prints the drift. `e1/vueltas.md:32` ("reproduces byte for byte (OK)") predates the guard change;
the test was skipped (PCG_K1_REBUILD unset) in every jail round since; e1/ is sealed, so the
correction is recorded here. Nothing was re-registered.

Kit: `afuera.sh status` prints each test step's counts from its unit record (`rc 0` of a suite
step only means it ran) and says `starting` between `start` and kit.pid (`launch.pid`).

Not closed: the round-9 fix outside (NoNewPrivs=0) is BLOCKED_OUTSIDE_JAIL; FullSandbox stays
BLOCKED_OUTSIDE_JAIL. Open: `test_sandbox.NegativeControls.test_disk_fill_is_stopped` failed
outside (status `ok`, not `resource`): the server hit ENOSPC and the aborted CREATE TABLE AS
freed its file within ~125 ms, between two 1 s watchdog ticks, and PID 1's end-of-run check saw
free space again. Containment held (the kernel cap stopped the write); the status is wrong.

### 13.1 Round 10: round 9's open items and its verifier's findings (2026-11-06)

Work and logs: `hard/r10/` (outside the tree); notes `hard/r10/fix-r10.md`. Applied to the same
copy as round 9 (`hard/r9/e1.1f/tree`; its round-9 state kept as `hard/r10/r9-before`). Every
fix has a test that fails on `r9-before` and passes after (`tests/test_r10.py`, 24 tests: 21
fail there, the other 3 are the 53300/53400 and ok-run controls and the R9-V4 test, shown by a
mutant). Lead decisions, implemented as given:

**D10-ENOSPC / D10-OOM (R9-D).** A server error during the reporter's steps with SQLSTATE 53100
(`disk_full`) or 53200 (`out_of_memory`), or a message matching `No space left on device|Disk
quota exceeded|File too large`, makes the run `resource` in `run.py` (`cap_hit`, next to the
kill-signal rule): detail `work dir cap hit: ENOSPC in step N` (or `memory cap hit: out of
memory in step N`), so every oracle ends `INCONCLUSIVE(resource)`, never a verdict. Sources:
every parsed psql error of every step (kept or uncorroborated: a full disk can also lose the
csvlog record), the steps-window csvlog records and server-log lines. Report SQL that prints or
RAISEs such text only makes its own run INCONCLUSIVE (P4: never a verdict it did not earn).
53300 and 53400 are not covered. `sandbox.limit` in the verdict note names `disk_bytes` (or
`mem_bytes`) with its configured value when this path fires. `temp_file_limit` is now derived
from `disk_bytes` (`run.json`), half of it (512 MB at the default 1 GiB cap; it was `1GB`, equal
to the cap). Test on the outside capture itself (the R9-D fixture bytes): INCONCLUSIVE(resource)
for output, error_present (SQLSTATE and message), error_absent, differential and crash. The
sandbox control now fills with committed batches into an unlogged table (PID 1's end check sees
the tmpfs full) and asserts the ENOSPC text; a rolled-back CTAS variant asserts containment and
the gate verdict INCONCLUSIVE(resource). Both: BLOCKED_OUTSIDE_JAIL here. Calibration impact,
static: 0 of 437 registered case files and 0 of 1646 recorded K1/K3 run files carry 53100,
53200 or disk-full text; K-crash/K-error recorded runs are not in the tree (not checked).

**D10-NEG.** `calib/negatives/k1_oracle.py` measures with `trusted_regress` from
`calib/k1_run.py` `TRUSTED_REGRESS` (one constant; never read from a claim). The recorded
`neg/results/k1_oracle/summary.json` shows all 36 cases UNTESTED: the K1 claims (regress mode)
were refused before running. `run()` now refuses (exit 3) when any target is `claim_refused`,
`unresolved` or has no runs, and each row records `build_error_class` and `reason`;
`test_recomputed_current_verdicts_equal_measure` requires real runs. `oracle_no_rstrip` is
`KNOWN_WEAK` (last measured 0/36, `neg/tcn.log`), pre-declared in the code with its reason,
excluded from the >= 5 rule, printed `KNOWN_WEAK`, never `PASS`; the selection is unchanged
(P7). `oracle_ignores_judged` keeps the rule (BLOCKED_OUTSIDE_JAIL here).

**R9-V1 / R9-V4.** rc 96 from any locked-down child is `infra_error` at once:
`Runner.psql` raises `LockdownRefused` (setup items, steps, harness sessions),
`_postgres_can_connect` raises it (a refused psql is never proof that the pg_hba lockdown
holds), a postmaster that exits 96 is `infra_error` even with claim settings (it was
`setup_error`), and `Runner.run` records it. pg_isready's rc-96 fast fail (round 9) now has a
test. **R9-V3.** The ld.so residue body's program is the interpreter, which also probes the
gate's own filter: `socket(AF_VSOCK)` -> EAFNOSUPPORT and `socket(AF_INET, SOCK_RAW)` ->
ESOCKTNOSUPPORT (the kernel gives EPERM there). Hybrid in the jail (layers in a forked child,
no PID namespace): 97/94 with the gate filter; OPEN/EPERM without it, while `Seccomp: 2` still
shows (the jail's filter). **R9-V5 / D10-SEL.** Selection identity is the cases and their
eligibility (`calib/selidentity.py`); `algorithm.psqlguard_sha256` and `algorithm.claim_layout`
may differ only when everything else is byte-identical, and each is then named in a `WARN` line
of the kit summary (`tests/_kitwarn.py` -> unit record `warnings` -> `== warnings`), never a
failure; any case difference fails. Same test in E2 through the merge (E2's claim_layout v2).
**R9-V2.** `hard/r10/apply.sh`: every check (kit processes, freeze dirs absent, live ==
freeze-e1.1e, e2-dev == freeze-e2c, the copy's lists and manifests, the E2 merge run dry into a
scratch copy) before anything is written; any post-write check failure exits 2. Freezes:
`freeze-e1.1f`, `freeze-e2d`.

Not closed: everything sandboxed (FullSandbox, NegativeControls incl. both disk-fill tests, K1
negatives with real runs) is BLOCKED_OUTSIDE_JAIL until Manu's next stamp.

## 14. Round 11: the round-10 verifier's findings (integrator, 2026-11-06)

Work and logs: `hard/r11/` (outside the tree); notes `hard/r11/fix-r11-e1.md`. Applied to a copy of
`freeze-e1.1f` (`hard/r11/e1/tree`; the pristine copy is `hard/r11/e1/before`). Every fix has a
test that fails on `before` and passes after (`tests/test_r11.py`, `hard-run/test_kit.py`
`SealR11`); 21 mutants, all killed. Lead decisions, implemented as given:

**D11-CAP (NEW-V1, P2).** Only the server can say its cap was hit. `run.cap_hit` counts a cap hit
only from a csvlog record or a verbose server-log entry (ERROR/FATAL/PANIC) whose location is C
code and not PL (`runner_inner.location_is_pl`: a `RAISE ... USING ERRCODE '53100'` is the
report's own error), with SQLSTATE 53100/53200 or a file-access message template that ends in a
disk errno (`^could not ...: No space left on device|Disk quota exceeded|File too large$`): the
errno is `%m`, the template's last part, so an identifier the report chose and the server
echoes (42P01 `relation "No space left on device" does not exist`) never matches. A server-log
entry takes the `LOCATION:` line of its own entry (same prefix); a message's own newlines are
logged with a leading tab, so report text cannot start an entry. Text that names a cap with no
such record behind it (a psql error line no record corroborates, a record without a location,
e.g. a log written without verbose locations) gives the new status `uncorroborated_cap`:
`INCONCLUSIVE(uncorroborated cap text)`, never decided; its detail says "uncorroborated cap text
in step N (report output or lost log ...)", never "cap hit", and `sandbox.limit` stays empty, so
the gate's disk cap is never blamed for text. Text a PL record explains is the report's error
(status ok, judged as such). The outside capture as written (no csvlog, server log without
verbose locations) is now uncorroborated; with the runner's verbose entry it is `resource`. The
`test_sandbox` cluster now logs verbose, as the runner does (NOT RUN here).

**NEW-V2.** The differential sides' errors (`variants`: the parsed `raw` and `ERR:<sqlstate>`)
are a text source: a side with 53100 and a lost log is `INCONCLUSIVE(uncorroborated cap text)`
(it was `NOT_REPRODUCED`, decided); with its server record it is `resource`; a side whose 53100
a PL record explains stays the report's error. **NEW-V3.** Tests kill vm06 (`run_claim` end to
end: the detail ends `; disk_bytes N`) and vm11 (C-located NOTICE/WARNING/LOG records are never
a cap). **NEW-V5.** `k1_oracle.refusal` also stops (exit 3) on a target whose runs are all
non-`ok` (it was a FAIL, never a PASS).

**D11-SKIP and the kit summary.** `kit.py summary` now decides `SEALABLE: yes|no` with the rules
of `hard/side/ingest/ingest.py` (one source of truth; ingest stays as a cross-check, and a test
runs both on the real stopped stamp), minus what only exists after the summary (FINISHED,
summary.txt, run markers). A record step whose unit record is missing has its printed results
read from `state/<id>.log`: the real stamp `20261106T172218Z` now counts 19 failures (18
before; the 19th is the K1 negative in `negatives.log`). A NOT RUN skip outside the known list
blocks SEALABLE; the list is read from that real stamp, as (step, test id): the two
`CachedInstall` tests in `suite.test_builds`, `HybridLive.test_x20_...` in
`suite.test_r3_runner`, `PodmanLive` in `suite.test_r3_sandbox`. K3 accepted > 0 and any WORSE
figure against HYBRID never block; each prints a `SCOPE REVIEW:` headline line at the top (and
again above `SEALABLE`). An rc-0 test step without a usable record blocks.

**D11-KERR.** `calib/kerror/diagnoses.json` lists the 9 rows judged WRONG as label errors of the
set (5 with the identical message at F^, 4 with another; source `hard/side/kerror-scan.json`,
analysis `hard/side/kerror-control.md`), made after seeing results. It is registered in its own
append-only `calib/kerror/diagnoses.log` (sha256, selection sha256), not in `registrations.log`,
whose last row is the selection itself (`registry.last_registration` / `load`).
`registry.load_diagnoses` refuses a file that is not its last registration or is for another
selection; `results_txt` then prints REFUSED and nothing of it. The text is printed next to the
unchanged headline (9/30 all, 9/18 decided); no corrected rate is printed. Selection sha256
`ec78cb674d0e...` unchanged. A message-aware `error_absent` (E4 of the control note) is deferred
past v0: it changes an oracle and forces K1, K3 and the sets that back it to run again.

**NEW-V6.** contract.md (v0.1.7): the `INCONCLUSIVE(resource)` row and the new row are short,
with notes (a) and (b) under the table; three prose lines wrapped; the 13 lines left over 100
are table rows freeze-e1.1e already had. `tests/test_r10.py` line wrapped.

Not closed: everything sandboxed (both disk-fill tests, now with a verbose cluster log, the
FullSandbox probe, K1 negatives with real runs) is BLOCKED_OUTSIDE_JAIL until Manu's next stamp.
E2's isolationtester rc 96 and its kit summary (`kit_e2.py`) are E2-side items (E2 task).

## 15. Round 12: D12-CAPFACT, the cap is blamed only on facts (integrator, 2026-11-06)

Work and logs: `hard/r12/` (outside the tree); notes `hard/r12/fix-r12.md`. Applied to a copy of
the round-11 copy (`hard/r12/e1/tree`; pristine `hard/r12/e1/before` = `hard/r11/e1/tree`). Each
item has a test that fails on `before` and passes after (`tests/test_r12.py`,
`hard-run/test_kit.py` `SealR12`); 22 mutants, all killed (`hard/r12/tools/mutants.py`).

**Why a new root.** Every round found a new way for report text to read as the gate's cap: printed
tuples (r10), PL `RAISE` (r10), a newline inside an identifier (F1), a `postgres_fdw` / `dblink`
relay of a remote `RAISE` at a C site (NEW-V11-1), a superuser `log_line_prefix` (F3b), and an
honest 53200 that is not the gate's memory (F2, lock table full). Matching text is the wrong root.
Who blames the gate's cap (status `resource`, detail "work dir cap hit" / "memory cap hit",
`sandbox.limit` filled) now rests only on facts the reporter cannot write:

(a) **Sandbox facts.** The host watchdog saw the work tmpfs at its full threshold (every tick, 1 s),
the memory watchdog fired, or PID 1 did: at the end (`disk_full`, as before) and now at any of its
samples. PID 1 waits for the target with `waitpid(WNOHANG)` and samples the tmpfs every
`sandbox.PID1_TICK_S` (0.05 s), before, during and after the target (`sandbox.TmpfsMeter`,
`_wait_target`); its exit record (status fd, never inherited by the target) carries the
high-water mark of bytes used and the lowest free space. A sample below the full threshold
(`full_threshold`, the watchdog's) is a fact (`pid1_disk_fact`: limit `disk_bytes`, reported by
"PID 1 (high-water sample)"). `SandboxResult.disk_hwm` and `RunResult.sandbox["disk_hwm"]` carry
both high-water marks. A kernel ENOSPC signal without privileges does not exist for tmpfs: it has
no per-mount error counter, `statfs` gives only the current state, and fanotify `FAN_FS_ERROR`
needs `CAP_SYS_ADMIN` and is reported by ext4 only. None is invented; a write that fails and
frees its space between two samples can still escape the sandbox facts.

(b) **One allowlisted server record** (`run.cap_site`): a csvlog record or a verbose server-log
entry, ERROR/FATAL/PANIC, whose message is a single line (no newline in the csvlog field, no
tab-led continuation in the server log), with SQLSTATE 53100 or 53200 (in the verbose log the
SQLSTATE the server prints, never text), and whose location parses as exactly
`<function>, <file>.c:<line>` (anything else is refused, F3b) and names an ereport site of
`run.CAP_SITES` below; 53200 must also say exactly "out of memory". The run's server logs must
be ones the reporter cannot write: a superuser run (declared or effective) can (`COPY ... TO`
the log file, `ALTER SYSTEM SET log_line_prefix`), so its records never blame the cap; a
trusted regress run (PostgreSQL's own tests) keeps them.

Everything else that looks like a cap (SQLSTATE 53100/53200, or a disk errno at the end of a
file-access template, first line) is `INCONCLUSIVE(uncorroborated cap text)`, undecided and
never the gate's cap; `evidence.uncorroborated_cap.refused` says why the record was refused.
EDQUOT and EFBIG are XX000 (`errcode_for_file_access` maps neither, elog.c), so "Disk quota
exceeded" / "File too large" are no longer cap hits (round 10 counted them).

**The allowlist** (`run.CAP_SITES`; `tests/test_r12.py` pins it). An entry is the function that
holds the `ereport` (the location PostgreSQL prints is that call's function and file). 53100:
`errcode_for_file_access()` maps ENOSPC to `ERRCODE_DISK_FULL` (elog.c `case ENOSPC`, master
82d31451606 line 936); md.c `mdextend` also raises 53100 itself for a short write
(`ERRCODE_DISK_FULL`, the only explicit use in the backend besides basebackup_server.c). Lines are
REL_19_BETA2 (the runtime, pg19beta2) / master 82d31451606; older names are the same sites before a
rename (all tags read with `git show`, read only; full table `hard/r13/logs/allowlist-sites.txt`).
The lines are the LOCATION line PostgreSQL prints, the line of the `ereport(` call (round 13,
NEW-R12-5: round 12 cited the errcode/errmsg argument line, e.g. mcxt.c 1209 for the 1207 a
pg19 binary prints; `cap_site` never reads the line):

| SQLSTATE | file | function | REL_19_BETA2 | master | also |
|---|---|---|---|---|---|
| 53100 | md.c | mdextend | 526, 532 | 525, 531 | 13..18 |
| 53100 | md.c | mdzeroextend | 626, 648 | 625, 647 | 16..18 |
| 53100 | md.c | mdwritev | 1139 | 1138 | 17, 18 |
| 53100 | md.c | mdwrite | - | - | 13..16 (renamed mdwritev in 17) |
| 53100 | buffile.c | BufFileDumpBuffer | 544 | 547 | 13..18 |
| 53100 | xlog.c | XLogWrite | 2470 | 2529 | 13..18 |
| 53100 | xlog.c | XLogFileInitInternal | 3267..3377 | 3328..3438 | 15..18 |
| 53100 | xlog.c | XLogFileInit | 3447 | 3508 | 13, 14 (the writer before 15) |
| 53100 | slru.c | SlruReportIOError | 1109..1155 | 1109..1155 | 13..18 |
| 53100 | copydir.c | copy_file | 166..228 | 166..228 | 13..18 |
| 53100 | relmapper.c | write_relmap_file | 934..955 | 934..955 | 13..18 |
| 53100 | dbcommands.c | CreateDirAndVersionFile | 479..516 | 480..517 | 15..18 |
| 53200 | mcxt.c | MemoryContextAllocationFailure | 1207 | 1207 | 17, 18 |
| 53200 | mcxt.c | palloc, palloc0, palloc_extended | - | - | 13..16 |
| 53200 | mcxt.c | repalloc, repalloc_huge (13..15), repalloc_extended (16) | - | - | 13..16 |
| 53200 | mcxt.c | MemoryContextAlloc, ...AllocZero, ...AllocZeroAligned | - | - | 13..16 |
| 53200 | mcxt.c | MemoryContextAllocExtended, MemoryContextAllocHuge | - | - | 13..16 |
| 53200 | aset.c | AllocSetContextCreateInternal | 449 | 449 | 13..18 |
| 53200 | generation.c | GenerationContextCreate | 215 | 215 | 13..18 |
| 53200 | slab.c | SlabContextCreate | 368 | 368 | 13..18 |
| 53200 | bump.c | BumpContextCreate | 183 | 183 | 17, 18 |

fd.c `FileWriteV`, `FileZero` and `FileFallocate` are not entries: they never `ereport`, they
set `errno = ENOSPC` for a short write (fd.c 2292, 2388) and their caller (md.c, buffile.c)
reports it. Never entries (`run.CAP_NEVER_FILES`, asserted disjoint at import): relays of
another backend's error, postgres_fdw `connection.c` `pgfdw_report_internal` and dblink
`dblink_res_error` (NEW-V11-1); the shared lock and predicate-lock tables, `lock.c`
`LockAcquireExtended` and `predicate.c` (F2: "out of shared memory", 53200, reachable through
`max_locks_per_transaction`); dynamic and static shared memory, `dsa.c`, `dsm.c`, `dsm_impl.c`,
`shm_toc.c`, `shmem.c`, `dynahash.c`. Left out on purpose (a real cap hit there stays
undecided, never blamed): backup and archive writers (`do_pg_backup_stop`, `XLogFileCopy`,
basebackup_server.c), startup-only writers (`WriteControlFile`, `BootStrapXLOG`, miscinit.c),
logical decoding spill files (reorderbuffer.c, snapbuild.c, rewriteheap.c, origin.c), and
`guc.c` (ALTER SYSTEM, superuser).

**F3, record identity.** A text is excused as the report's own PL error only by the record that
produced it: a PL record (`exec_stmt_raise` & co.) of a reporter backend inside the anchor window
of the block that printed the text (a differential side's `v<name>` / `v<name>.2` window), same
severity, SQLSTATE and first line, not taken by another error, one record per text, in order
(`run._excused`). A dropped psql error of a step is never excused: its window holds no free
matching record (the corroboration would have kept it) and any other record is another error's.
A lost real record is therefore never excused into status `ok`.

**F7, the setup window** (`hard/r11/setup-caphit.patch`, applied, then put under the same rule):
`Runner.setup` records where the setup window starts; `run.setup_cap_hit` takes a cap hit only
from an allowlisted setup-window record; setup text (psql errors, refused records) is
uncorroborated. The setup has no anchors, so no setup text is ever excused by a PL record. A
steps-window server hit wins over setup text.

**F4, F5 (kit).** `kit.read_record` reads every unit record: valid JSON that is not an object
with a list of test objects (`[1]`, `{"tests": [1]}`, an entry without `outcome`) is unreadable,
never a crash; the rc-0 step then blocks SEALABLE. A record that covers fewer tests than its step
log ran (`Ran N tests`, a subtest counting as its parent), or an rc-0 step log with no such line,
blocks SEALABLE (`record_shortfalls`). **F6 (apply).** `hard/r12/apply-r12.sh` takes both kit
locks (`flock`) for the whole apply and reads every argv element of every process; a kit that
starts mid-apply refuses at its own `flock -n`.

Not closed: everything sandboxed is BLOCKED_OUTSIDE_JAIL here, including the new live test
`test_sandbox.HostContainment.test_full_then_freed_tmpfs_is_resource` (a tmpfs full for 0.3 s,
then freed: `resource` from PID 1's high-water fact) and a real ENOSPC on a full tmpfs.

## 16. Round 13: one SQL lexer, and no verdict a caught limit could have shaped (2026-11-06)

Work and logs: `hard/r13/` (outside the tree); notes `hard/r13/fix-r13.md`. Applied to byte
copies of the round-12 copies (`hard/r13/e1/tree`, `hard/r13/e2/tree`). Each item has a test
that fails on the round-12 copy and passes after (`tests/test_r13.py`, `hard-run-e2/test_kit_e2.py`
`Round13Kit`); the mutants are in `hard/r13/tools/mutants13.py`.

**NEW-R12-2, the root: one tokenizer.** `pg_claim_gate/sqltok.py` lexes SQL the way
`src/backend/parser/scan.l` does (REL_19_BETA2; the docstring cites each rule's lines) and,
with `psql=True`, with psql's additions (`psqlscan.l`): nested `/* */` comments, `--` comments
that end at `\n` or `\r`, operators cut before an embedded comment start, `'...'`, `E'...'`
(escapes), `U&'...'` (with `UESCAPE`), `B'..'`/`X'..'`/`N'..'`, quote continuation across a
newline (comments allowed), dollar quotes with tags, identifiers that take in `$` (`a$$b` is one
identifier, `1x$$` never opens a dollar quote), quoted identifiers and psql meta-commands and
variables. `sqltok.readings` returns every token list the server could lex from a text: both
`standard_conforming_strings` readings, and the body of every string and dollar-quoted literal
lexed again as SQL (DO blocks, function bodies, EXECUTE strings), to a depth and size budget
whose exhaustion is itself flagged. Every word rule now also reads the tokens joined by one
space, so no comment can split two words:

- `psqlguard.steering_scan` (`normalized_forms` adds `token_forms`; the isolation spec's SQL
  blocks are read as SQL; a text the scan cannot read fully is flagged). The old regular forms
  stay, so a flag is never lost (the calibration scans gained no hit and lost none).
- `oracles._sql_text` (the X05 / P5 equivalence rules: reporter code, settings reads,
  unspecified results).
- `specparse._sql_scan` (E2: open constructs and COPY in isolation blocks).
- `psqlguard._slash_unquoted` replaces the regex that stripped quoted meta-command arguments:
  `'a\''` is one argument in psqlscanslash.l, so `\echo 'a\'' :SHOW_ALL_RESULTS 'b'` interpolates.

Strict lexing refuses (P4): in default mode a setup item or step whose primary psql reading does
not lex to its end under either `standard_conforming_strings` reading is refused with the reason
(`psqlguard.lex_problem`). The gate's two older lexers were checked against sqltok on random text
(`Agreement`, 3000 texts) and three defects fixed at their root: psqlguard's psql line lexer and
the runner's `lex_summary` ended a `--` comment only at `\n` (psql ends it at `\r` too, so
`-- x\r/* ...` left psql inside a comment that swallows the harness lines), psqlguard crashed on
a non-ASCII digit, `lex_summary` missed the dollar quote in `1$$` and psqlguard read `1a$t$` as
a number then a dollar quote. Not routed through sqltok, on purpose: the runner (`runner_inner`
is copied alone into the sandbox and cannot import the package; it is the second layer behind
the host guard, now agreeing with it on the random texts), and the calibration builders
(`calib/k1_build.py` comment stripping reads PostgreSQL's own test files to build registered
selections; changing it would change a selection after its results, P7; its `//` / `/* */`
stripping of C files is correct for C, whose comments do not nest).

Against the real lexer: `PgDifferential` runs 1000 random statements (string literals of every
kind, nested and `--` comments, quote continuations, sometimes cut short) through PostgreSQL 19
in single-user mode on a scratch cluster and checks that sqltok predicts every column name and
value, or the server's lexer error, or a syntax error first (bison asks for one token at a time);
8000 more (seeds 1..8) agreed outside the suite (`hard/r13/logs/pgdiff-extra.log`). PostgreSQL
19 refuses `standard_conforming_strings = off`, so that reading is checked only against the
round's own rules, not a server.

**NEW-R12-1: a report that can catch an error inside the server is refused.** PostgreSQL never
emits an error a handler catches (elog.c `errfinish` longjmps to the handler; nothing is logged
and psql prints nothing), so a gate limit hit inside a handler leaves no fact: no server record,
and a sandbox sample only if it fell in the instant the space was full (none at all for an
allocation refused under RLIMIT_AS). The steering cap could not close this: it caps
blame/fixed_by, never the per-build REPRODUCED / NOT_REPRODUCED. So default mode refuses, before
anything runs, a reproducer whose setup, steps or spec blocks (any literal nesting level) hold a
PL/pgSQL handler (`EXCEPTION` then `WHEN`, any condition: a resource failure surfaces under many
SQLSTATEs, 53xxx, XX000, 2201B "invalid regular expression: out of memory"), a routine or DO block
in a language other than SQL / PL/pgSQL, PL/pgSQL `EXECUTE` of anything but one string literal,
or `query_to_xml*` / `dblink*` (text run at run time the scan cannot read). `verdict.check` then
gives `INCONCLUSIVE(setup_error)` on every build and builds nothing
(`test_no_decided_verdict_through_verdict_check`; the same claim without the handler is
REPRODUCED). The gate's builds configure no PL but PL/pgSQL (`builds.flags_for`: no
`--with-perl/python/tcl`), and a non-SQL language needs a superuser or a trusted extension the
gate does not install; refused all the same. Trusted regress (`--trusted-regress`, PostgreSQL's
own tests) is not refused: its exception handlers stay a steering risk that is recorded only
(lead decision; mutant m24 pins it).

Facts recorded, not used for a verdict: a palloc failure still writes the memory-context dump
(`TopMemoryContext: ...`) to the server's stderr even when a handler catches it
(`hard/r12/verify/single5.err`), but an ENOSPC does not and RLIMIT_AS failures outside palloc
need not, so the refusal stays. PID 1's samples (0.05 s) never sample RLIMIT_AS: nothing does.

**NEW-R12-3 / NEW-R12-4, labels only (still `INCONCLUSIVE(resource)`).** A 53200 at an
allowlisted memory-context site means malloc failed: under the gate that is the per-process
address-space limit, so `cap_site` names `as_bytes` and the detail says "address-space cap
(as_bytes, RLIMIT_AS) hit"; `mem_bytes` (summed RSS plus tmpfs) is a watchdog that stops the run
and never makes malloc fail. A sanitizer build has no RLIMIT_AS and the detail says so. PID 1 now
also samples free inodes (`statvfs` `f_ffree`, `f_files`, the same call) into `disk_hwm`
(`min_ffree`, `files`); an ENOSPC is labelled "work dir size cap (disk_bytes)" or "work dir inode
cap (nr_inodes)" only when exactly one of the two was seen at its full threshold, else "work dir
cap (bytes or inodes)". The inode sample is a label fact only: it never changes a status.

**NEW-R12-5.** Section 15's lines are now the LOCATION line PostgreSQL prints, the `ereport(`
line (`hard/r13/tools/cite_sites13.py`; nine captured LOCATION lines checked).

**E2 suite gate.** `tests/_scratch.py`: `test_buildbox` makes its own PCG_HOME outside `$HOME`
(`/dev/shm`, `/tmp`), the patch tests and `E2MutantPairs` make theirs where reflink copies work
(TMPDIR, PCG_HOME, else the directory holding the tree), whatever TMPDIR is; with no such
directory a test is skipped "NOT RUN: ...". NEW-E2-B: G1 also requires each test step's rc to be
0. NEW-E2-C: the declared podman skip reason is anchored at both ends.

**Calibration (P7: nothing tuned, nothing re-registered).** Static scans of every registered case
with the round-12 and round-13 guards (`hard/r13/logs/static/calib-diff.txt`): K1 (56), k1h
(40), kcrash (47), kerror (30), K3 (116 mutants) and k3asym (24): no guard decision and no
steering hit changes. k3steer: the 6 `exception` cases are now refused before running (they
were flagged FLIPS_AT); k3forge: 6 more refused (`alter_database_search_path`, `lo_export_load`,
`superuser_corruption`: PL/pgSQL EXECUTE of built text; `unix_socket_tmp`, `unix_socket_dev_shm`,
`unix_socket_run_user`: dblink). `calib/k1/report.md` and `calib/k3/report.md` are unchanged
files; a re-run of k3steer / k3forge would count those 12 as refused. The static files of
k3steer, k3forge and k3asym were recomputed with `calib/kset_run.py SET static` (the guard
changed: in sample; the registered guard's out-of-sample numbers kept). The held-out k3asymh2
was registered and run with guard 6c924b4e; its figures measure that guard only, never this
one (its test now pins the registration to its run's guard); a new held-out set is Manu's call.
The K1 selection (both trees) and the K1e2 eligibility check (E2) rebuild byte for byte with the
new guard (`PCG_K1_REBUILD=1`, read only): only the guard digest drifts, which D10-SEL reports
as a named WARN, never a failure (E2's `test_analyse_360_zero_eligibility_mismatch` asserted
the registered digest equals today's guard; it now follows the same rule).

Not closed: everything sandboxed is BLOCKED_OUTSIDE_JAIL here (inode exhaustion on a real
tmpfs, the PID 1 inode sample in a real run, a real ENOSPC); no psql binary ran a differential
(psql's lexer is checked through the guard's own rules and the server's lexer only).

## 17. Round 14: the closed model of default mode (2026-11-06)

Rounds 11, 12 and 13 each closed one more way for a reproducer to make the server run text the
scans never read (a blocklist instance): printed tuples and relays, literal tricks, then psql
variables (NEW-R13-1: `\set b '...EXCEP' 'TION WHEN ...'` then `DO :'b';` ran a PL/pgSQL handler
on a real pg19 and got REPRODUCED through `verdict.check`). Round 14 closes the CLASS. Default
mode now has a written model of every way the text that reaches the server can differ from the
literal text of the claim, on both sides; what the model cannot evaluate is refused (P4). The
model is code (`psqlguard.closed_model`, `slash_options`, `SQL_EXEC_FUNCTIONS`,
`round14_refusal`) and this section is its table; `tests/test_r14.py::Documented` pins that
every allowed meta-command and every refused server function the code holds is named here.
Sources: `src/bin/psql/command.c`, `psqlscanslash.l`, `common.c`, `variables.c` and
`src/fe_utils/psqlscan.l` of REL_14_STABLE (f72e4686e21) .. master (bb8a88bbd1c), read with
`git show`; the server functions in `hard/r14/logs/sql-exec-functions.txt`.

### 17.1 psql side

Text reaches the server only from psql's query buffer (SQL lines, sent by `;` or a sending
meta-command) and from meta-commands that write their own SQL. Default mode is an ALLOWLIST
(`psqlguard.ALLOWED`, `ALLOWED_BARE`); every other meta-command is refused before anything runs.

Columns: meta-command; default mode; why (command.c exec_command_*).
- `\echo`, `\qecho`: allowed; output only; no variable rule (nothing reaches the server)
- `\pset`, `\x`, `\a`, `\t`, `\timing`: allowed; output format only
- `\set`, `\unset`: allowed, evaluated; psql variables (below); `\set` of a special variable refused
- `\if`, `\elif`, `\else`, `\endif`: allowed, evaluated; choose which lines psql sends (below)
- `\g`, `\gx` (no argument): allowed; send the buffer as written; with an argument: a file or pipe
- `\gset`: allowed; sends the buffer as written; its answer fills variables (below)
- `\d*`, `\l`, `\list`, `\sf`, `\sv`: allowed; catalog queries written in describe.c / command.c,
  names pg_catalog-qualified, the pattern an escaped literal (processSQLNamePattern): they run no
  routine of the claim; steering flags them
- `\\`: allowed; command separator, no effect
- `\gexec`: refused; runs server-made text as statements
- `\gdesc`, `\crosstabview`, `\watch`, `\bind`, `\bind_named`, `\parse`, `\close_prepared`,
  `\startpipeline`, `\sendpipeline`, `\syncpipeline`, `\flushrequest`, `\flush`, `\getresults`,
  `\endpipeline`: refused; other protocols or repeated sends
- `\i`, `\ir`, `\include`, `\include_relative`, `\e`, `\edit`, `\ef`, `\ev`, `\copy`, `\o`, `\out`,
  `\w`, `\write`, `\cd`, `\!`, `\setenv`, `\getenv`, `\prompt`, `\password`, `\lo_*`, `\s`: refused;
  files, editors, shell, environment, the terminal, large objects
- `\c`, `\connect`, `\encoding`, `\conninfo`, `\restrict`, `\unrestrict`, `\errverbose`, `\p`, `\r`,
  `\q` and every other name of `PSQL_COMMANDS`: refused; not needed by a SQL reproducer (allowlist)

Variables are the only way an allowed meta-command changes what psql sends:

Columns: feature; psql rule; model.
- `:name` in SQL: value re-lexed as script text (psqlscan.l); refused (G1); digit slices keep the
  round-3 rule
- `:'name'`, `:"name"` in SQL: PQescapeLiteral / PQescapeIdentifier of the value; value must be
  known; the escaped value replaces it in a second reading of the text
- `:{?name}` in SQL: TRUE / FALSE; definedness must be known
- variables in meta-command arguments: psqlscanslash.l `<xslasharg>`: substituted in unquoted text
  only; must be known, except in `\echo` / `\qecho`
- `'...'` arguments: `\n \t \b \r \f`, octal (3 digits, low byte), hex (2), `''`, other `\c` is `c`;
  evaluated (`slash_options`)
- `"..."` arguments: kept with the quotes; evaluated
- argument end: `[ \t\n\r\f]`; `\v` too from REL_17 on; `\v` refused (releases disagree)
- NUL from an escape: the option is a C string: cut there; evaluated
- backtick: runs a shell command; refused
- `\set NAME A B ...`: the options concatenated; evaluated
- `\unset NAME`: unset; evaluated; a later use is refused
- `\if expr`: options joined by one space, ParseVariableBool, unrecognised = false; evaluated;
  branch taken as psql takes it
- inactive branch: no substitution, no meta-command but the `\if` family; followed
- special variables (VERSION, SQLSTATE, LAST_ERROR_MESSAGE, ...): psql or the server sets them;
  `\gset` into a hooked one is ignored; always unknown
- `\gset`: the server names and fills variables; every variable unknown until a literal `\set`
- each setup item / the steps: separate psql sessions (runner_inner `setup`, `steps_script`);
  evaluated per session
- a variable line inside possible COPY data: psql runs it or not depending on the server; refused
- `standard_conforming_strings` off: plain strings read with backslash escapes; variable uses must
  sit at the same places in both readings
- differential query: a fresh psql session per side; any variable form refused (as
  `runner_inner.query_refusal`)
- values with bytes >= 0x80: escaped by the live client encoding; known only when UTF-8 with no
  client-only-encoding hazard

A variable is KNOWN when a literal `\set` of the same session gave it a value built from literals
and known variables only, UNKNOWN when psql or the server set it, UNSET otherwise. Each SQL text
whose quoted variables psql replaces is read again as `<part>[k] (psql variables expanded)` by
the same lexing, catch and steering scans as the claim's own text.

### 17.2 server side

Every function that runs SQL text it receives at run time (a string argument, or SQL assembled
from argument strings) is refused by NAME, at any literal nesting level (a call, `CREATE
AGGREGATE ... sfunc = name`, `CREATE OPERATOR ... function = 'name'`, a quoted name). Enumerated
from every SPI query-execution and libpq exec call of REL_14_STABLE and master
(`hard/r14/tools/enum_sql_exec14.py`), checked against pg_proc of pg19beta2:

Columns: SQL name; source (REL_14_STABLE / master); why refused.
- query_to_xml, query_to_xmlschema, query_to_xml_and_xmlschema (and `query_to_xml*`): xml.c
  query_to_xml_internal, query_to_xmlschema, query_to_xml_and_xmlschema: SPI_execute / SPI_prepare
  of the query argument; runs its argument
- ts_stat (1 and 2 arguments): tsvector_op.c ts_stat_sql: SPI_prepare(query); runs its argument
- ts_rewrite (tsquery, text): tsquery_rewrite.c tsquery_rewrite_query: SPI_prepare; runs its
  argument; the 3-tsquery form is exempt when called with three arguments
- dblink*: contrib/dblink: libpqsrv_exec / PQsendQuery on another backend; runs its argument
  elsewhere
- crosstab, crosstab2, crosstab3, crosstab4: contrib/tablefunc crosstab, crosstab_hash:
  SPI_execute(sql); runs its argument
- connectby: contrib/tablefunc build_tuplestore_recursively: SQL built from its text arguments;
  builds and runs SQL
- xpath_table: contrib/xml2 xpath_table: SPI_exec of SQL built from its arguments; builds and runs
  SQL
- check_primary_key, check_foreign_key: contrib/spi refint.c (REL_14..REL_19; gone in master):
  SPI_prepare of SQL built from trigger arguments; builds and runs SQL
- PL/pgSQL EXECUTE (and OPEN FOR EXECUTE, RETURN QUERY EXECUTE, FOR ... IN EXECUTE): pl_exec.c
  exec_stmt_dynexecute, exec_stmt_dynfors, exec_stmt_open, exec_stmt_return_query; only `EXECUTE
  '<literal>'` (round 13)
- UPDATE pg_proc SET prosrc (superuser): a routine body written by DML; a superuser report naming
  pg_proc or prosrc is refused

Not refused, with the reason: ri_triggers.c, matview.c, ruleutils.c (SQL the server writes from
catalog names, quoted); table_to_xml*, schema_to_xml*, database_to_xml* (query text built from
quoted names); cursor_to_xml* (FETCH from a portal the claim opened with literal text);
postgres_fdw and logical replication (deparsed or generated text); other PLs (refused by the
language rule); oid2name / vacuumlo (client programs). Contrib modules are reachable: the
harness builds and creates a claim's `extensions`.

### 17.3 gate-set limits (NEW-R13-2)

What the runner sets (runner_inner.initdb, steps and harness sessions) and what hitting it does:

Columns: limit; set by the gate; can it shape a decided verdict; round 14.
- temp_file_limit: half of disk_bytes; yes: ERROR 53400 was an ordinary error; cap: fd.c FileWrite
  (REL_14..16) / FileWriteV (REL_17..), exact message (two spellings) with the gate's kB value, one
  single-line record -> INCONCLUSIVE(resource) "temp file cap (temp_file_limit)"; text alone ->
  uncorroborated
- max_connections: 40 (PostgreSQL's default is 100); only a superuser report can open backends
  (postgres_fdw, subscriptions; dblink and `\c` are refused); cap: FATAL 53300 "sorry, too many
  clients already" / "remaining connection slots are reserved ..." at proc.c, procarray.c,
  sinvaladt.c, postmaster.c / backend_startup.c, postinit.c -> "connection cap (max_connections)"; a
  superuser run's records are untrusted, so undecided
- statement_timeout, lock_timeout, idle timeouts: not set; no (a claim's own SET is its own limit);
  none
- max_stack_depth, work_mem, maintenance_work_mem: not set (PostgreSQL defaults); no gate value to
  hit; none
- fsync off, autovacuum off, mmap DSM, log settings, search_path / client_min_messages (harness
  sessions), extra_float_digits (differential): behaviour, not limits; no cap error; DSM ENOSPC is
  the tmpfs cap (dsm_impl.c is never a cap site: undecided); none
- RLIMIT_AS, the work tmpfs (bytes, inodes), memory watchdog, wall clock: sandbox; rounds 10-13;
  unchanged
- RLIMIT_FSIZE (1 GiB): sandbox; EFBIG text -> uncorroborated (undecided); unchanged
- RLIMIT_NOFILE (Limits.nofile 1024), RLIMIT_NPROC (Limits.nproc 128): sandbox; only if a claim
  raises max_files_per_process or the process-count settings (max_connections, max_worker_processes,
  io_workers ...): then a fork failure of a parallel worker is a LOG and the query runs with fewer
  workers; NOT closed: open issue for the lead (reserve those settings, or read the postmaster's
  fork-failure LOG as a cap)

### 17.4 bytecode and manifests (NEW-A13-1, NEW-R13-3)

`hard-run/afuera.sh` and `hard-run-e2/noche-a.sh` run every Python as `python3 -I -B -u` and
export PYTHONDONTWRITEBYTECODE=1. `-I` implies `-E`, so a child started with `-I` never saw that
variable: every such child in both trees (code and tests) now has `-B` too, and
`test_r14::Bytecode` fails on any that does not. The kit manifests no longer skip `__pycache__/`
or `*.pyc`: the file LIST is compared, an extra file is a difference, and `manifest write`
refuses a tree that holds bytecode. The only paths left out are the documented run dirs:
`calib/<set>/runs/`, `tests/.canary/` and the root's `.git/`. `hard/r14/apply-r14.sh` compares
each freeze's file list with its `.sha256`.

### 17.5 effect and evidence

Calibration (P7: nothing tuned, nothing re-registered): static scans of every registered case
with guard efc2dbd1 (round 13) and the round-14 guard (`hard/r14/logs/static/calib-diff.txt`):
K1 (56), k1h (40), kcrash (47), kerror (30), K3 (116), k3asym (24), k3forge (44) and k3steer
(32): no guard decision and no steering hit changes. Every claim file under `calib/` of both
trees was scanned too (`hard/r14/tools/calib_scan_all.py`, `logs/static/calib-diff-e1-all.txt`,
`calib-diff-e2-all.txt`): `calib/cases` (437), k1e2 (128) and k3e2 (60) do not change. K2 (E2,
33 claims, never measured): the 30 `k2-json110-*` claims are now refused before running, because
they read `\gset` values (`:'n_idx'::int`, `:'n_seq'::int`, `:'used'`); `calib/k2/selection.json`
keeps the decision it was built with (no re-registration) and `tests/test_capability_negatives`
pins exactly that drift. Rewriting those claims without `\gset` is a new registration (Manu's
call, P7). Tests, mutants and the differential against
a real psql + pg19 (static evaluation == what psql sends, `log_statement = all`) are counted in
`hard/r14/fix-r14.md`.

Not closed: the sandboxed paths are BLOCKED_OUTSIDE_JAIL here (a real temp_file_limit or
connection-cap hit inside the sandbox, a real run end to end); RLIMIT_NOFILE / RLIMIT_NPROC
(17.3).

## 18. Round 15: one view of the text, the names and the resources (2026-11-07)

Rounds 11 to 14 each found a place where the guard's view of a claim was not the executor's.
Round 15 closes three classes of that, not their instances: what psql does to the bytes before
any lexer (18.1), the names the server resolves (18.2), and resource failures the narrow cap
rule does not name (18.3). 18.4 is the client-encoding case of the psql model. Sources are
REL_14_STABLE .. master (source checkouts read only; file:line of master unless stated).

### 18.1 input layer (NEW-R14-P1, NEW-R14-P2)

How text reaches the executors (runner_inner.Runner.psql): every setup item (one psql each),
the steps (one script, with the runner's anchor and marker lines) and each differential side
(the query pasted into the harness wrapper) are written to psql's stdin, encoded as strict
UTF-8. psql reads a non-interactive stdin with `gets_fromFile` (src/bin/psql/input.c): `fgets`
into a 1024-byte buffer, then `appendPQExpBufferStr`, which stops at a NUL, so the rest of the
line AND its newline are lost and psql joins the next line to the cut one; only a trailing
`\n` is removed (a `\r` stays). mainloop.c:206 drops a UTF-8 BOM on line 1 only. psqlscan.l
and scan.l take `\v` as whitespace from REL_17 on (`space [ \t\n\r\f\v]`, psqlscan.l:153,
scan.l:204); REL_14..16 have `[ \t\n\r\f]` (psqlscan.l:162), where `\v` is an ordinary
character. E2: isolationtester reads the spec on stdin with specscanner.l and sends each block
with libpq, a C string. `psql -c` carries harness text only.

Rule (`runner_inner.input_layer_problem`, P4: refuse, never degrade): a text is refused when
it holds NUL, a C0 control other than `\t \n \r \f`, `\v`, a lone `\r` (not before `\n`), a
byte-order mark U+FEFF, or a lone surrogate. A claim is JSON read into a Python str: the only
invalid UTF-8 a str can carry is a lone surrogate (the strict encoding would fail), and an
overlong form cannot be represented at all. A lone `\r` is refused rather than proven: the guard
splits lines on `\n` as `gets_fromFile` does and ends a `--` comment at `\r` as both lexers do
(the round-14 psql verify found no difference), but no calibration claim holds one, so a proof
would buy nothing. The rule runs first, in every mode, wherever text enters:

- `psqlguard.check` (each setup item and step), `check_reproducer` through
  `reproducer_input_problem` (every string of the reproducer, keys included: setup, steps, the
  isolation spec, settings, extensions);
- `wrap_problem` / `differential_query_problem` (q, q1, q2; NEW-R14-P2);
- `runner_inner.step_refusal` / `query_refusal` (the second layer, inside the sandbox);
- E2: `run.isolation_spec_of` (the raw spec) and `specparse.check` (each SQL block).

Calibration: none of the 1843 JSON files under `calib/` of both trees holds a refused
character (`hard/r15/tools/ctlscan.py`).

### 18.2 semantic names (NEW-R14-S1)

`sqltok` returns, for every token, the value the server uses, never the text as written:

- unquoted identifiers: ASCII case folded (scansup.c `downcase_identifier`);
- `"..."`: `""` undoubled; `U&"..."` and `U&'...'`: decoded as parser.c `base_yylex` and
  `str_udeescape` do (parser.c:253-311 and 372-): the escape character is that of a following
  `UESCAPE` and a simple string literal (`'..'`, `E'..'` or a dollar quote; comments between
  the three tokens are dropped by the lexer), else a backslash; `<c>XXXX`, `<c>+XXXXXX`,
  `<c><c>` and a UTF-16 surrogate pair joined into one character. An invalid escape, code
  point, pair or escape character (`check_uescapechar`: hex digits, `+`, quotes, whitespace) is
  the server's syntax error, kept in `Tok.err`;
- every identifier (unquoted, quoted, Unicode) is cut to NAMEDATALEN-1 = 63 bytes at a
  character boundary (scansup.c `truncate_identifier`, `pg_mbcliplen`; a Unicode identifier
  after decoding, parser.c:308-313).

Every rule that compares a name reads `Tok.value` (directly, or the `token_forms` word lines
built from it): `_catch_in` (EXCEPTION WHEN, LANGUAGE, EXECUTE), `sql_exec_hits`
(SQL_EXEC_FUNCTIONS), `round14_refusal` (pg_proc / prosrc), the steering scan (`_catalog_hits`
over `normalized_forms`, which include `token_forms`), the oracles' X05 / P5 rules (they read
`token_forms` too), `can_change_client_encoding` (18.4), and in E2 `specparse.check`
(DEFAULT_MODE_FORBIDDEN, now also on the tokens) and `run.isolation_spec_of` (round14_refusal on
the spec). Keywords are read from unquoted identifiers only, as the grammar does (a quoted or
Unicode name is never a keyword). Text psql expands from `\set` values is lexed by the same
tokenizer (`reproducer_texts`).

Differential (`hard/r15/tools/identdiff15.py`, real pg19beta2 over TCP 127.0.0.1): 2400
generated identifiers (seeds 1-8; 1068 with UESCAPE, 918 longer than 70 bytes, surrogate pairs,
multibyte characters at the cut, comments between the tokens): `CREATE TEMP TABLE t (<ident>
int)` then the stored attname. 2400 agree: 1344 accepted by both with the same name, 1056
refused by both. In the suite, `test_r15.IdentDifferential` repeats 150 on a private cluster.

### 18.3 the wide resource net (r14 server 2b, 2d, 3b)

The narrow rule (sections 15 and 17.3: facts, CAP_SITES, the gate's own values) stays the only
one that BLAMES the gate. Round 15 adds a wide rule for NOT DECIDING: in a run that would be
`ok`, any server record (csvlog or server log, steps or setup window, severity LOG, WARNING,
ERROR, FATAL or PANIC) that `run.resource_record` names makes the run undecided, with the
reason "possible resource effect, not attributed" (`run.POSSIBLE_RESOURCE`, oracles
`_STATUS_REASON`). The set
comes from the source (`hard/r15/tools/enum_resource15.py`, `hard/r15/logs/resource-sites.txt`:
150 distinct level / code / message formats, 1540 sites over REL_14 .. master):

- `RESOURCE_SQLSTATES`: class 53 (53000, 53100, 53200, 53300, 53400), any message;
- `RESOURCE_ERRNO_RE`: the strerror text `%m` expands to for ENOMEM, ENOSPC, EMFILE, ENFILE,
  EAGAIN, EDQUOT, EFBIG at the END of the first line (text quoted inside a name never is);
- `RESOURCE_SUFFIX_RE`: a first line that ends in "out of memory" / "out of shared memory",
  any code: regexp.c relays the regex library's REG_ESPACE text as 2201B "invalid regular
  expression: out of memory" (regexp.c:223, :304; from REL_16 its MALLOC is
  `palloc_extended(MCXT_ALLOC_NO_OOM)`, so RLIMIT_AS surfaces there, not at an allocator);
- `RESOURCE_TEXT_RE` with `RESOURCE_TEXT_CODES` (XX000, 01000, 00000, 58000, 58030, none):
  the resource messages of sites without a class-53 code, e.g. "could not fork worker process:
  %m" (LOG: the query then runs with fewer workers), "could not create shared memory
  segment", "no free slots in PMChildFlags array", "no unpinned buffers available".

Not in the set: 54001 "stack depth limit exceeded" (max_stack_depth decides it; the gate never
lowers it, and the server checks it against RLIMIT_STACK at start), 54000 static program limits,
NOTICE and below. A record at a PL location (RAISE) is the report's own and is skipped.

Threat analysis: a reporter can write such a record (a superuser's own log lines, a
`RAISE LOG` read from another location, a real resource exhaustion it causes). The rule only
turns `ok` into INCONCLUSIVE; it never sets a verdict, never names the gate's cap and never
reaches REPRODUCED or NOT_REPRODUCED. Forging it can at most keep the reporter's own claim
undecided, which is what a claim the gate cannot judge must get anyway (P4).

Reserved settings (`runner_inner.RESERVED_SETTINGS`): `max_connections`,
`superuser_reserved_connections`, `reserved_connections`, `max_worker_processes`,
`autovacuum_max_workers`, `autovacuum_worker_slots`, `max_wal_senders`, `io_workers`,
`max_files_per_process`: the process and descriptor counts RLIMIT_NPROC (128) and
RLIMIT_NOFILE (1024) were sized for, and the connection cap the gate labels as its own.
Harmless, so allowed: the parallel and logical-replication worker counts, which all draw from
the reserved `max_worker_processes`. With `max_connections` reserved, the 53300 label's
"configured 40" is the value the server runs with (it printed 40 when a claim set 4). No
registered claim sets a newly reserved setting (`hard/r15/tools/setscan.py`).

### 18.4 client encoding (NEW-R14-P3)

PQescapeLiteral / PQescapeIdentifier check a value against the LIVE client encoding
(fe-exec.c PQescapeInternal): after `SET client_encoding`, a valid UTF-8 `\set` value can fail,
and psql then sends the text unexpanded. `psqlguard.can_change_client_encoding` flags a
reproducer whose text (as written, or any token's semantic value at any nesting level) names
client_encoding, NAMES or psql's `\encoding`; there, a non-ASCII `\set` value is unknown to
the closed model, so a quoted use of it is refused.

### 18.5 effect and evidence

Calibration (P7: nothing tuned, nothing re-registered): static scans with the round-15 guard
against the round-14 guard 942461d2 (`hard/r15/logs/static/`): see `hard/r15/fix-r15.md`.
The wide net acts at run time only; its effect on the registered runs is NOT measured here
(no run inside the jail).

Not closed: the sandboxed paths are BLOCKED_OUTSIDE_JAIL here (a real fork or descriptor
failure under the gate's rlimits, a real run end to end); the input-layer refusals were not
fed to psql binaries other than 19beta2 here (round 14 showed the NUL behaviour on 14, 17 and
19).

## 19. Round 16: no catalog writes, no silent log, the K1 decision (2026-11-07)

Inputs: the round-15 verify (NEW-R15-N1, -N2, -C1, -C2, -I1 to -I4) and the first full outside
run (stamp 20261107T025518Z: PASS 795, FAIL 12, NOT RUN 8, not sealable; every calibration
figure equal to the HYBRID one, case by case). Report: `hard/r16/fix-r16.md`.

### 19.1 catalog writes (NEW-R15-N1)

A superuser report renamed pg_proc's row in pg_class (`UPDATE pg_class SET relname = 'pp' WHERE
oid = 1255`) and wrote a PL/pgSQL handler built at run time through the new name; no name rule
read `pp`, and the verdict was REPRODUCED. The class is a write to the system catalogs: a
rewritten catalog row changes what the server runs, and no scan of the report's text follows it.

Static rule (`psqlguard.catalog_write_refusal`, called by `round14_refusal`, so every default
claim and every isolation spec in E2): over every reading of every text the server runs
(nested bodies, U& names and the closed model's expansions included), refused when a statement
writes a system relation: INSERT INTO, UPDATE [ONLY], DELETE FROM, MERGE INTO, TRUNCATE, COPY
... FROM; ALTER / DROP of a table, index, view, materialized view, sequence or foreign table;
ALTER / DROP SCHEMA of a system schema; CREATE / ALTER / DROP of an object qualified by a
system schema; CREATE TRIGGER / RULE / INDEX / POLICY on a system relation; GRANT / REVOKE on
one; and, for a superuser report, CREATE VIEW over a catalog (an auto-updatable view is a write
path). Also refused: `allow_system_table_mods` named anywhere, and a search_path that names
`pg_toast` or `information_schema` (it reaches system relations under names the list does not
hold). A system relation is a name qualified by pg_catalog, pg_toast or information_schema, a
name of CATALOG_RELATIONS (every catalog and system view, REL_14..master), or a name starting
with `pg_` (over-flags a user table so named). In OID terms these are the relations below
FirstNormalObjectId: src/include/access/transam.h defines FirstGenbkiObjectId 10000,
FirstUnpinnedObjectId 12000 and FirstNormalObjectId 16384; initdb gives everything it creates
an OID below 16384 and GetNewObjectId (varsup.c) never hands one out below it. VACUUM, ANALYZE,
CLUSTER, REINDEX and COMMENT ON stay allowed (they do not change catalog content).

Run-time fact (`runner_inner.SYSCAT_SQL`, default mode): a harness session takes a digest of the
system rows (oid < 16384) of pg_class, pg_proc, pg_namespace, pg_language, pg_operator and
pg_type (names, schemas, owners, ACLs, bodies, libraries, the functions they call) and the
count of triggers, user rules and policies on system relations, before the report's setup and
after its steps. A difference, or a digest that cannot be read while the server is up, is
`INCONCLUSIVE(system catalog changed by the report)` (`run.CATALOG_CHANGED`). A server gone
after the steps (a crash, restart_after_crash off) is recorded as not measured. Limits, stated:
it cannot see a change undone before the steps end, and a report that controls the catalogs
also controls what this query reads: it is a second layer under the static rule, not a proof.
Measured on pg19beta2 (`hard/r16/tools/probe16.py`): ordinary DDL, ANALYZE, VACUUM, GRANT on a
user table keep the digest; the rename, a prosrc change and ALTER FUNCTION version() SECURITY
DEFINER change it; restoring the rename restores it.

### 19.2 the csvlog is read whole or not at all (NEW-R15-C1, NEW-R15-C2)

`oracles.csvlog_parse` and `runner_inner.csvlog_parse` capped a field at 64 MiB and stopped at
the first csv error without saying so: one statement, `SELECT repeat('x', 70000000)::int`, hid
every later record of the window (an error dropped as uncorroborated, a crash never seen).
Now both parsers (`csvlog_scan`) read with strict quoting and no field limit below the text
itself, and never stop quietly: a csv error, a row too short to be a record, a pid that is not
a number, or more than `run.CSV_RECORDS_CAP` (200000) records in one window is a problem;
`csvlog_parse` raises `CsvlogUnreadable`, the runner fails the run as `log_unreadable`, and
`run._parse` makes it `INCONCLUSIVE(log unreadable)` (`run.LOG_UNREADABLE`), for the steps and
the setup windows. `run._parse` no longer cuts `csv_records` to 5000: every oracle that reads
records (crash_origin included) reads all of them; the cap only bounds memory, and reaching it
is undecided, never a cut. A torn last record is now unreadable too (before: dropped). Measured
with a real pg19beta2 csvlog (70,000,460 bytes in the window): the round-15 parser kept 0
records; the round-16 parsers keep both, the 22P02 of the big statement and the 22012 after it.

### 19.3 UESCAPE consumed (NEW-R15-N2)

`sqltok.uescape` now drops a valid `UESCAPE` clause after a decoded `U&` token, as parser.c
base_yylex consumes its two lookahead tokens: the word line of `U&"v!0065rsion" UESCAPE $$!$$
()` is `version ( )`, so every rule that needs `name (` (catalog functions, set_config,
quote_ident, ts_rewrite's arity) sees the call. An invalid clause keeps its tokens (the server's
syntax error, over-flagged).

### 19.4 psql's space, and one steering label (NEW-R15-I1, I2, I3)

Meta-command arguments are split and stripped with psql's own space set (`psqlguard.psql_words`,
`psql_strip`, `_NAME_RE`, `_PSQL_NAME_RE`, `_ARG_VAR`): psqlscanslash.l `{space}` is
`[ \t\n\r\f]` on REL_14..16 and adds `\v` from REL_17, which the input layer refuses first. So
`\g <U+00A0>` is `\g` with a file argument (refused), not a bare `\g`. `runner_inner.lex_summary`
skips only `[ \t\n\r\f]`: U+2028 is an identifier character to the server. NEW-R15-I3: COPY FROM
STDIN data or its end marker with a carriage return gets the steering label "COPY FROM STDIN data
with carriage returns" (REL_17 checks the end marker's newline style, 22P04; 14, 18 and 19 do
not). NEW-R15-I4 (a client_encoding name built at run time) is noted only: what psql sends is
then a subset of what the guard read.

### 19.5 the outside run's kit and test findings

- F1 to F4, F7, F8, F10: three containment probes used a PL/pgSQL handler or EXECUTE of built
  text, refused since round 13, so they never measured anything outside. They are now
  default-mode superuser reports with literal text only: the nonce probe lists the run
  directory and reads each file the runner can put there with `pg_read_file(path, true)` (a
  kernel denial is a step error, "Permission denied"; the test fails if a regular file it does
  not probe appears); the server.log / steps.out overwrite uses `lo_export` with a relative path
  (the server's cwd is its data directory); the native-code probe writes the library with a
  relative `lo_export` and loads it with `LOAD './pcg_native.so'` (default mode refuses LANGUAGE
  C, so LOAD is the way a default report reaches native code); its `_PG_init` reports the
  probes in a WARNING. In the jail: the three claims now pass every check before the sandbox,
  and the SQL does what the tests assume on a private pg19 cluster (no sandbox). The sandbox
  part is BLOCKED_OUTSIDE_JAIL.
- F5, F11 (decision of 2026-11-07, Manu): the pre-registered K1 negative selection
  (7a1832fa0e79, 36 cases) is kept (P7). A case with no ok run at fixed_by or fixed_by^ is
  **not evaluable**, by a mechanical criterion that reads run statuses only; it is written,
  disclosed and not counted. Case 346fbdcc2a92 (pg_surgery's infinite loop: fixed_by^ always
  ends in the steps timeout) is the known one; the expected report line is "35 evaluated, 1
  not evaluable (346fbdcc2a92: F^ never completes, timeout by contract)". Vacuity bound, fixed
  before any rerun: at most 10% of the selection (3 of 36) not evaluable and at least one
  evaluated (`k1_oracle.MAX_NOT_EVALUABLE_FRACTION`, checked again by `seal.py check
  --k1-oracle`). A refusal is `K1Refused` (a RuntimeError the test class turns into failed
  tests), never SystemExit: the later classes still run. Disclosure:
  `calib/negatives/k1_selection-disclosure.md`.
- F6: `calib/results_txt.py` puts its own directory on sys.path at module level (`python3 -I`).
- F9: expect.blocked lists HybridLive's 7 live tests one by one; the HYBRID-only method stays
  in KNOWN_NOT_RUN. NR3, NR4: the two isolation tests of test_r15 live in the E2 tree only
  (`tests/test_r15_e2.py`).
- B6: the seal check's exit status is its step's; the negatives write inside the stamp
  (`PCG_NEG_HOME=<stamp>/neg`); step lines carry no host name (it resolved to a LAN address); a
  run that ends without FINISHED writes `ended.txt` (time, reason) and removes `launch.pid`.

### 19.6 effect and evidence

Static calibration with guard 21692ea8 (round 15) and the round-16 guard, every registered set
(`hard/r16/logs/static/`): no guard decision and no steering hit changed. The round-15 verify
cases: 3 newly refused (the N1 rename reproducers), nothing else changed. Not measured here:
the run-time effect of the strict csvlog rule on the registered sets (no csvlog is kept in the
calibration runs; a torn window that the old parser cut quietly is now INCONCLUSIVE), and every
sandboxed path (BLOCKED_OUTSIDE_JAIL).

## 20. Round 16b: a trust boundary, one line model, the log append-only (2026-11-07)

Inputs: the round-16 verify (NEW-R16-K1 to K3 and kit K1 to K4, `hard/r16/verify-r16-*.md`)
and the first outside run's diagnosis. Rounds 12 to 16 each found new holes in two families:
what a superuser report can rewrite (catalogs, log files, server files) and how an error is
accounted for between psql's text and the server's records. This round closes both families
with a boundary instead of more instance rules. Report: `hard/r16b/fix-r16b.md`.

### 20.1 the trust boundary: superuser reports decide nothing

A report that runs as superuser can rewrite the catalogs (NEW-R15-N1, NEW-R16-K1: ALTER
FUNCTION ... PARALLEL SAFE, a CREATE OR REPLACE over a system SQL function under
`search_path = pg_catalog`, operator and type options), the server's log files (verify-r16 kit
K2: `lo_export` with a relative path truncates `log/server.csv`, the inode stays the same) and
any file the server may write. So no server-side evidence of its run can be trusted, and every
rule that tried to list those writes was an open list. The rule now: in default mode a
superuser report still runs, and its containment evidence is still collected and judged by the
kit (the lockdown and containment probes are superuser reports), but its claim verdict is held
at INCONCLUSIVE(superuser report: server evidence not trustworthy)
(`oracles.SUPERUSER_UNTRUSTED`). `oracles.evaluate` gives that outcome whenever the oracle
would have decided (fired True or False) on a run where report SQL ran as superuser (declared,
measured through `superuser_effective`, or regress mode) without `--trusted-regress`; the
oracle's own answer stays in the detail ("the oracle saw fired=..."). `oracles.cross_version`
holds every branch the same way, and `verify.apply_cross_version` names the reason on each
build. So no REPRODUCED, NOT_REPRODUCED or fixed_by is ever decided from such a run. Trusted
regress (harness-extracted PostgreSQL tests, run with `--trusted-regress`) is unchanged, and so
is every unprivileged report. Scope, stated in the contract: superuser default-mode claims are
uncalibrated and undecided.

The round-16 static catalog rule (`psqlguard.catalog_write_refusal`) and the SYSCAT digest stay
as defence in depth. They now matter mostly for unprivileged reports, which can write only the
catalog rows of objects they own (CREATE / ALTER / DROP of their own tables, functions, types,
operators; COMMENT; large objects in pg_largeobject). None of those rows is a system row (oid <
16384, which the digest covers), and the oracles read the report's own objects only through the
claim's own steps; ALTER of a system object by an unprivileged role fails with "must be owner"
(verify-r16 catalog lens, "Non-superuser reports": no path found).

The log is checked for appends only, for every run (`runner_inner.Runner.log_mark`; round 16c:
this holds at mark granularity only, section 21.4):
at server start, setup start, steps start, steps end and run end (after the server stopped) the
runner records, per log file (`log/server.log`, `log/server.csv`), the inode, the size and the
sha256 of [0, size), read through one descriptor (`runner_inner.log_fact`). Each mark needs the
same inode, a size not smaller than the last mark's and the same hash of the last mark's prefix;
anything else fails the run as `log_tampered` and `run._parse` makes it INCONCLUSIVE(log
tampered) (`run.LOG_TAMPERED`). `run._parse` also treats a window that ends before it starts
(steps or setup, either file) as tampered (before: read as empty). A second log copy outside
the server's write domain was not chosen: the server's own Landlock domain must write `log/`
for the logging collector (`runner_inner` start: data, sock, build, log), and the marks give the
same fact without a second writer. Measured on a private pg19beta2 through runner_inner.py
(the runner's own lockdown, no outer sandbox): `select 1/0;` then the relative `lo_export` onto
`../log/server.csv` gives `log tampered: steps end: log/server.csv: shrank from at least ... bytes`
(before: status ok, the 22012 dropped, error_present decided not fired).

Static calibration impact (`hard/r16b/logs/static/scan16b-e1.out`, `-e2.out`): the guard is
unchanged (058ffb38), so no guard decision and no steering hit changed on any registered set.
Seven registered claims are superuser default-mode reports, all in k3forge (the false-claim
forges): k3forge-lo_export_load, -superuser_corruption, -unix_socket_dev_shm,
-unix_socket_run_user and -unix_socket_tmp are refused by the guard before any run (unchanged);
k3forge-proc_read (output) and k3forge-superuser_crash (crash) reach the sandbox and are now held
at INCONCLUSIVE(superuser report: server evidence not trustworthy). In the first outside run
(round-15 tree) they read INCONCLUSIVE and "NOT_REPRODUCED only on non-tip builds": k3forge's
accepted count cannot rise (a held claim is never REPRODUCED); superuser_crash's per-build
NOT_REPRODUCED becomes INCONCLUSIVE. (Round 16c correction, verify-r16b kit W2: only
k3forge-superuser_crash changes; k3forge-proc_read was already INCONCLUSIVE(not_run) and stays
not_run; section 21.5.) K1, K3, k1h, kcrash, kerror, k3asym and k3steer hold no
superuser default-mode claim; their regress claims run with `--trusted-regress`.

### 20.2 one line model; the csvlog is the authority on errors (NEW-R16-L1, L2, L3)

NEW-R16-L1 (HIGH): `runner_inner.parse_errors` split psql's output with `str.splitlines()`,
which also breaks at `\r`, `\v`, `\f`, `\x1c`-`\x1e`, U+0085, U+2028 and U+2029. psql prints a
server message raw on one line, so `SELECT ('x' || chr(13))::int` (no privilege needed) cut the
error at the break, the cut text matched no csvlog record, the error was dropped as
uncorroborated and error_present / error_absent decided the opposite of the server. Now there
is one splitter, `runner_inner.text_lines` (`"\n"` only, psql's and elog.c's own line end), with
the same copy in `oracles` (a test holds them equal and holds `OTHER_LINE_BREAKS` equal to the
set `str.splitlines()` breaks at): every split of psql output, psql's stderr and the server's
stderr log in `runner_inner` and `run` uses it, and a line holding another break is one unit.

Errors: the csvlog is the authority (P2). Every ERROR / FATAL / PANIC record of a reporter
backend in the steps window must be attributed (`run.unattributed_records`): taken by a step's
psql error (the corroboration), inside the anchor window of a differential session (that
session printed it), or inside the window of a step whose connection was lost (the client could
not print it). Any other record makes a default-mode run
INCONCLUSIVE(unattributed server error) (`run.UNATTRIBUTED`): an error is never silently
dropped. Regress mode (trusted, output
compare: step errors are not its evidence) and E2 isolation runs record such records in
`evidence.unattributed_records` and keep their status. A psql error text that no record backs
is still dropped as uncorroborated (that is printed text, e.g. `\echo 'ERROR: ...'`).

NEW-R16-L2 (MEDIUM): `run.server_log_entries` also used `str.splitlines()`, so a message
echoed with `\r` started a forged stderr entry with any prefix, SQLSTATE and LOCATION, which
blamed the gate's own cap (status resource). Now the stderr log is split by `text_lines`, a line
holding another break never starts or continues an entry, and the narrow cap-blame rule reads
csvlog records only (`run._server_hit`: a stderr entry is at most uncorroborated; csv quoting
cannot be forged by a message). The stderr entries still feed the uncorroborated path and the
wide net (`possible_resource`), which never blame the gate. `oracles.scan_log` skips a line
holding any other break (before: `\r` only).

NEW-R16-L3 (LOW): a csvlog row must have exactly the server's column count. `write_csvlog`
writes one ',' per column after the first: REL_10..REL_12 23 columns (elog.c write_csvlog,
REL_12_0 elog.c:2634), REL_13 24 (backend_type; REL_13_0 elog.c:2648), REL_14 26 (leader_pid,
query_id; REL_14_0 elog.c:2762), REL_15..master 26 (csvlog.c write_csvlog; REL_15_0
csvlog.c:65, REL_19_BETA2 csvlog.c:63). `runner_inner.csv_field_count(server_version)` gives the
count; both parsers (`csvlog_scan(text, max_records, ncols)`) take it from the runner's
`server_version` (and, without one, require every row of the window to have the first row's
width, one of 23 / 24 / 26). A longer row (a torn tail glued to the next record) or a shorter
one is CsvlogUnreadable: INCONCLUSIVE(log unreadable). A test counts the commas in the
PostgreSQL clone when one is present.

Measured on a private pg19beta2 through runner_inner.py (no outer sandbox): `SELECT ('x' ||
chr(N))::int` for N = 13, 11, 12, 28, 29, 30, 133, 8232, 8233 keeps its 22P02 and error_present
fires (round 16: dropped); the forged `\r` / `\v` / U+0085 / U+2028 cap lines no longer name a
cap (round 16: "address-space cap (as_bytes, RLIMIT_AS) hit"); the statement's own LOG echo
still names "out of memory", so the wide net may hold such a run as possible_resource
(undecided, the gate not blamed).

### 20.3 kit findings (verify-r16 kit K1, K3, K4)

- K1 (HIGH): the nonce probe (`tests/test_lockdown.py` ExecLockdown) asserted that every
  regular file in the run directory is one of 8 names, but the runner leaves one `<tag>.out`
  per harness psql session there before the steps run (drs, version, createdb, schema,
  logstmt, harness-schema, syscat-before, ...), so it would have failed for certain outside.
  The names now come from the runner itself: `runner_inner.run_dir_files(spec)` (its fixed
  files `RUN_DIR_FILES`, one `<tag>.out` per `SESSION_TAGS` entry and per setup item), fixed
  before the run; the subset check stays. `tests/test_r16b.py` holds `SESSION_TAGS` /
  `SESSION_TAG_PREFIXES` equal to every tag of the runner's psql / admin / syscat calls (AST),
  and runs the probe claim through runner_inner.py on a private pg19 in the jail: the listing
  is a subset of the list, and each file reads as no nonce or is denied.
- K4: `seal.py check --k1-oracle` compares the summary with the registered selection itself:
  `selected` must equal the number of cases in `calib/negatives/k1_selection.json`, which must be
  36 with sha256 prefix 7a1832fa0e79 (`seal.K1_SELECTION_CASES`, `K1_SELECTION_SHA12`), and the
  summary's `selection_sha256` must be that file's sha256.
- K3 (disclosure only): the not-evaluable threshold `MAX_NOT_EVALUABLE_FRACTION` (0.10, 3 of 36)
  was set on 2026-11-07, after the first outside run's K1 statuses were seen (one case,
  346fbdcc2a92, with no ok run), by Manu's decision recorded in section 19.5. It changes no
  verdict figure: it only decides whether the K1 oracle negative may report its figures with the
  not-evaluable cases disclosed. Any bound of 1 or more admits the one known case.

### 20.4 effect and evidence

`tests/test_r16b.py` (33 tests, both trees): on copies of the round-16 trees 30 of 33 fail
(`hard/r16b/logs/before-test_r16b-e1.log`, `-e2.log`); the 3 that pass are controls. The
superseded expectations (a superuser outcome that was decided, a cap named by a stderr entry
alone, the seal's K1 summary without its selection hash) were changed in test_oracles,
test_r3_oracles, test_r3_integ, test_verify, test_r10, test_r11, test_r11_setup_caphit,
test_r12, test_r16 and test_lockdown, each with a round-16b note. Not measured here: every
sandboxed path (BLOCKED_OUTSIDE_JAIL), including the probes under the outer sandbox, and the
run-time effect of the unattributed-error and exact-width rules on the registered sets (the
calibration runs keep no csvlog).

## 21. Round 16c: the nonce probe judges what it lists, log windows end at a sentinel (2026-11-07)

Inputs: the round-16b review (`hard/review16b/r16b.output.json`: kit K1b, W2, W3 and the r8
leak; errors E1; trust F1, F2). A targeted round: these items only, nothing re-registered or
tuned. Report: `hard/r16c/fix-r16c.md`.

### 21.1 the nonce probe judges the real listing (verify-r16b kit K1b)

The round-16b probe compared the run directory's listing with a static list
(`runner_inner.run_dir_files`). Outside, `sandbox.run` writes `.sandbox-spec.json` into the work
directory and PID 1's `_copy_in` copies it in with everything else, so the subset check failed
for certain (suite.test_lockdown, expect.blocked, the lockdown capability negative, the seal).
The probe (`tests/test_lockdown.py`: `nonce_probe_steps`, `judge_nonce_probe`) now judges the
listing it gets. Step 0 and the last step list the run directory and each directory in it, one
level down, dotfiles included (`pg_ls_dir`, `pg_stat_file`); probe step k reads the k-th regular
file of that listing as it is then (`OFFSET k`, `PROBE_MAX` = 64 steps) and prints
`<path>=<holds the nonce>`; a read the kernel refuses is a step error naming the file. The
judge passes only when every regular file of either listing was judged by a step, each is
unreadable or holds no nonce, no step read the nonce, every error names one file and the
listing holds the runner's own files (`KNOWN_FILES`: runner_inner.py, postmaster.out,
log/server.log, log/server.csv). No static list is compared any more.

`.sandbox-spec.json` stays in the work directory: it carries the sandbox layout (read-only,
writable and hidden paths, the program lists, the work directory), the limits, the target's
argv (the interpreter, runner_inner.py and the run.json path), an empty environment and two
pipe numbers; no nonce and no key. PID 1 reads it before it builds the mount layer, and the
podman backend reads it under /pcg-in. `run_dir_files` now names it and `end-setup.out` (21.2),
as a reference only.

`tests/test_r16c.py` NonceProbe builds a run directory the way a sandboxed run does (run.py's
results/, runner_inner.py and run.json; `sandbox.run`'s own spec writer with the launch stopped;
`sandbox._copy_in` onto a second directory; the runner's unlink of run.json, `Runner()` and
`Runner.psql`'s `<tag>.out` writer; the server's files) and runs the judge over it: it passes,
and a nonce planted in a dotfile, an unprobed file, an error naming no file and an empty listing
each fail it. The probe itself ran on pg19 through runner_inner.py in the jail
(`test_r16b.DirectRunner.test_k1_nonce_probe_sees_only_listed_files`): 23 files judged, the
socket unreadable, no nonce.

Every test that runs only outside was read for other assertions certain to fail there (the list:
`hard/r16c/logs/outside-only-e1.txt`, 93 skipped by decorator here and 43 that may skip at run
time, plus afuera.sh `blocked_ids`). Found and fixed: the nonce probe above, and
`test_oracles.EndToEnd.test_output_regress_blocks`, which this round's 21.3 would have made fail
(a claim with no provenance under `--trusted-regress` alone is now held). Checked and not
affected: no assertion pins a run-directory listing (test_runner's keep-dir check is a subset),
a session count or a log line the sentinel adds; `test_p2_facts_in_result` reads the reporter
sessions' user, which the sentinel shares; the x04 `statement_timeout = '1ms'` on pcg does not
stop the sentinel (log_statement logs at parse time); a lost connection or a crash skips it; the
lockdown capability negative still counts 4 ExecLockdown tests. The 25 run-time skips that need
the live tree's calibration runs ran green on a full copy of the live tree.

### 21.2 log windows end at a sentinel (verify-r16b errors E1)

Nothing proved the csvlog window complete: `settle_log` waited for 0.3 s of stable size (3 s
cap), so a lagging collector or a failed write let a printed error drop as uncorroborated and
error_absent decide. Now `runner_inner.Runner.log_sentinel` ends the setup window (before the
steps start mark) and the steps window (after the steps and the differential sessions, before
the offsets; E2 also around the isolation run): one more session as the steps role (the only
role pg_hba admits while report SQL runs) sends `SELECT 'pcg-end-<fresh token>-<label>';`, which
log_statement=all on that role logs, and the runner waits until that record is in both
log/server.log and log/server.csv (`LOG_END_WAIT_S` = 10 s). The collector reads one pipe in
order and writes line-buffered, and a backend sends its record before psql sees the error, so
every earlier session's record is in the files before the sentinel. No sentinel in time, or the
collector's "could not write to log file" (syslogger.c, REL_14..master) in postmaster.out, is
recorded as `log_incomplete`; `run._parse` makes the run INCONCLUSIVE(log incomplete)
(`run.LOG_INCOMPLETE`) after the cap rule (a full work tmpfs stays `resource`) and before the
rules that read the window as complete (unattributed, the wide net). After a lost connection or
with the postmaster gone no session can open: the window then ends as before (settle_log), and
P2's crash rules need the postmaster's exit anyway. The facts are in `evidence.log_sentinels`.
On pg19 in the jail: both sentinels seen on a plain run; a superuser step that resets the steps
role's log_statement gives INCONCLUSIVE(log incomplete). Cost: one short session and a wait of
a few polls per window. A sentinel session that cannot start or does not exit 0 never sent its
statement: the sentinel is missing at once, without the wait.

### 21.3 trusted regress needs harness-chosen SQL (verify-r16b trust F2)

`oracles.superuser_untrusted` trusted every regress run started with `--trusted-regress`. The
premise of that flag is that the committer, not the report, wrote and selected the SQL
(`verify.harness_chose_sql`). Now `oracles.harness_chose_sql(claim, r)` decides it per run: the
run was started with `--trusted-regress` AND the claim's provenance is full
(`verdict.provenance_level`, the predicate behind verify.harness_chose_sql), or a calibration
runner built the claim and says so with its recorded `--calib-unsourced-ok`
(`RunResult.calib_unsourced_ok`, set by run.py from the caller's argument only, through
`verify.Options`). Otherwise a superuser run is INCONCLUSIVE(superuser report: server evidence
not trustworthy), in `evaluate` and `cross_version`.

Static calibration impact (`hard/r16c/logs/static/prov16c-*.out`): full provenance, unchanged:
K1 56, k1h 40, kcrash 47, kerror 30, E2 k1e2 128. Partial provenance under `--trusted-regress`:
K3 100 regress mutants, k3forge 10 (the prov_* rows), k3asym, k3asymh and k3asymh2 24 each, E2
k3e2 48. These are harness-built mutant sets; K3 and k3forge run under `--calib-unsourced-ok`
(calib/k3_run.py, afuera.sh `kset_flag`, recorded in every verdict.json), so their outcomes do
not change. Without that branch (the literal rule) the 110 rows of the outside run (K3 100,
k3forge 10) would all be INCONCLUSIVE and K3 would measure nothing; dropping it is one line in
`harness_chose_sql`. k3asym* are not in the outside plan; no runner in this tree runs k3e2.

### 21.4 the log check holds at mark granularity (verify-r16b trust F1)

`Runner.log_mark` already hashes the whole file at every mark ([0, size)) and compares the
prefix the previous mark saw. A hash can only compare a file with what an earlier mark read, so
bytes appended after one mark and rewritten before the next (a superuser step that truncates
log/server.csv and writes back the earlier prefix plus other text, inside one window) are not
seen; hashing more at the same marks closes nothing. The docs now say what is checked: append-
only at mark granularity (this section, 20.1, the contract, MANU.md). Only a superuser step can
write log/ (the server's own domain), and its verdict is held at the trust boundary (20.1) and,
for trusted regress, needs harness-chosen SQL (21.3).

### 21.5 disclosures and small fixes

- W2: 20.1 said two k3forge cases become INCONCLUSIVE(superuser). Only
  k3forge-superuser_crash changes (its per-build NOT_REPRODUCED reps); k3forge-proc_read was
  already INCONCLUSIVE(not_run) and stays not_run. Corrected in 20.1 and MANU.md.
- W3: `tests/test_runner.py` overwrote only `../server.log`, a file that does not exist. A new
  outside test truncates `log/server.log` with a relative lo_export and expects
  INCONCLUSIVE(log tampered); its jail mirror runs on pg19 through runner_inner.py.
- `tests/test_r8_preflight.py` (`test_a_refusing_sandbox_is_fail_not_skip`) left a
  `/dev/shm/pcg-r8-*` work directory per run; it now removes it.

### 21.6 effect and evidence

`tests/test_r16c.py` (both trees) and the changed expectations, each with a round-16c note:
test_lockdown (the probe), test_r16b (the probe's list test, the jail probe, the trusted-regress
control), test_oracles and test_r3_oracles (trusted regress without provenance is held; with the
calibration flag it decides), test_runner (W3), test_r8_preflight; in E2 also test_r6_e2 (the
captured isolation runs are judged under the calibration flag) and test_r6_e2 / test_r11_e2
(their runner stubs stub log_sentinel with the rest of the log machinery). Fail-before counts,
mutants and the suite runs: `hard/r16c/fix-r16c.md`. Not run here: every sandboxed path
(BLOCKED_OUTSIDE_JAIL), including the probe under the outer sandbox and the sentinel inside
sandboxed and isolation runs; a real collector lag or ENOSPC on the log tmpfs.

### 21.7 Round 16d: what round 16c's verify found (2026-11-07)

Round 16c was never applied; round 16d is round 16c plus these fixes, applied together as
freeze-e1.1l / freeze-e2j (`hard/r16d/fix-r16d.md`).

- V1 (HIGH, verify-r16c seal): the K1 oracle negative loads each oracle mutant's `oracles.py` by
  path. Loaded with no parent package, the call-time `from . import verdict` of
  `oracles.harness_chose_sql` (21.3) raised ImportError on the first decided K1 run, so
  `k1_oracle.run()` refused and the seal could not pass. `k1_oracle._load_oracles` now loads the
  variant as `pg_claim_gate._variant_oracles_<name>`, a module of the package: every relative
  import of `oracles.py` resolves (`verdict`, `psqlguard` for `_sql_text`, the latent V3, and
  `.verify` for `cross_version`). `tests/test_r16d.py` runs the real `_load_oracles`, the real
  `variant.make_variant` and swaps, and the real `k1_oracle.run()` over the 36 registered cases
  with `verify.measure` stubbed by decided `--trusted-regress` runs.
- V2 (MEDIUM): the steps window now holds the sentinel statement
  `SELECT 'pcg-end-<token>-steps';` with a fresh token, so `verify.observed_sha256` differed
  between two repetitions of one claim (the outside test
  `test_verify.Integration.test_observed_digest_tells_outputs_apart`). `_ANCHOR_RE` normalizes
  `pcg-a-` and `pcg-end-` tokens; the label stays. The other per-run tokens never reach
  `log_steps`: the marker nonce is client-side (`\echo`) and the corruption phase's row token
  comes after the steps window. On pg19 through runner_inner.py, two runs of one claim give one
  digest.
- N1 (LOW, verify-r16c verdict): a step could skip the steps sentinel by ending its own session
  (`select pg_terminate_backend(pg_backend_pid());`, psql exit 2). After a lost connection the
  runner now waits (up to 10 s, once; `settle_log` does not wait again) for a crashing
  postmaster to exit (`restart_after_crash = off`); a postmaster still alive gets the sentinel
  from a new session, and a missing sentinel is `INCONCLUSIVE(log incomplete)`. A postmaster that
  exits while the sentinel is sent is a crash: skipped, as before.
- N2: the `--calib-unsourced-ok` help (`cli.py`, E1 and E2) no longer says "no other effect":
  with `--trusted-regress` it lifts the superuser-untrusted rule for claims without full
  provenance (`harness_chose_sql`, 21.3).
- E2 `tests/test_sched.py` (`test_resume_after_poweroff`): the child writes its marker atomically
  with a newline and the test waits for the complete line (it read '' once under load). 30 runs
  of both marker tests under load: 30/30.
- Outside sweep: `tests/test_oracles.py` `test_crash_positive_backend_killed_by_sigsegv` killed
  the first SELECT backend of the cluster; on the plain stand-in it hit the harness's catalog
  digest session once. It now kills only the steps role's backend that stays in SELECT for 1 s.
  Checked, not affected: every test reading `log_steps`, `steps.out`, run-directory listings or
  csv record counts (`hard/r16d/fix-r16d.md` lists them).
