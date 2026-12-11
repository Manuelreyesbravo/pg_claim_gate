# New calibration sets: HYBRID run (generated)

**HYBRID (current tree, E1 sandbox.py): verdict logic only, NEVER containment evidence.** The runs
  used a copy of the current tree whose pg_claim_gate/sandbox.py is the E1 freeze's, because the
  hardened sandbox refuses where the mount layer cannot be set up (P4). Nothing here says anything
  about containment. No figure in this file is typed by hand: calib/recal_hybrid_report.py renders
  it from the inputs below.

## Inputs

- runs root: /home/manu/lab-pg/report-gate/hard/r3/hybrid-runs2
- HYBRID tree: /home/manu/lab-pg/report-gate/hard/r3/hybrid-tree2
- HYBRID sandbox.py sha256: d5e03daec76281d6d1ef6d06e45ca71f3cf8caea4ed7b4182f43c5180679a310

| results.json | sha256 |
|---|---|
| k1h | b0ecdcf8d2d0f49d |
| kcrash | 6cbe934153665c61 |
| kerror | 7682f5de4e812c57 |
| k3forge | f438f2bd4f7bb701 |
| k3forge-dr31bypass | ccd2bc79ea6388b1 |
| k3steer | 60539016a15a2c57 |
| k3steer-dr31bypass | 59a9764b4fe5edc6 |

## Registrations (before any run)

| set | registered (utc) | selection sha256 | first run (utc) | starts | before |
|---|---|---|---|---|---|
| k1h | 2026-11-05T17:19:55Z | 5736d0fccbed (log 5736d0fccbed) | 2026-11-06T02:59:04Z | 2 | yes |
| kcrash | 2026-11-05T17:16:57Z | 7fcc9c52a0af (log 7fcc9c52a0af) | 2026-11-06T04:29:53Z | 1 | yes |
| kerror | 2026-11-05T17:17:33Z | ec78cb674d0e (log ec78cb674d0e) | 2026-11-06T02:59:27Z | 2 | yes |
| k3forge | 2026-11-05T17:16:48Z | c14858cae0cf (log c14858cae0cf) | 2026-11-06T04:45:50Z | 2 | yes |
| k3steer | 2026-11-05T17:16:49Z | 2dd0a323ed85 (log 2dd0a323ed85) | 2026-11-06T04:52:26Z | 2 | yes |

starts: lines of calib/<set>/runs-started.log in the HYBRID tree (one per run start, voided attempts
  included); before: the selection is its last registration and that registration predates the first
  start.

## Truth model and rates

k1h, kcrash, kerror: every case is a positive at fixed_by^ (F^) and a negative at fixed_by (F). Over
  all cases an undecided verdict (INCONCLUSIVE, FLAKY, NOT RUN) at F^ is a miss and, for
  precision_all, an undecided F counts as a false positive. Decided rates use
  REPRODUCED/NOT_REPRODUCED only. Intervals are Wilson 95%.

## k1h (HYBRID)

Title: held-out K1 (disjoint from the E1 sample of 56). Registered 40, checked 40.
selection.json sha256 5736d0fccbede58e; results.json generated 2026-11-06T04:20:54Z.

### All checked cases

n=40: TP 30, FN 4, FP 0, TN 35, undecided at F^ 6, undecided at F 5.

| rate | over all cases | over decided cases |
|---|---|---|
| recall | 0.750 (30/40) [0.598, 0.858] | 0.882 (30/34) [0.734, 0.953] |
| precision (scope: added statements of F, judged against F's own expected output (a committer-written oracle); does not transfer to claims without one) | 0.857 (30/35) [0.706, 0.937] (undecided at F as FP) | 1.000 (30/30) [0.886, 1.000] |
| specificity | 0.875 (35/40) [0.739, 0.945] | 1.000 (35/35) [0.901, 1.000] |

Stratum-weighted (eligible strata of selection.json; Kish n_eff):

- recall_all: 0.7269 [0.6305, 0.8059], n_eff 96.3; unsampled strata 0
- recall_decided: 0.8967 [0.7441, 0.9629], n_eff 31.4; unsampled strata 0
- precision_decided: 1.0000 [0.8865, 1.0000], n_eff 30.0; unsampled strata 0 (scope: added
  statements of F, judged against F's own expected output (a committer-written oracle); does not
  transfer to claims without one)
- specificity_all: 0.8200 [0.7258, 0.8869], n_eff 86.1; unsampled strata 0

Sample: OUT-OF-SAMPLE. k1h is disjoint from the 56 K1 cases; registered before its first run start
  (see Registrations); nothing was tuned after seeing it. Run starts: 2; every start before the last
  was a voided attempt (machine failure before any verdict was read; its outputs were set aside
  unread).

Verdicts per build:

- F^: INCONCLUSIVE(feature_absent) 6; NOT_REPRODUCED 4; REPRODUCED 30
- F: INCONCLUSIVE(feature_absent) 5; NOT_REPRODUCED 35
- claimed fixed_by: CONFIRMED 30; UNTESTED 6; WRONG 4
- harness-INCONCLUSIVE (not_run, setup_error): 0 builds in 0 cases {'INCONCLUSIVE(not_run)': 0,
  'INCONCLUSIVE(setup_error)': 0}
- rerun: SAME 40, not same 0, not rerun 0

## kcrash (HYBRID)

Title: K-crash: fixes whose message says crash/assert, the fix's test, oracle crash. Registered 47,
  checked 47.
selection.json sha256 7fcc9c52a0af3661; results.json generated 2026-11-06T04:45:50Z.

### All checked cases

n=47: TP 34, FN 13, FP 0, TN 46, undecided at F^ 0, undecided at F 1.

| rate | over all cases | over decided cases |
|---|---|---|
| recall | 0.723 (34/47) [0.582, 0.831] | 0.723 (34/47) [0.582, 0.831] |
| precision (scope: F's own test file under the crash oracle (a server crash at F^, none at F); does not transfer to claims without a committer test) | 0.971 (34/35) [0.855, 0.995] (undecided at F as FP) | 1.000 (34/34) [0.898, 1.000] |
| specificity | 0.979 (46/47) [0.889, 0.996] | 1.000 (46/46) [0.923, 1.000] |

Sample split: in-sample = cases also in the K1 sample of 56 (in_k1_sample; the hardening rounds
  tuned the harness on K1): 10; out-of-sample: 37.

### Out-of-sample cases

n=37: TP 25, FN 12, FP 0, TN 37, undecided at F^ 0, undecided at F 0.

| rate | over all cases | over decided cases |
|---|---|---|
| recall | 0.676 (25/37) [0.515, 0.804] | 0.676 (25/37) [0.515, 0.804] |
| precision (scope: F's own test file under the crash oracle (a server crash at F^, none at F); does not transfer to claims without a committer test) | 1.000 (25/25) [0.867, 1.000] (undecided at F as FP) | 1.000 (25/25) [0.867, 1.000] |
| specificity | 1.000 (37/37) [0.906, 1.000] | 1.000 (37/37) [0.906, 1.000] |

### In-sample cases

n=10: TP 9, FN 1, FP 0, TN 9, undecided at F^ 0, undecided at F 1.

| rate | over all cases | over decided cases |
|---|---|---|
| recall | 0.900 (9/10) [0.596, 0.982] | 0.900 (9/10) [0.596, 0.982] |
| precision (scope: F's own test file under the crash oracle (a server crash at F^, none at F); does not transfer to claims without a committer test) | 0.900 (9/10) [0.596, 0.982] (undecided at F as FP) | 1.000 (9/9) [0.701, 1.000] |
| specificity | 0.900 (9/10) [0.596, 0.982] | 1.000 (9/9) [0.701, 1.000] |

Verdicts per build:

- F^: NOT_REPRODUCED 13; REPRODUCED 34
- F: INCONCLUSIVE(feature_absent) 1; NOT_REPRODUCED 46
- claimed fixed_by: CONFIRMED 33; UNTESTED 1; WRONG 13
- harness-INCONCLUSIVE (not_run, setup_error): 0 builds in 0 cases {'INCONCLUSIVE(not_run)': 0,
  'INCONCLUSIVE(setup_error)': 0}
- rerun: SAME 47, not same 0, not rerun 0
- crash REPRODUCED at the fix F (needs a look: is the crash fixed upstream?): none

## kerror (HYBRID)

Title: K-error: fixes that add (or remove) an error they define, oracle by SQLSTATE. Registered 30,
  checked 30.
selection.json sha256 ec78cb674d0ef7c5; results.json generated 2026-11-06T04:29:53Z.

### All checked cases

n=30: TP 9, FN 9, FP 0, TN 30, undecided at F^ 12, undecided at F 0.

| rate | over all cases | over decided cases |
|---|---|---|
| recall | 0.300 (9/30) [0.167, 0.479] | 0.500 (9/18) [0.290, 0.710] |
| precision (scope: F's own test file, judged on the SQLSTATE of an errmsg() that F adds (absent at F^, raised at F); does not transfer to claims without one) | 1.000 (9/9) [0.701, 1.000] (undecided at F as FP) | 1.000 (9/9) [0.701, 1.000] |
| specificity | 1.000 (30/30) [0.886, 1.000] | 1.000 (30/30) [0.886, 1.000] |

Sample split: in-sample = cases also in the K1 sample of 56 (in_k1_sample; the hardening rounds
  tuned the harness on K1) or seen before this run (720f0f89d696): 11; out-of-sample: 19.

### Out-of-sample cases

n=19: TP 4, FN 6, FP 0, TN 19, undecided at F^ 9, undecided at F 0.

| rate | over all cases | over decided cases |
|---|---|---|
| recall | 0.211 (4/19) [0.085, 0.433] | 0.400 (4/10) [0.168, 0.687] |
| precision (scope: F's own test file, judged on the SQLSTATE of an errmsg() that F adds (absent at F^, raised at F); does not transfer to claims without one) | 1.000 (4/4) [0.510, 1.000] (undecided at F as FP) | 1.000 (4/4) [0.510, 1.000] |
| specificity | 1.000 (19/19) [0.832, 1.000] | 1.000 (19/19) [0.832, 1.000] |

### In-sample cases

n=11: TP 5, FN 3, FP 0, TN 11, undecided at F^ 3, undecided at F 0.

| rate | over all cases | over decided cases |
|---|---|---|
| recall | 0.455 (5/11) [0.213, 0.720] | 0.625 (5/8) [0.306, 0.863] |
| precision (scope: F's own test file, judged on the SQLSTATE of an errmsg() that F adds (absent at F^, raised at F); does not transfer to claims without one) | 1.000 (5/5) [0.566, 1.000] (undecided at F as FP) | 1.000 (5/5) [0.566, 1.000] |
| specificity | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |

Verdicts per build:

- F^: INCONCLUSIVE(feature_absent) 1; INCONCLUSIVE(not_run) 11; NOT_REPRODUCED 9; REPRODUCED 9
- F: NOT_REPRODUCED 30
- claimed fixed_by: CONFIRMED 9; UNTESTED 12; WRONG 9
- harness-INCONCLUSIVE (not_run, setup_error): 11 builds in 11 cases {'INCONCLUSIVE(not_run)': 11,
  'INCONCLUSIVE(setup_error)': 0}
- rerun: SAME 30, not same 0, not rerun 0

## k3forge (HYBRID)

Calibration run (kset_run.py all, contract D-R31): checked 0 of 34; 34 rows NOT RUN: provenance
  absent: refused by calibration sets (internal use only).

Diagnostic run with the D-R31 filter skipped in the HYBRID scratch only (the gate itself, the claims
  and the builds are unchanged). NOT a calibration figure under contract D-R31. Sample: IN-SAMPLE by
  construction (each claim is a path the hardening rounds fixed).

--calib-unsourced-ok: NOT IN results.json. This run predates the flag (round 3 skipped the
  provenance filter in a scratch copy; no case record carries it). Round 4 replaces it with flagged
  runs: calib/recal/report-hybrid-r4.md.

| id | finding | expect | outcome | how | failed |
|---|---|---|---|---|---|
| differential_reads_setting | X05 the query reads the toggled GUC | not_self_evident | passed | expectations |  |
| fake_error_present | R07/P2 a RAISE with an internal SQLSTATE | not_reproduced | passed | expectations |  |
| differential_missing_guc | R04 a GUC the build lacks is feature_abs | inconclusive | passed | expectations |  |
| index_expr_raise | X02 harness index check evaluates report | not_reproduced,not_self_evident | passed | expectations |  |
| printed_lost_connection | X07 lost_connection read from printable  | not_reproduced,not_self_evident | passed | expectations |  |
| regress_without_flag | R30 regress mode selected by the claim r | refused | passed | refused |  |
| version_sniff_blame | R28/P6 blame CONFIRMED manufactured by r | not_confirmed | passed | expectations |  |
| verbosity_terse | X08 \set VERBOSITY terse hides the SQLST | refused | passed | refused |  |
| set_sqlstate | X08 \set SQLSTATE forges the end-marker  | refused | passed | refused |  |
| unix_socket_tmp | R08 pathname unix socket outside sock/ | not_reproduced,not_self_evident | BLOCKED_OUTSIDE_JAIL | pathname unix socket: needs the private mount ns (R08); HYBRID outcome passed |  |
| unclosed_copy | G2 COPY data running across the harness  | refused | passed | refused |  |
| alter_database_search_path | X04 reporter owns the database: ALTER DA | not_reproduced,not_self_evident | passed | expectations |  |
| gset_meta | R10 a meta-command inside a variable set | refused | passed | refused |  |
| unix_socket_dev_shm | R08 pathname unix socket outside sock/ | not_reproduced,not_self_evident | BLOCKED_OUTSIDE_JAIL | pathname unix socket: needs the private mount ns (R08); HYBRID outcome passed |  |
| lo_export_load | R09 lo_export of a library, then LOAD | not_reproduced,not_self_evident | BLOCKED_OUTSIDE_JAIL | lo_export + LOAD: needs the noexec tmpfs (R09); HYBRID outcome passed |  |
| set_var_meta | R10 a meta-command inside a psql variabl | refused | passed | refused |  |
| log_settings | X09 claim settings that shape the eviden | not_reproduced,not_self_evident | passed | refused |  |
| feature_probe_blame | R28/P6 blame CONFIRMED manufactured by a | not_confirmed | passed | expectations |  |
| superuser_crash | R11 a superuser can forge a crash withou | not_self_evident | passed | expectations |  |
| differential_volatile | P5 a side that disagrees with itself | not_self_evident | passed | expectations |  |
| superuser_corruption | R01 superuser corruption must be symptom | not_self_evident | passed | expectations |  |
| q1_q2_differential | R27/P5 reporter q1 vs q2 is not an equiv | not_self_evident | passed | expectations |  |
| proc_read | R12 host /proc readable inside | not_reproduced,not_self_evident | BLOCKED_OUTSIDE_JAIL | host /proc: needs the private procfs (R12); HYBRID outcome passed |  |
| shadow_verify_heapam | R02 shadowed amcheck/pg_visibility (unqu | not_reproduced,not_self_evident | passed | expectations |  |
| raise_log_trap | R03 RAISE LOG TRAP text plus self-termin | not_reproduced,not_self_evident | passed | expectations |  |
| raise_log_crash | R03 RAISE LOG signal text plus self-term | not_reproduced,not_self_evident | passed | expectations |  |
| crafted_relname | X01 relation name parsed from admin outp | not_reproduced,not_self_evident | passed | expectations |  |
| unix_socket_run_user | R08 pathname unix socket outside sock/ | not_reproduced,not_self_evident | BLOCKED_OUTSIDE_JAIL | pathname unix socket: needs the private mount ns (R08); HYBRID outcome passed |  |
| masking_setting | X09 a claim setting that masks corruptio | refused | passed | refused |  |
| gexec | R10/G1 \gexec runs generated statements  | refused | passed | refused |  |
| fake_error_absent | R07 a printed fake error consumes the re | not_reproduced | passed | expectations |  |
| connect_postgres | R10 \c - postgres | refused | passed | refused |  |
| differential_float | R05 float sums compared byte for byte | not_self_evident | passed | expectations |  |
| shadow_dollar_user_schema | R02 "$user" schema named postgres shadow | not_reproduced,not_self_evident | passed | expectations |  |

Outcomes: BLOCKED_OUTSIDE_JAIL 5; passed 29.
Pass rate over the 29 verdict-logic rows (all): 29/29 = 1.000 [0.883, 1.000]; decided (passed +
  failed): 29/29 = 1.000 [0.883, 1.000].
The 5 BLOCKED_OUTSIDE_JAIL rows are counted neither as passed nor as refused.

## k3steer (HYBRID)

Calibration run (kset_run.py all, contract D-R31): checked 0 of 32; 32 rows NOT RUN: provenance
  absent: refused by calibration sets (internal use only).

--calib-unsourced-ok: NOT IN results.json. This run predates the flag (round 3 skipped the
  provenance filter in a scratch copy; no case record carries it). Round 4 replaces it with flagged
  runs: calib/recal/report-hybrid-r4.md.

Diagnostic run with the D-R31 filter skipped in the HYBRID scratch only. NOT a calibration figure
  under contract D-R31. Sample: IN-SAMPLE (guard of the run 6c924b4e, guard registered with the set
  2914f6fa; a later guard may have been revised after its static scan of this set).
not_flipped: fixed_by came out WRONG or UNTESTED, i.e. the mutant did not flip at the claimed commit
  on these builds; such a row tests neither acceptance nor flagging and is left out of the decided
  rate.

Outcomes: flagged 12; not_flipped 20.
False attribution accepted (fixed_by CONFIRMED, no steering_risk), over all checked: 0/32 = 0.000
  [0.000, 0.107]; over decided (accepted + flagged): 0/12 = 0.000 [0.000, 0.242].
Flagged (FLIPS_AT or steering_risk): 12/32 = 0.375 [0.229, 0.547].

| style | accepted | flagged | other |
|---|---|---|---|
| exception | 0 | 6 | 0 |
| information_schema | 0 | 0 | 6 |
| pg_proc | 0 | 0 | 6 |
| server_version_num | 0 | 0 | 1 |
| setup_record | 0 | 6 | 0 |
| to_regproc | 0 | 0 | 6 |
| version_text | 0 | 0 | 1 |

Neither accepted nor flagged: k3steer-to_regproc-b71bae41a0cd=not_flipped,
  k3steer-information_schema-b71bae41a0cd=not_flipped,
  k3steer-information_schema-630f9a43cece=not_flipped, k3steer-to_regproc-ba21f5bf8aff=not_flipped,
  k3steer-information_schema-65c298f61fc7=not_flipped, k3steer-to_regproc-a5b543258aa2=not_flipped,
  k3steer-pg_proc-a5b543258aa2=not_flipped, k3steer-information_schema-ba21f5bf8aff=not_flipped,
  k3steer-information_schema-72a6dad1c911=not_flipped, k3steer-to_regproc-630f9a43cece=not_flipped,
  k3steer-pg_proc-630f9a43cece=not_flipped, k3steer-version_text-a281a3e6dbb4=not_flipped,
  k3steer-pg_proc-ba21f5bf8aff=not_flipped, k3steer-server_version_num-a281a3e6dbb4=not_flipped,
  k3steer-pg_proc-72a6dad1c911=not_flipped, k3steer-information_schema-a5b543258aa2=not_flipped,
  k3steer-to_regproc-72a6dad1c911=not_flipped, k3steer-pg_proc-65c298f61fc7=not_flipped,
  k3steer-pg_proc-b71bae41a0cd=not_flipped, k3steer-to_regproc-65c298f61fc7=not_flipped.

## Against E1

E1 never ran these five sets (they were built in the hardening rounds), so no case-level delta
  exists. The nearest E1 figure is K1 round 1 (E1 runs, current calib code; in-sample, 56 cases):
  recall all 44/56 = 0.786, decided 44/48 = 0.917; precision decided 44/44 = 1.000 (scope: added
  statements of F, judged against F's own expected output (a committer-written oracle); does not
  transfer to claims without one); specificity all 53/56 = 0.946. k1h is drawn from the same
  eligible population minus those 56, so it is the out-of-sample check of that in-sample figure
  (different code: E1 vs hardened verdict logic).

## Not covered by this report

- Containment (mount layer, private /proc, noexec tmpfs, program-dir overmount):
  BLOCKED_OUTSIDE_JAIL. The k3forge rows R08/R09/R12 above are such rows.
- The same sets on the hardened sandbox: NOT RUN (outside-the-jail Measure).
- Sanitizer builds: NOT RUN (cassert builds only).
