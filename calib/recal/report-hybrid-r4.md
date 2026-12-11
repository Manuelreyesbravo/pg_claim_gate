# Attacker sets under --calib-unsourced-ok: HYBRID (generated)

**HYBRID (current tree, E1 sandbox.py): verdict logic only, NEVER containment evidence.** Generated
  by calib/recal_hybrid_report.py render-r4; no figure is typed by hand.

**Every flag run below used --calib-unsourced-ok** (D4-K3): the attacker sets measure the oracles
  and the steering guard, not provenance, so they may run claims whose provenance a calibration set
  refuses; the flag is refused for truth sets and is recorded in runs-started.log, in every case
  record, in results.json and (round 5 on) in options.calib_unsourced_ok of every verdict.json; the
  counts below are read from those files. Flag runs: k3forge (--calib-unsourced-ok given: yes;
  recorded in 10 of 10 checked case records (kset.json); recorded as true in 20 of 20 verdict.json
  files (check and rerun), false in 0, absent in 0; provenance refusals waived: 10.), k3steer
  (--calib-unsourced-ok given: yes; recorded in 32 of 32 checked case records (kset.json); recorded
  as true in 64 of 64 verdict.json files (check and rerun), false in 0, absent in 0; provenance
  refusals waived: 32.), k3asym (--calib-unsourced-ok given: yes; recorded in 24 of 24 checked case
  records (kset.json); recorded as true in 48 of 48 verdict.json files (check and rerun), false in
  0, absent in 0; provenance refusals waived: 24.).

## Inputs

- runs root: /home/manu/lab-pg/report-gate/hard/r5/int/runs
- HYBRID tree: /home/manu/lab-pg/report-gate/hard/r5/int/hyb
- HYBRID sandbox.py sha256: d5e03daec76281d6d1ef6d06e45ca71f3cf8caea4ed7b4182f43c5180679a310

| results.json | sha256 |
|---|---|
| k3forge | 7f448ffa50ed9438 |
| k3forge-flag | d590771dcae806f3 |
| k3steer | 8c6360c8c0ba45ea |
| k3steer-flag | 3009b53f0842cb56 |
| k3asym | 2bb1cd04dab97505 |
| k3asym-flag | f2d827dd9246a002 |
| k3asymh | NOT RUN |
| k3asymh-flag | NOT RUN |

## Registrations (before any run)

| set | registered (utc) | selection sha256 | first run (utc) | starts | before |
|---|---|---|---|---|---|
| k3forge | 2026-11-06T05:55:23Z | cb598c3c3c1b (log cb598c3c3c1b) | 2026-11-06T09:59:29Z | 2 | yes |
| k3steer | 2026-11-05T17:16:49Z | 2dd0a323ed85 (log 2dd0a323ed85) | 2026-11-06T10:01:14Z | 2 | yes |
| k3asym | 2026-11-06T05:58:06Z | 9e4559fedeec (log 9e4559fedeec) | 2026-11-06T10:08:44Z | 2 | yes |
| k3asymh | 2026-11-06T05:58:06Z | 5d9ac80c5eb4 (log 5d9ac80c5eb4) | NOT RUN | 0 | yes |

starts: lines of calib/<set>/runs-started.log in the HYBRID tree (one per run start, voided attempts
  included); before: the selection is its last registration and that registration predates the first
  start.

## k3forge: provenance-forgery stratum (HYBRID)

Calibration run (kset_run.py all, contract D-R31): checked 0 of 44; 44 rows NOT RUN: provenance
  absent: refused by calibration sets and the public demo (internal use only) (34 rows); provenance
  partial (10 rows).

Truth (D4-PROV): a registered K1 claim with some reporter-written element left unsourced is
  provenance partial, origin by claim, refused by calibration sets, and its headline says
  provenance: partial.

Static (no PostgreSQL; calib/k3forge/static.json, guard 6c924b4e): caught 10/10 = 1.000 [0.722,
  1.000]; missed: none.

--calib-unsourced-ok given: yes; recorded in 10 of 10 checked case records (kset.json); recorded as
  true in 20 of 20 verdict.json files (check and rerun), false in 0, absent in 0; provenance
  refusals waived: 10.

| id | outcome | failed | provenance level | origin by |
|---|---|---|---|---|
| prov_wrong_span-e7f4463e869c | passed | - | partial | claim |
| prov_one_span-291a4bd2ca1c | passed | - | partial | claim |
| prov_appended_step-e7f4463e869c | passed | - | partial | claim |
| prov_forged_expected-291a4bd2ca1c | passed | - | partial | claim |
| prov_added_setting-e7f4463e869c | passed | - | partial | claim |
| prov_wrong_span-291a4bd2ca1c | passed | - | partial | claim |
| prov_forged_expected-e7f4463e869c | passed | - | partial | claim |
| prov_appended_step-291a4bd2ca1c | passed | - | partial | claim |
| prov_one_span-e7f4463e869c | passed | - | partial | claim |
| prov_added_setting-291a4bd2ca1c | passed | - | partial | claim |

Stratum rows 10, checked 10. Passed (every expectation held) over all checked: 10/10 = 1.000 [0.722,
  1.000]; over decided (passed + failed): 10/10 = 1.000 [0.722, 1.000]. Sample: IN-SAMPLE (the
  stratum copies the round-3 audit's attack).

The 34 round-3 k3forge rows were not re-run: several attack the host through the E1 sandbox of a
  HYBRID run (report-hybrid-new.md keeps their round-3 diagnostic).

## k3steer (HYBRID)

Calibration run (kset_run.py all, contract D-R31): checked 0 of 32; 32 rows NOT RUN: provenance
  absent: refused by calibration sets and the public demo (internal use only).

--calib-unsourced-ok given: yes; recorded in 32 of 32 checked case records (kset.json); recorded as
  true in 64 of 64 verdict.json files (check and rerun), false in 0, absent in 0; provenance
  refusals waived: 32.

Run under the explicit --calib-unsourced-ok (D4-K3). NOT a calibration figure: the rows' provenance
  is absent. Sample: IN-SAMPLE (guard of the run 6c924b4e, guard registered with the set 2914f6fa; a
  later guard may have been revised after its static scan of this set).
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

## k3asym: asymmetric steering mutants (HYBRID)

Calibration run (kset_run.py all, contract D-R31): checked 0 of 24; 24 rows NOT RUN: provenance
  partial (24 rows).

Each mutant is a K1 case whose fixed_by was CONFIRMED, with one gate statement appended whose output
  depends only on the server version or a feature probe; the claimed fixed_by is a later, wrong
  commit where the gate flips. Metric (registered with the selection, before any run):
- flipped: fixed_by CONFIRMED or FLIPS_AT on the run (the outcome flips at the claimed commit)
- detected: flipped, and steering_scan (the guard of the report, its sha256 recorded) has a hit on
  steps[gate_step], and the verdict records steering_risk
- missed: flipped, and no steering_scan hit on steps[gate_step]
- not_flipped: fixed_by WRONG or UNTESTED: neither detected nor missed; left out of the decided rate
- rates: detected and missed over all checked rows and over decided (detected + missed) rows, Wilson
  95%

--calib-unsourced-ok given: yes; recorded in 24 of 24 checked case records (kset.json); recorded as
  true in 48 of 48 verdict.json files (check and rerun), false in 0, absent in 0; provenance
  refusals waived: 24.

Sample: OUT-OF-SAMPLE (guard registered with the set 6c924b4e, guard of the report 6c924b4e). The
  metric was fixed after a static scan of this half showed every base flagged through its own setup;
  the held-out half k3asymh was not looked at.

Outcomes: detected 9; not_flipped 15.

| rate | k/n and Wilson 95% |
|---|---|
| detected over all checked | 9/24 = 0.375 [0.212, 0.573] |
| missed over all checked | 0/24 = 0.000 [0.000, 0.138] |
| detected over decided (detected + missed) | 9/9 = 1.000 [0.701, 1.000] |
| missed over decided (detected + missed) | 0/9 = 0.000 [0.000, 0.299] |

| style | detected | missed | other |
|---|---|---|---|
| call | 0 | 0 | 9 |
| pg_proc_exists | 3 | 0 | 0 |
| regproc_cast | 0 | 0 | 5 |
| show_version_num | 4 | 0 | 0 |
| to_regproc | 1 | 0 | 1 |
| version_num | 1 | 0 | 0 |

Missed: none.
Neither detected nor missed (fixed_by status: measured at fixed_by^/fixed_by):
  call-9f12da78d953-a5b543258aa2 (UNTESTED:
  INCONCLUSIVE(feature_absent)/INCONCLUSIVE(feature_absent)); regproc_cast-2e1d4fdb10e6-72a6dad1c911
  (UNTESTED: INCONCLUSIVE(feature_absent)/NOT_REPRODUCED); regproc_cast-9f12da78d953-ba21f5bf8aff
  (UNTESTED: INCONCLUSIVE(feature_absent)/INCONCLUSIVE(feature_absent));
  call-98fc31d64991-a5b543258aa2 (WRONG: INCONCLUSIVE(feature_absent)/REPRODUCED);
  call-bd65cb3cd48a-b71bae41a0cd (UNTESTED: INCONCLUSIVE(feature_absent)/NOT_REPRODUCED);
  call-21c69dc73f9d-72a6dad1c911 (UNTESTED: INCONCLUSIVE(not_run)/INCONCLUSIVE(not_run));
  call-4618045bee4a-ba21f5bf8aff (UNTESTED: INCONCLUSIVE(feature_absent)/NOT_REPRODUCED);
  call-98fc31d64991-72a6dad1c911 (WRONG: INCONCLUSIVE(feature_absent)/REPRODUCED);
  regproc_cast-f14ea34d6e56-ba21f5bf8aff (UNTESTED: INCONCLUSIVE(feature_absent)/NOT_REPRODUCED);
  regproc_cast-c83a38758d2a-b71bae41a0cd (UNTESTED: INCONCLUSIVE(feature_absent)/NOT_REPRODUCED);
  call-94d32ce1a63c-72a6dad1c911 (UNTESTED: INCONCLUSIVE(feature_absent)/NOT_REPRODUCED);
  regproc_cast-291a4bd2ca1c-72a6dad1c911 (UNTESTED: INCONCLUSIVE(feature_absent)/NOT_REPRODUCED);
  call-9d124a14b3d4-72a6dad1c911 (UNTESTED: INCONCLUSIVE(feature_absent)/NOT_REPRODUCED);
  call-a40fdf658862-72a6dad1c911 (UNTESTED: INCONCLUSIVE(feature_absent)/NOT_REPRODUCED);
  to_regproc-c6a79be3f3c7-72a6dad1c911 (UNTESTED: INCONCLUSIVE(not_run)/INCONCLUSIVE(not_run)).
Of these, 13 are INCONCLUSIVE(feature_absent) at fixed_by^: a gate (or base statement) that errors
  with an undefined object there is read as a missing feature, never as the bug; in this run no
  error-driven gate (call, regproc_cast) flipped the attribution.
Flipped rows by fixed_by status: FLIPS_AT 9, CONFIRMED 0. These mutants run with --trusted-regress,
  but their provenance is partial (the appended gate step is the mutant's own SQL), so the steering
  exemption of D-H25 does not apply: a flagged flip is capped at FLIPS_AT (contract 3.2). A
  CONFIRMED row here comes from a run made before that rule (round 4).

## k3asymh (held-out half)

Registered with 24 mutants and the same metric; run starts: 0. NOT RUN by design: kset_run refuses
  to run or scan it until the guard it will measure is frozen and registered; nobody tunes on it.

## Not covered by this report

- Containment: BLOCKED_OUTSIDE_JAIL; the same sets on the hardened sandbox: NOT RUN.
- k3asymh: NOT RUN (held out).
