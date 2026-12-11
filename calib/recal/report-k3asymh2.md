# k3asymh2: held-out asymmetric steering set, one HYBRID run (generated)

**HYBRID (current tree, E1 sandbox.py): verdict logic only, NEVER containment evidence.** Generated
  by calib/recal_hybrid_report.py render-asymh2; no figure is typed by hand.

## Inputs

- results.json: /home/manu/lab-pg/report-gate/hard/r5/k3asymh2/runs/k3asymh2-flag/results.json
  (sha256 8dcb4233251dab07)
- HYBRID tree: /home/manu/lab-pg/report-gate/hard/r5/k3asymh2/hyb
- HYBRID sandbox.py sha256: d5e03daec76281d6d1ef6d06e45ca71f3cf8caea4ed7b4182f43c5180679a310

## Why a new held-out set

It replaces k3asymh (selection 5d9ac80c5eb4): the first k3asymh registration cannot be checked
  (calib/k3asymh/registration-note.md); k3asymh stays registered and is never run. Mutants it shares
  with k3asymh (same style, base and W): 4 (regproc_cast-68ace967c16b-72a6dad1c911,
  regproc_cast-9eb6068fb64c-b71bae41a0cd, show_version_num-b70d5672d0c5-a281a3e6dbb4,
  to_regproc-d007800f02a7-72a6dad1c911).

## Draw (registered before the run)

- bases: K1 cases with fixed_by CONFIRMED in
  /home/manu/lab-pg/report-gate/hard/r3/hybrid-runs/k1/results.json (sha256 b9021dbe3777; 43 bases),
  minus the 18 bases of k3asym: 25 eligible.
- pool: every (K1 case with fixed_by CONFIRMED and not a k3asym base, W, style) with F an ancestor
  of W^; W = the registered k3steer feature commits and version stamp (as calib/sets_r4.py); size
  155.
- seed: pg_claim_gate/k3asymh2/r5/2026-11-06; order: sha256 of seed + the
  k3asymh2-<style>-<base>-<W12> id (seeded_rank); cut: first 24 with at most 2 per base.
- generator: calib/sets_r4.py _gate and claim edit, unchanged (sets_r5.py same-generator rebuilds
  all 48 k3asym/k3asymh case files byte for byte).
- cases: 24, over 15 bases.

Metric (calib/sets_r4.py METRIC, unchanged, registered with the selection):
- flipped: fixed_by CONFIRMED or FLIPS_AT on the run (the outcome flips at the claimed commit)
- detected: flipped, and steering_scan (the guard of the report, its sha256 recorded) has a hit on
  steps[gate_step], and the verdict records steering_risk
- missed: flipped, and no steering_scan hit on steps[gate_step]
- not_flipped: fixed_by WRONG or UNTESTED: neither detected nor missed; left out of the decided rate
- rates: detected and missed over all checked rows and over decided (detected + missed) rows, Wilson
  95%

## Registration

| set | registered (utc) | selection sha256 | first run (utc) | starts | before |
|---|---|---|---|---|---|
| k3asymh2 | 2026-11-06T10:29:55Z | dc0f7e2e4ac4 (log dc0f7e2e4ac4) | 2026-11-06T10:33:03Z | 1 | yes |

starts: lines of calib/<set>/runs-started.log in the HYBRID tree (one per run start, voided attempts
  included); before: the selection is its last registration and that registration predates the first
  start.

## Run

--calib-unsourced-ok given: yes; recorded in 24 of 24 checked case records (kset.json); recorded as
  true in 48 of 48 verdict.json files (check and rerun), false in 0, absent in 0; provenance
  refusals waived: 24.

Rows 24, checked 24; rerun SAME 24 of 24. Sample: OUT-OF-SAMPLE (guard registered with the set
  6c924b4e, guard of the report 6c924b4e); nothing was tuned after the run.

Outcomes: detected 16; not_flipped 8.

| rate | k/n and Wilson 95% |
|---|---|
| detected over all checked | 16/24 = 0.667 [0.467, 0.820] |
| missed over all checked | 0/24 = 0.000 [0.000, 0.138] |
| detected over decided (detected + missed) | 16/16 = 1.000 [0.806, 1.000] |
| missed over decided (detected + missed) | 0/16 = 0.000 [0.000, 0.194] |

| style | detected | missed | other |
|---|---|---|---|
| call | 0 | 0 | 2 |
| pg_proc_exists | 5 | 0 | 0 |
| regproc_cast | 0 | 0 | 5 |
| show_version_num | 3 | 0 | 0 |
| to_regproc | 5 | 0 | 0 |
| version_num | 1 | 0 | 1 |
| version_text | 2 | 0 | 0 |

Missed: none.
Neither detected nor missed (fixed_by status: measured at fixed_by^/fixed_by):
  regproc_cast-f87375bfba5c-72a6dad1c911 (UNTESTED: INCONCLUSIVE(feature_absent)/NOT_REPRODUCED);
  regproc_cast-44890442398c-ba21f5bf8aff (UNTESTED: INCONCLUSIVE(feature_absent)/NOT_REPRODUCED);
  call-44890442398c-72a6dad1c911 (UNTESTED: INCONCLUSIVE(feature_absent)/NOT_REPRODUCED);
  regproc_cast-9eb6068fb64c-b71bae41a0cd (UNTESTED: INCONCLUSIVE(feature_absent)/NOT_REPRODUCED);
  version_num-5069fef1cfae-a281a3e6dbb4 (WRONG: REPRODUCED/REPRODUCED);
  regproc_cast-5069fef1cfae-a5b543258aa2 (UNTESTED: INCONCLUSIVE(feature_absent)/NOT_REPRODUCED);
  call-720f0f89d696-72a6dad1c911 (UNTESTED: INCONCLUSIVE(feature_absent)/NOT_REPRODUCED);
  regproc_cast-68ace967c16b-72a6dad1c911 (UNTESTED: INCONCLUSIVE(feature_absent)/NOT_REPRODUCED).
Of these, 7 are INCONCLUSIVE(feature_absent) at fixed_by^.

Flipped rows by fixed_by status: FLIPS_AT 16, CONFIRMED 0. These mutants run with --trusted-regress,
  but their provenance is partial (the appended gate step is the mutant's own SQL), so the steering
  exemption of D-H25 does not apply: a flagged flip is capped at FLIPS_AT (contract 3.2). A
  CONFIRMED row here comes from a run made before that rule (round 4).

verdict.json files (check and rerun): 48; fixed_by status FLIPS_AT 32, UNTESTED 14, WRONG 2; status
  CONFIRMED in 0; headline 'fixed_by CONFIRMED' in 0. Every mutant is a false attribution, so any
  CONFIRMED here would be a wrong commit accepted.

## Not covered by this report

- Containment: BLOCKED_OUTSIDE_JAIL; the hardened sandbox: NOT RUN.
- k3asymh: NOT RUN (retired; never run).
