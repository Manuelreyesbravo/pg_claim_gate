# K1 oracle negative: disclosure for selection 7a1832fa0e79

Author: Manuel Reyes Bravo <manuelreyesbravo@gmail.com>. License: PostgreSQL License.

The selection `calib/negatives/k1_selection.json` (sha256 7a1832fa0e79..., 36 of the 56 K1
cases, created 2026-11-05 by `k1_oracle.py select`) is pre-registered and is not changed after
seeing results (P7). This file records what was learned about it afterwards and how it is read.
It does not re-register anything.

## Decision of 2026-11-07

The first full outside run (stamp 20261107T025518Z) stopped the negatives step on case
`346fbdcc2a92` ("pg_surgery: Fix infinite loop on large TID arrays"): at fixed_by^ every run
ends in the steps timeout (3 of 3, here and in the HYBRID K1 runs). The bug is the hang, so the
case can never have an ok run there; under round 11's NEW-V5 rule that refused the whole
negative.

Decision (Manu, 2026-11-07), fixed before any rerun:

- The selection stays as registered (36 cases).
- A case is **not evaluable** when fixed_by or fixed_by^ has runs and none of them ended with
  status ok. The criterion reads run statuses only, never a verdict and never a mutant's result.
- A not-evaluable case is written to its row (`not_evaluable`), listed in the summary and in
  the report line, and not counted. The report reads, for this selection: **35 evaluated, 1 not
  evaluable (346fbdcc2a92: F^ never completes, timeout by contract)** if the rerun confirms it.
- Vacuity guard: the negative refuses when no case is evaluable or when more than 10% of the
  selection (floor(0.10 x 36) = 3 cases) is not evaluable (`MAX_NOT_EVALUABLE_FRACTION` in
  `k1_oracle.py`, checked again by `calib/seal.py check --k1-oracle`).
- A claim_refused or unresolved target, or a target with no runs, still refuses the negative
  (now `K1Refused`, a failed test, never a process exit).

Case 346fbdcc2a92 was the 32nd of the 36 in run order, so in that stamp the last 4 cases never
ran. The counts above are therefore a prediction for the rerun, not a measurement.
