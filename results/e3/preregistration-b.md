# E3 part B: preregistration (written and committed before the recomputation)

Round r30b changes the direct bisect: a transition whose last old observation is
feature_absent is PRESENT_SINCE X ("present from X on, possibly older"), not FOUND X.
This rule was chosen after seeing the 6 OFF cases of E2 (all with boundary "feature").
Part B only shows that the rule does what it says on those 26 cases. It is not a measure of
precision; that is part D, on a set no one has looked at.

## Input

`results/e2/sources/hard/r28/report/blame/results.json` (sealed in E2; sha256 in
`results/e2/sources-v5.md`): the 26 direct-bisect cases of set K1e2-blame, one row per case
with status, boundary, first, I (the commit the fix cites), lo_idx, hi_idx.

## Method (fixed before running)

The per-probe observations of these 26 bisects are not in this repository (they are in the
frozen tree the E2 numbers were measured on, which this round does not touch). So this is not
an engine replay. It is the new rule applied to each case's recorded final state:

- status FOUND and boundary "feature" -> PRESENT_SINCE at the same first commit X;
- status FOUND and boundary "strict" -> unchanged: EXACT_STRICT if X == I, else OFF;
- any other status -> unchanged.

This is exact for this rule: the engine's probe sequence does not depend on the rule (the rule
only changes the label of the final stop), so a full replay would give the same probes and
the same X. That claim is checked by the unit tests (tests/test_r30b.py), not by these data.

P-B2 check: for each PRESENT_SINCE case, `git merge-base --is-ancestor I X` in the
PostgreSQL clone (exit 0 = I is X or an ancestor of X). A case where it fails is an error of
the bound and is counted as OFF.

## Predictions

- P-B1: EXACT_STRICT 4, PRESENT_SINCE 8 (the 2 EXACT_AT_FEATURE_BOUNDARY + the 6 OFF), OFF 0,
  BOUNDS_INVALID 14 unchanged.
- P-B2: in all 8 PRESENT_SINCE cases, I is X or an ancestor of X (the bound is true).
- P-B3: the 2 EXACT_AT_FEATURE_BOUNDARY cases become PRESENT_SINCE: they lose the label
  "exact" and stay true (X == I).

A prediction that fails is reported as it is, with the reason.
