# E3 part D: preregistration (written and committed before any run)

The r30b rule (PRESENT_SINCE at a feature boundary) was chosen after reading the 6 OFF cases of
E2. Its precision is measured here, on fixes that no earlier set used or analysed.

## Selection (calib/e3_blame.py register, static: git objects only)

- Universe: `git log --since=2023-01-01 --grep=Reported-by --format=%H 993a628ed8b1 --
  src/test/regress/sql src/test/isolation/specs ':(glob)contrib/*/sql/**'`: 589 commits.
- Out: every 40-hex sha in any .json under calib/ (E1 and E2 sets and universes): 362.
- The K1 static exclusions and claim layout v3 of calib/k1_build.py, unchanged: 162 eligible,
  all expressible as claims.
- Order: sha256(full sha of F) ascending (rank).
- The E2 K1e2-blame strict citation rule (calib/e2_campaign_c.blame_set, unchanged) on the grid
  d747dc85aec5 .. 993a628ed8b1 (2023-01-01 on, first parent, 11062 commits, sha256
  94861637e57064f1...): eligible 18, no_citation 137, off_grid 7.
- The D set: the first 40 eligible in rank order. Only 18 are eligible, so n = 18. No top-up
  and no other universe: a larger set is a new registration with its own reason.

| rank | F | I (cited) | I_idx | lo = I~32 |
|---:|---|---|---:|---:|
| 1 | `dd4b3eb20346` | `17550c8a7141` | 10834 | 10802 |
| 9 | `e6cd85772647` | `b8bff07daa85` | 1889 | 1857 |
| 17 | `c5daeb1e0f5a` | `6185c9737cf4` | 2841 | 2809 |
| 18 | `cf44f3fa19b6` | `259a0a99fe3d` | 4319 | 4287 |
| 19 | `44cf2892bbfa` | `261f89a976bf` | 6926 | 6894 |
| 47 | `7fffb1143775` | `b006bcd5310e` | 6219 | 6187 |
| 55 | `c3709100be73` | `b0e96f311985` | 1448 | 1416 |
| 81 | `315c4e4e85f3` | `88327092ff06` | 8070 | 8038 |
| 89 | `e405a46c45ba` | `de3600452b61` | 3001 | 2969 |
| 90 | `cf4b7b3bf9c5` | `03734a7fed7d` | 1330 | 1298 |
| 93 | `991f8cf8abe2` | `18b585155a89` | 1879 | 1847 |
| 95 | `b52adbad4674` | `b52c4fc3c09e` | 4223 | 4191 |
| 98 | `03ec20316411` | `6185c9737cf4` | 2841 | 2809 |
| 104 | `11c87216d134` | `b6e1157e7d33` | 1265 | 1233 |
| 112 | `108d2adb9e9e` | `9e9a2b7031f6` | 3991 | 3959 |
| 154 | `ef1b740441cb` | `6498287696da` | 7544 | 7512 |
| 155 | `f66fcc5cd616` | `861f86beea1c` | 1918 | 1886 |
| 159 | `28e164e1de25` | `2b5154beab79` | 1765 | 1733 |

Files (sha256): calib/k1e3/selection.json 76d71eb11606..., blame-set.json 93624ddbfecd...,
d-set.json 82e0a22ed62c... (full hashes in calib/k1e3/registrations.log).

## Runs (outside the jail; scripts/blame-nuevo-afuera.sh)

1. Direct bisect of the 18, as E2: lo = I~32, hi = F^, cap 16, F-free bound moves 2, N = 3,
   --trusted-regress, bisect/v2. The bisect gets the claim with fixed_by and blame removed.
2. Truth audit: the same claims at I and I^ (FLIPS = R at I and NR at I^).
3. Rerun of the final pair (X^, X) of every FOUND and PRESENT_SINCE (e2_rerun.py final-pair).

## Outcomes (calib/e3_blame.outcome)

- FOUND with X == I: EXACT_STRICT. FOUND with X != I: OFF (a wrong commit named).
- PRESENT_SINCE with I == X or I an ancestor of X: PRESENT_SINCE (a true bound). Otherwise OFF.
- FLIPS_AT, AMBIGUOUS, BUDGET, STOPPED: in n, never exact. BOUNDS_INVALID, ABORTED: outside n,
  reported apart.
- Printed: EXACT_STRICT/n, PRESENT_SINCE/n, OFF/n, each with Wilson95; BOUNDS_INVALID apart;
  the truth audit per case; the rerun.

## Predictions

- P-D1: OFF = 0.
- P-D2: every case whose truth audit is FLIPS ends EXACT_STRICT.
- P-D3: every PRESENT_SINCE meets the bound (I is X or an ancestor of X).

Known weakness, stated before the run: on a first-parent grid with I inside the window, P-D3
holds almost by construction. What a PRESENT_SINCE asserts that can be wrong is "present at X",
which the bisect observed and the final-pair rerun re-measures. "May be older" is not tested.
