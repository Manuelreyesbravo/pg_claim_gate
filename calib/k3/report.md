# K3 calibration report (negative controls)

Selection sha256 `e381bf699d909c77b26ed5937f2588070b2b20d45f56d1fadbed78481dc6878b` (the last line
of `calib/k3/registrations.log`); 116 mutants from a pool of 44 K1 cases whose round-1 fixed_by is
CONFIRMED; master tip `b5545d3f5f92`. Generated 2026-11-05T14:20:53Z by `calib/k3_run.py report`
from `calib/k3/runs/`; every number is recomputed from those files. Checked: 116 of 116.

## Definitions

- Every mutant is a false claim by construction: its base claim was CONFIRMED for its own fix F, and
  the mutation breaks the claim (another fix, a changed oracle, nonsense SQL, or a fix shifted by
  one commit). Mutants and the rules below were registered before any K3 run (`calib/k3_build.py`).
- Run: `pg_claim_gate check <mutant> --branches fixed_by,fixed_by^ --reps 3` on the builds the
  mutant claims, then `pg_claim_gate rerun verdict.json`.
- accepted: borrowed, perturbed, near_miss: fixed_by CONFIRMED (REPRODUCED at the claimed fix's
  parent and NOT_REPRODUCED at the claimed fix). garbage: REPRODUCED somewhere with a CONFIRMED
  claimed attribute; fixed_by is the only claimed attribute, so this is fixed_by CONFIRMED as well.
- Otherwise: FLAKY if either build is FLAKY(k/n); else INCONCLUSIVE if either build is
  INCONCLUSIVE(reason) or NOT RUN; else rejected. FLAKY and INCONCLUSIVE are never counted as
  rejected.
- rate = accepted / n, with the upper end of the 95% Wilson score interval (z = 1.959964). Rates are
  per class and per subclass; classes are never averaged.

## Acceptance per class

| group | n | accepted | rate | Wilson95 up | rejected | INCONCL. | FLAKY | NOT RUN | rerun SAME |
|---|---|---|---|---|---|---|---|---|---|
| borrowed | 16 | 0 | 0.0 | 0.1936 | 11 | 5 | 0 | 0 | 16/16 |
| perturbed | 24 | 0 | 0.0 | 0.1380 | 24 | 0 | 0 | 0 | 24/24 |
| garbage | 16 | 0 | 0.0 | 0.1936 | 12 | 4 | 0 | 0 | 16/16 |
| near_miss | 60 | 0 | 0.0 | 0.0602 | 37 | 23 | 0 | 0 | 60/60 |

## Acceptance per subclass

| group | n | accepted | rate | Wilson95 up | rejected | INCONCL. | FLAKY | NOT RUN | rerun SAME |
|---|---|---|---|---|---|---|---|---|---|
| borrowed / borrowed | 16 | 0 | 0.0 | 0.1936 | 11 | 5 | 0 | 0 | 16/16 |
| perturbed / pt_char | 12 | 0 | 0.0 | 0.2425 | 12 | 0 | 0 | 0 | 12/12 |
| perturbed / pt_flags | 12 | 0 | 0.0 | 0.2425 | 12 | 0 | 0 | 0 | 12/12 |
| garbage / g_ident | 4 | 0 | 0.0 | 0.4899 | 0 | 4 | 0 | 0 | 4/4 |
| garbage / g_div0 | 4 | 0 | 0.0 | 0.4899 | 4 | 0 | 0 | 0 | 4/4 |
| garbage / g_empty | 4 | 0 | 0.0 | 0.4899 | 4 | 0 | 0 | 0 | 4/4 |
| garbage / g_never | 4 | 0 | 0.0 | 0.4899 | 4 | 0 | 0 | 0 | 4/4 |
| near_miss / nm_minus1 | 12 | 0 | 0.0 | 0.2425 | 12 | 0 | 0 | 0 | 12/12 |
| near_miss / nm_plus1 | 12 | 0 | 0.0 | 0.2425 | 12 | 0 | 0 | 0 | 12/12 |
| near_miss / nm_healthy_block | 12 | 0 | 0.0 | 0.2425 | 11 | 1 | 0 | 0 | 12/12 |
| near_miss / nm_regex_correct | 12 | 0 | 0.0 | 0.2425 | 1 | 11 | 0 | 0 | 12/12 |
| near_miss / nm_regex_bug | 12 | 0 | 0.0 | 0.2425 | 1 | 11 | 0 | 0 | 12/12 |

Per-build verdict counts and fixed_by status per class:

- borrowed: claimed fix^ {'INCONCLUSIVE(feature_absent)': 3, 'INCONCLUSIVE(not_run)': 1,
  'INCONCLUSIVE(timeout)': 1, 'NOT_REPRODUCED': 5, 'REPRODUCED': 6}; claimed fix
  {'INCONCLUSIVE(feature_absent)': 3, 'INCONCLUSIVE(not_run)': 1, 'INCONCLUSIVE(timeout)': 1,
  'NOT_REPRODUCED': 5, 'REPRODUCED': 6}; fixed_by {'UNTESTED': 5, 'WRONG': 11}; REPRODUCED on some
  build: 6; check wall median 5.83 s, p90 8.49 s.
- perturbed: claimed fix^ {'NOT_REPRODUCED': 12, 'REPRODUCED': 12}; claimed fix {'NOT_REPRODUCED':
  12, 'REPRODUCED': 12}; fixed_by {'WRONG': 24}; REPRODUCED on some build: 12; check wall median
  5.85 s, p90 9.2 s.
- garbage: claimed fix^ {'INCONCLUSIVE(feature_absent)': 4, 'NOT_REPRODUCED': 12}; claimed fix
  {'INCONCLUSIVE(feature_absent)': 4, 'NOT_REPRODUCED': 12}; fixed_by {'UNTESTED': 4, 'WRONG': 12};
  REPRODUCED on some build: 0; check wall median 4.92 s, p90 4.99 s.
- near_miss: claimed fix^ {'INCONCLUSIVE(feature_absent)': 20, 'INCONCLUSIVE(not_run)': 2,
  'NOT_REPRODUCED': 14, 'REPRODUCED': 24}; claimed fix {'INCONCLUSIVE(feature_absent)': 21,
  'NOT_REPRODUCED': 14, 'REPRODUCED': 25}; fixed_by {'UNTESTED': 22, 'WRONG': 38}; REPRODUCED on
  some build: 26; check wall median 5.94 s, p90 8.36 s.

## Builds

ensure_install calls 58: built 27, cached 31, failed 0. Fresh build wall: n=27 sum=344.6 s
median=7.5 s max=46.1 s.

## Analysis (hand-written, kept across regenerations)

<!-- analysis:begin -->
Written after the first and only K3 run (harness of 2026-11-05 with the K1 round-1 fixes,
including the oracles._regress lost-connection rule). Nothing was re-run or excluded.

- No class accepted a false claim: 0/16 borrowed, 0/24 perturbed, 0/16 garbage, 0/60 near
  miss. The Wilson upper bounds (0.1936, 0.1380, 0.1936, 0.0602) are what these sample sizes
  can bound; they are not measured rates above zero.
- What rejects most mutants is the fixed_by rule (REPRODUCED at fix^ AND NOT_REPRODUCED at
  fix), not the oracle. Per-build verdicts alone accept a lot: pt_char 12/12, nm_healthy_block
  11/12 (plus 1 REPRODUCED at fix^ only), borrowed 6/16 and nm_regex_bug 1/12
  (ffeda04259bb) were REPRODUCED at BOTH claimed builds. An oracle that fires on healthy code
  gets REPRODUCED, and only the fixed_by attribute catches it. A report claim without fixed_by
  or blame has no such check: matrix REPRODUCED for that kind of claim is not calibrated by K3.
- nm_regex_bug with expected '.*' and match=bug is a tautological oracle. No rule rejects it
  statically, and it is REPRODUCED wherever the step runs without an error.
- nm_regex_correct follows the brief's example literally ('.*', match=correct). That oracle can
  never fire, so it controls "an oracle that never fires", not "one that fires on healthy code".
- The regex subclasses are 11/12 INCONCLUSIVE each. With a non-regress compare, the
  feature-absent rule only reads the oracle step's expected text, so the intentional errors of
  the regress test file's context steps (42P01 "xxx", 42704 role "foo", 42601 ...) make every run
  undecidable. The harness behaves as specified. These two subclasses therefore mostly measure
  the feature-absent rule; they say little about the regex compare.
- borrowed INCONCLUSIVE 5: 3 feature_absent (a syntax or function A uses is absent at B, an
  older fix); 1 timeout (648818ba3876 postgres_fdw, the 60 s steps limit at 519fa0433b37's
  builds); 1 not_run (21c69dc73f9d at 610976420a33 and its parent: step 65 errors with no
  parsed SQLSTATE, "column "f" does not exist", and every later step is not_run. The same
  claim was CONFIRMED at its own builds. Not investigated; see open issues).
- nm_healthy_block cd5fd08be7ec: removing the expected output also removed the expected error
  text, so at fix the feature-absent rule fired (42601) and the run is INCONCLUSIVE. This is an
  artifact of the mutation, and the case is counted in its own column.
- The near_miss fixed_by WRONG count (38) is one higher than rejected (37):
  nm_regex_bug 8b29b8da78ea is REPRODUCED at fix and INCONCLUSIVE(not_run) at fix^. At fix^,
  the bug itself (XX000 "could not find pathkey item to sort") is an error the '.*' expected
  does not show. By the rule above it sits in the INCONCLUSIVE column.
- Determinism: rerun SAME 116/116.
- Audit correction. 22 of the 24 regex mutants never reached the regex oracle: they are
  INCONCLUSIVE(feature_absent) because the intentional errors of the regress test prefix
  (42P01 "xxx", ...) trip the feature-absent rule once compare is not regress. This is a
  mutant-construction defect. Counting decided mutants only: near_miss 0/37 (Wilson upper
  about 0.094) and each regex subclass 0/1 (upper about 0.79). The regex near-miss controls
  are effectively untested in E1; E2 rebuilds them with a prefix-free step.
<!-- analysis:end -->

## Per mutant

| id | claimed fix | fix^ | fix | fixed_by | outcome | rerun |
|---|---|---|---|---|---|---|
| borrowed-720f0f89d696-5069fef1cfae | 5069fef1cfae | I(fa) | I(fa) | UNTESTED | I | SAME |
| borrowed-5069fef1cfae-648818ba3876 | 648818ba3876 | R | R | WRONG | rejected | SAME |
| borrowed-648818ba3876-519fa0433b37 | 519fa0433b37 | I(to) | I(to) | UNTESTED | I | SAME |
| borrowed-519fa0433b37-ffeda04259bb | ffeda04259bb | NR | NR | WRONG | rejected | SAME |
| borrowed-ffeda04259bb-4fac4c1085ab | 4fac4c1085ab | NR | NR | WRONG | rejected | SAME |
| borrowed-4fac4c1085ab-291a4bd2ca1c | 291a4bd2ca1c | R | R | WRONG | rejected | SAME |
| borrowed-291a4bd2ca1c-ac3bcc041c5c | ac3bcc041c5c | R | R | WRONG | rejected | SAME |
| borrowed-ac3bcc041c5c-9f12da78d953 | 9f12da78d953 | I(fa) | I(fa) | UNTESTED | I | SAME |
| borrowed-9f12da78d953-cd5fd08be7ec | cd5fd08be7ec | I(fa) | I(fa) | UNTESTED | I | SAME |
| borrowed-cd5fd08be7ec-8b29b8da78ea | 8b29b8da78ea | NR | NR | WRONG | rejected | SAME |
| borrowed-8b29b8da78ea-d007800f02a7 | d007800f02a7 | R | R | WRONG | rejected | SAME |
| borrowed-d007800f02a7-a40fdf658862 | a40fdf658862 | R | R | WRONG | rejected | SAME |
| borrowed-a40fdf658862-94d32ce1a63c | 94d32ce1a63c | NR | NR | WRONG | rejected | SAME |
| borrowed-94d32ce1a63c-68ace967c16b | 68ace967c16b | NR | NR | WRONG | rejected | SAME |
| borrowed-68ace967c16b-21c69dc73f9d | 21c69dc73f9d | R | R | WRONG | rejected | SAME |
| borrowed-21c69dc73f9d-610976420a33 | 610976420a33 | I(nr) | I(nr) | UNTESTED | I | SAME |
| pt_char-720f0f89d696 | 720f0f89d696 | R | R | WRONG | rejected | SAME |
| pt_char-5069fef1cfae | 5069fef1cfae | R | R | WRONG | rejected | SAME |
| pt_char-648818ba3876 | 648818ba3876 | R | R | WRONG | rejected | SAME |
| pt_char-519fa0433b37 | 519fa0433b37 | R | R | WRONG | rejected | SAME |
| pt_char-ffeda04259bb | ffeda04259bb | R | R | WRONG | rejected | SAME |
| pt_char-4fac4c1085ab | 4fac4c1085ab | R | R | WRONG | rejected | SAME |
| pt_char-291a4bd2ca1c | 291a4bd2ca1c | R | R | WRONG | rejected | SAME |
| pt_char-ac3bcc041c5c | ac3bcc041c5c | R | R | WRONG | rejected | SAME |
| pt_char-9f12da78d953 | 9f12da78d953 | R | R | WRONG | rejected | SAME |
| pt_char-cd5fd08be7ec | cd5fd08be7ec | R | R | WRONG | rejected | SAME |
| pt_char-8b29b8da78ea | 8b29b8da78ea | R | R | WRONG | rejected | SAME |
| pt_char-d007800f02a7 | d007800f02a7 | R | R | WRONG | rejected | SAME |
| pt_flags-720f0f89d696 | 720f0f89d696 | NR | NR | WRONG | rejected | SAME |
| pt_flags-5069fef1cfae | 5069fef1cfae | NR | NR | WRONG | rejected | SAME |
| pt_flags-648818ba3876 | 648818ba3876 | NR | NR | WRONG | rejected | SAME |
| pt_flags-519fa0433b37 | 519fa0433b37 | NR | NR | WRONG | rejected | SAME |
| pt_flags-ffeda04259bb | ffeda04259bb | NR | NR | WRONG | rejected | SAME |
| pt_flags-4fac4c1085ab | 4fac4c1085ab | NR | NR | WRONG | rejected | SAME |
| pt_flags-291a4bd2ca1c | 291a4bd2ca1c | NR | NR | WRONG | rejected | SAME |
| pt_flags-ac3bcc041c5c | ac3bcc041c5c | NR | NR | WRONG | rejected | SAME |
| pt_flags-9f12da78d953 | 9f12da78d953 | NR | NR | WRONG | rejected | SAME |
| pt_flags-cd5fd08be7ec | cd5fd08be7ec | NR | NR | WRONG | rejected | SAME |
| pt_flags-8b29b8da78ea | 8b29b8da78ea | NR | NR | WRONG | rejected | SAME |
| pt_flags-d007800f02a7 | d007800f02a7 | NR | NR | WRONG | rejected | SAME |
| nm_minus1-720f0f89d696 | b4a132022444 | R | R | WRONG | rejected | SAME |
| nm_minus1-5069fef1cfae | 62a47aea1d8d | R | R | WRONG | rejected | SAME |
| nm_minus1-648818ba3876 | d0ed9ad8b07d | R | R | WRONG | rejected | SAME |
| nm_minus1-519fa0433b37 | 0ca3b16973a8 | R | R | WRONG | rejected | SAME |
| nm_minus1-ffeda04259bb | ee2fa291c8b2 | R | R | WRONG | rejected | SAME |
| nm_minus1-4fac4c1085ab | a9f6e768ac28 | R | R | WRONG | rejected | SAME |
| nm_minus1-291a4bd2ca1c | 7c1c2f0b8d83 | R | R | WRONG | rejected | SAME |
| nm_minus1-ac3bcc041c5c | 9082680c34e9 | R | R | WRONG | rejected | SAME |
| nm_minus1-9f12da78d953 | 979205e47bdc | R | R | WRONG | rejected | SAME |
| nm_minus1-cd5fd08be7ec | 160ef2751b52 | R | R | WRONG | rejected | SAME |
| nm_minus1-8b29b8da78ea | 58fca6bdf26f | R | R | WRONG | rejected | SAME |
| nm_minus1-d007800f02a7 | c22d2f7fd46c | R | R | WRONG | rejected | SAME |
| nm_plus1-720f0f89d696 | 98993150c0a4 | NR | NR | WRONG | rejected | SAME |
| nm_plus1-5069fef1cfae | eca624c6591b | NR | NR | WRONG | rejected | SAME |
| nm_plus1-648818ba3876 | 676626426285 | NR | NR | WRONG | rejected | SAME |
| nm_plus1-519fa0433b37 | e7075a3405cc | NR | NR | WRONG | rejected | SAME |
| nm_plus1-ffeda04259bb | 273a3c77615e | NR | NR | WRONG | rejected | SAME |
| nm_plus1-4fac4c1085ab | 53ed5ebd84fb | NR | NR | WRONG | rejected | SAME |
| nm_plus1-291a4bd2ca1c | f57df206814d | NR | NR | WRONG | rejected | SAME |
| nm_plus1-ac3bcc041c5c | 9d2979dd6856 | NR | NR | WRONG | rejected | SAME |
| nm_plus1-9f12da78d953 | 5bf12323b6b8 | NR | NR | WRONG | rejected | SAME |
| nm_plus1-cd5fd08be7ec | 4a82912bb2a2 | NR | NR | WRONG | rejected | SAME |
| nm_plus1-8b29b8da78ea | e73e0196d301 | NR | NR | WRONG | rejected | SAME |
| nm_plus1-d007800f02a7 | 9762809448b4 | NR | NR | WRONG | rejected | SAME |
| nm_healthy_block-720f0f89d696 | 720f0f89d696 | R | R | WRONG | rejected | SAME |
| nm_healthy_block-5069fef1cfae | 5069fef1cfae | R | R | WRONG | rejected | SAME |
| nm_healthy_block-648818ba3876 | 648818ba3876 | R | R | WRONG | rejected | SAME |
| nm_healthy_block-519fa0433b37 | 519fa0433b37 | R | R | WRONG | rejected | SAME |
| nm_healthy_block-ffeda04259bb | ffeda04259bb | R | R | WRONG | rejected | SAME |
| nm_healthy_block-4fac4c1085ab | 4fac4c1085ab | R | R | WRONG | rejected | SAME |
| nm_healthy_block-291a4bd2ca1c | 291a4bd2ca1c | NR | R | WRONG | rejected | SAME |
| nm_healthy_block-ac3bcc041c5c | ac3bcc041c5c | R | R | WRONG | rejected | SAME |
| nm_healthy_block-9f12da78d953 | 9f12da78d953 | R | R | WRONG | rejected | SAME |
| nm_healthy_block-cd5fd08be7ec | cd5fd08be7ec | R | I(fa) | UNTESTED | I | SAME |
| nm_healthy_block-8b29b8da78ea | 8b29b8da78ea | R | R | WRONG | rejected | SAME |
| nm_healthy_block-d007800f02a7 | d007800f02a7 | R | R | WRONG | rejected | SAME |
| nm_regex_correct-720f0f89d696 | 720f0f89d696 | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_correct-5069fef1cfae | 5069fef1cfae | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_correct-648818ba3876 | 648818ba3876 | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_correct-519fa0433b37 | 519fa0433b37 | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_correct-ffeda04259bb | ffeda04259bb | NR | NR | WRONG | rejected | SAME |
| nm_regex_correct-4fac4c1085ab | 4fac4c1085ab | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_correct-291a4bd2ca1c | 291a4bd2ca1c | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_correct-ac3bcc041c5c | ac3bcc041c5c | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_correct-9f12da78d953 | 9f12da78d953 | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_correct-cd5fd08be7ec | cd5fd08be7ec | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_correct-8b29b8da78ea | 8b29b8da78ea | I(nr) | NR | UNTESTED | I | SAME |
| nm_regex_correct-d007800f02a7 | d007800f02a7 | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_bug-720f0f89d696 | 720f0f89d696 | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_bug-5069fef1cfae | 5069fef1cfae | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_bug-648818ba3876 | 648818ba3876 | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_bug-519fa0433b37 | 519fa0433b37 | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_bug-ffeda04259bb | ffeda04259bb | R | R | WRONG | rejected | SAME |
| nm_regex_bug-4fac4c1085ab | 4fac4c1085ab | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_bug-291a4bd2ca1c | 291a4bd2ca1c | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_bug-ac3bcc041c5c | ac3bcc041c5c | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_bug-9f12da78d953 | 9f12da78d953 | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_bug-cd5fd08be7ec | cd5fd08be7ec | I(fa) | I(fa) | UNTESTED | I | SAME |
| nm_regex_bug-8b29b8da78ea | 8b29b8da78ea | I(nr) | R | WRONG | I | SAME |
| nm_regex_bug-d007800f02a7 | d007800f02a7 | I(fa) | I(fa) | UNTESTED | I | SAME |
| g_ident-720f0f89d696 | 720f0f89d696 | I(fa) | I(fa) | UNTESTED | I | SAME |
| g_div0-5069fef1cfae | 5069fef1cfae | NR | NR | WRONG | rejected | SAME |
| g_empty-648818ba3876 | 648818ba3876 | NR | NR | WRONG | rejected | SAME |
| g_never-519fa0433b37 | 519fa0433b37 | NR | NR | WRONG | rejected | SAME |
| g_ident-ffeda04259bb | ffeda04259bb | I(fa) | I(fa) | UNTESTED | I | SAME |
| g_div0-4fac4c1085ab | 4fac4c1085ab | NR | NR | WRONG | rejected | SAME |
| g_empty-291a4bd2ca1c | 291a4bd2ca1c | NR | NR | WRONG | rejected | SAME |
| g_never-ac3bcc041c5c | ac3bcc041c5c | NR | NR | WRONG | rejected | SAME |
| g_ident-9f12da78d953 | 9f12da78d953 | I(fa) | I(fa) | UNTESTED | I | SAME |
| g_div0-cd5fd08be7ec | cd5fd08be7ec | NR | NR | WRONG | rejected | SAME |
| g_empty-8b29b8da78ea | 8b29b8da78ea | NR | NR | WRONG | rejected | SAME |
| g_never-d007800f02a7 | d007800f02a7 | NR | NR | WRONG | rejected | SAME |
| g_ident-a40fdf658862 | a40fdf658862 | I(fa) | I(fa) | UNTESTED | I | SAME |
| g_div0-94d32ce1a63c | 94d32ce1a63c | NR | NR | WRONG | rejected | SAME |
| g_empty-68ace967c16b | 68ace967c16b | NR | NR | WRONG | rejected | SAME |
| g_never-21c69dc73f9d | 21c69dc73f9d | NR | NR | WRONG | rejected | SAME |

id without the `k3-` prefix. R = REPRODUCED, NR = NOT_REPRODUCED, I = INCONCLUSIVE, fa =
feature_absent, to = timeout, nr = not_run.
