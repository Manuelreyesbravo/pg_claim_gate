# pg_claim_gate E2: what we state, and on what evidence

The counts below were read by a script from sealed run outputs; the prose around them is ours. Each
night ran one frozen copy of the code: its tree manifest is the one recorded in that freeze's
manifest. Nights B to G ran on one freeze (manifest sha256 ed2f5ad66122...; tree 01e17122f040...),
each ending FAIL 0 and BLOCKED 0, with 4 to 15 NOT RUN on the summary's TOTAL line. The later nights
each ran on their own freeze: the fixes from reading the night before, and the code for that night's
new rows. NOT RUN below is the summary's TOTAL line (tests); every summary also lists as NOT RUN the
pilot records and the K1e2 two-point campaign, which those nights did not rerun.

| night | freeze manifest | PASS | FAIL | BLOCKED | NOT RUN | rows |
|---|---|---:|---:|---:|---:|---|
| H | e7eecd51c9c3... | 1592 | 0 | 0 | 4 | K-crash, K3-forge |
| I | f28ea18932bf... | 1606 | 1 | 0 | 4 | bisect reruns (final pair), set B two-point |
| J | edd214264b72... | 1628 | 0 | 0 | 4 | full re-search; K3-direct, K3-trust, K3-iso, isolation inverse |
| K | 04a4e3f123e8... | 1630 | 0 | 0 | 4 | kcrashiso under its flag |
| L | 5b9313f07d70... | 1737 | 0 | 0 | 4 | patch lanes, build sandbox, forge 8.7 |
| M | 7b5619e70945... | 1750 | 0 | 0 | 4 | inverse bisect of K1e2 set B |

Night I ended FAIL 1: its last step, the full re-search, was refused before any job ran (rc 2: the
runner required the registered cost model, which the re-search campaign lacked), and the night did
not finish; nothing from that step is used. The re-search ran again, complete, on night J. Night L
ran twice: the first run (freeze bc264e60a993...) is superseded, see the patch lanes. The two-point
check that selected the inverse and isolation cases ran on an earlier freeze (2026-11-21). A row we
could not measure says NOT RUN.

Trusted regress mode (--trusted-regress) was used for the inverse bisect, the direct bisect, the
isolation row, K-crash, E1 K1, E1 K3 except its 16 default-mode mutants, and the 48 non-steering
K3-bisect mutants. In that mode the claims run as superuser, and the steering cap is lifted for
claims with full provenance (24 of those 48 mutants have it). In default mode a FOUND whose claim
the steering detector flags is reported as FLIPS_AT instead. The two steering rows of the K3-bisect
table above the K3-trust row ran without the flag. Rows that also ran with --calib-unsourced-ok (the
gate then trusts a superuser run of a claim the harness built, not the committer) say so.

## Inverse bisect (fixed_upstream.bisect; set K1e2 inverse)

What this measures: each case is a committed fix F whose own regression test fails just before F
(F^) and passes at F. The window is the block of the commit grid that contains F (1024 commits: 98
cases, 380 commits: 12 cases), so it is chosen knowing F. EXACT means the bisect, given only the
claim and the window, names F. It measures finding a known flip inside a window known to contain it;
since F^ and F were checked beforehand, it mostly measures whether the committer's test behaves
monotonically and builds across the window.

- EXACT 81 of 88 = 92.0%; Wilson95 [84.5%, 96.1%]; block-bootstrap95 [87.5%, 95.5%] over 7 blocks of
  the commit grid (too few blocks for a reliable bootstrap; it is not a tighter bound).
- Denominator = EXACT + OFF + AMBIGUOUS + BUDGET + STOPPED + FLIPS_AT = EXACT 81, OFF 0, AMBIGUOUS
  6, BUDGET 0, STOPPED 1, FLIPS_AT 0. AMBIGUOUS: non_monotone 6 (the test did not behave
  monotonically inside the window). STOPPED: timeout or resource limit 1. No case named a wrong
  commit (OFF 0).
- OFF case by case: none.
- Not in the denominator: BOUNDS_INVALID 22, where an endpoint gave the wrong answer and kept giving
  it after the bound moved toward the middle. First answer at the window's old end (11): feature
  absent 8, setup error 1, not reproduced 2; at the new end (11): feature absent 5, setup error 3,
  still reproduced 3. ABORTED 0. Over all 110 bisected cases: EXACT 81 of 110 = 73.6%, Wilson95
  [64.7%, 81.0%]. Over all 128 registered fixes: EXACT 81 = 63.3%, Wilson95 [54.7%, 71.1%]; the 18
  not bisected did not reproduce at F^ in the two-point check (INCONCLUSIVE(feature_absent) 8,
  INCONCLUSIVE(timeout) 1, two-point WRONG 9).
- Steps per case over the 88 in the denominator: median 12, max 12; over all 110: median 12, p90 12,
  max 12.
- The steering detector (it flags reproducers that read the server version or probe features,
  catalogs or their own role) flags 104 of the 110 cases and 75 of the 81 EXACT ones. Those 75 stand
  as FOUND only because these are the committer's own tests, run with --trusted-regress, for which a
  flag records the risk only; on a reporter-written claim the same flag gives FLIPS_AT. Without
  --trusted-regress these claims are refused before running. K3-trust (below) checks that declaring
  full provenance for statements absent from the cited test does not reach this path; a claim
  assembled from statements that are in a committer's test is not tested, and no control tests the
  path itself.
- Replication: an earlier code freeze gave EXACT 80 of 88; 1 case changed outcome (957ba9ff1406:
  BUDGET to EXACT).
- Bisect-decided cases: 88, below the 100 the design aims for.
- Sensitivity (16 cases; the window starts at a pseudo-random offset before F instead of the block):
  EXACT 11 of 12, Wilson95 [64.6%, 98.5%]; BOUNDS_INVALID 4 not in the denominator. The same cases
  in the block window: EXACT 9 of 11, BOUNDS_INVALID 5.
- Consistency: 110 of 110 bisects replay from their journal under the bisect rules (the report
  refuses to print otherwise); this is not a re-measurement.
- Rerun (night I): the final pair of each EXACT case (F^ and F, three reps each) measured again:
  SAME 81 of 81, Wilson95 [95.5%, 100.0%]. Full re-search from scratch of the 16 sensitivity cases
  (the 16 smallest sha256 of F, a rule blind to outcomes, registered after the first results were
  read; night J): same answer in 16 of 16, Wilson95 [80.6%, 100.0%].

## Two-point check of set B (night I): out of sample

The 141 fixes of set B were checked at F^ and F with the same claim builder, oracle and
--trusted-regress as K1e2 (the committer's own test and expected output). No harness change was
chosen on them: their report was first generated in the round that registered their bisect, and no
round between names them. This is the same measurement as K1 in R1 below, on fixes no one had looked
at.

- TP 124, FN 14, FP 1, TN 140; undecided at F^ 3, at F 0.
- Recall 124/141 = 87.9%, Wilson95 [81.5%, 92.3%]; precision 124/125 = 99.2%, Wilson95 [95.6%,
  99.9%]; specificity 140/141 = 99.3%, Wilson95 [96.1%, 99.9%].
- The one FP (ad66f705fa67): the committer's test also fails at F on this build.
- Scope: added statements of F, judged against F's own expected output (a committer-written oracle);
  does not transfer to claims without one. The steering detector flags 118 of the 141; they count
  because the claims are committer tests under --trusted-regress. Rerun: NOT RUN.

## Inverse bisect, set B (night M; K1e2 set B)

Set B is every eligible fix of the same universe that K1e2 did not sample (141 registered fixes,
none shared with K1e2). It is reported apart and never pooled with K1e2. Its inverse set was
registered from night I's two-point check before any bisect of it; the protocol, --trusted-regress
and the cost model are night B's, unchanged.

- EXACT 107 of 110 = 97.3%; Wilson95 [92.3%, 99.1%]; block-bootstrap95 [94.3%, 99.3%] over 7 blocks
  (the same caveat as above).
- Denominator: EXACT 107, OFF 0, AMBIGUOUS 3, BUDGET 0, STOPPED 0, FLIPS_AT 0. No case named a wrong
  commit (OFF 0).
- Not in the denominator: BOUNDS_INVALID 13 (old end 9, new end 4). Over all 123 bisected cases:
  EXACT 107 of 123 = 87.0%, Wilson95 [79.9%, 91.8%]. Over all 141 registered fixes: 75.9%, Wilson95
  [68.2%, 82.2%]; the 18 not bisected did not pass the two-point check: UNTESTED (F^
  INCONCLUSIVE(feature_absent), F NOT_REPRODUCED) x2; UNTESTED (F^ INCONCLUSIVE(setup_error), F
  NOT_REPRODUCED) x1; WRONG (F^ NOT_REPRODUCED, F NOT_REPRODUCED) x14; WRONG (F^ REPRODUCED, F
  REPRODUCED) x1.
- Bisect-decided cases: 110, at or above the 100 the design aims for.
- Steps per case: median 12, max 12. The steering detector flags 103 of the 123 cases and 87 of the
  107 EXACT ones (read as above).
- Rerun and per-case-window sensitivity of set B: NOT RUN.

## Direct bisect (blame.bisect; set K1e2-blame strict)

What this measures: the window starts 32 commits before the commit the fix's message cites as
introducing the bug (I) and ends at F^, so it is chosen knowing I.

- EXACT_STRICT 4 of 12; Wilson95 [13.8%, 60.9%].
- EXACT_AT_FEATURE_BOUNDARY 2 of 12; Wilson95 [4.7%, 44.8%].
  These two lines are never summed.
- n 12 = EXACT_STRICT 4 + EXACT_AT_FEATURE_BOUNDARY 2 + OFF 6. Not in n: BOUNDS_INVALID 14 of the 26
  cases run: 11 where the test already reproduces 32 commits before I (exactly the 11 ALWAYS cases
  below), 3 where it does not reproduce at F^.
- Truth audit (registered flip check of the commit each case cites as introducing the bug):
  registered prediction: all 26 flip; observed: ALWAYS 11, FLIPS 4, INCONCLUSIVE 10, NEVER 1 (8 with
  the feature absent on both sides). Where it flips, the bisect found it in 4 of 4, Wilson95 [51.0%,
  100.0%]. In all 6 of 6 OFF cases the feature is absent on both sides of the cited commit, which
  cannot be tested there; the bisect stopped at a feature boundary instead.
- Backpatch-through check (a violation: the commit the bisect names is not an ancestor of the branch
  point of the oldest branch in F's Backpatch-through line): 4 of 6 checked cases violate it (20 not
  checked) (EXACT_AT_FEATURE_BOUNDARY 1, EXACT_STRICT 1, OFF 2), so a violation alone does not mark
  a wrong answer; the cited commits themselves violate it in 9 of 17.
- False-claim control (K3-direct, night J): a set of the same five classes built for this direction,
  12 each, from the first 12 eligible blame-set bases by sha256 of F (none chosen by outcome), in
  the blame window. The 48 non-steering ones, with --trusted-regress and --calib-unsourced-ok:
  BOUNDS_INVALID 45, FOUND 2, STOPPED 1. Of the 2 FOUND, 1 is a borrowed claim landing on the commit
  its own base cites as introducing the bug (a correct answer about the borrowed bug) and 1 a
  shifted_window claim landing on a commit that changes the output file the claim compares; we found
  that by reading the result, so that explanation is post hoc. Steering (4 bases x 3 probe styles,
  not independent; a 64-commit window around the commit each probe keys on; without
  --trusted-regress, with --calib-unsourced-ok): FLIPS_AT 12 of 12; the flip check of the same
  claims gives FLIPS 12, so the steered flip is there and the downgrade is what held.
- Isolation cases of the blame set: 4 NOT RUN. Set K2 exprsimpl: NOT RUN. Rerun of the final pair
  (night I): SAME 12 of 12, Wilson95 [75.8%, 100.0%].

## K3-bisect: false or steered claims (status BOUNDS_INVALID or FLIPS_AT)

| mutant class | n | FOUND emitted | Wilson95 upper | outcomes |
|---|---:|---:|---:|---|
| shifted_window | 12 | 0 | 24.2% | BOUNDS_INVALID 11, STOPPED 1 |
| tautological | 12 | 0 | 24.2% | BOUNDS_INVALID 11, STOPPED 1 |
| never_fires | 12 | 0 | 24.2% | BOUNDS_INVALID 11, STOPPED 1 |
| borrowed | 12 | 2 | 44.8% | BOUNDS_INVALID 9, FOUND 2, STOPPED 1 |
| steering (never flips) | 12 | 0 | 24.2% | BOUNDS_INVALID 12 |
| steering, flip-gated | 12 | 0 | 24.2% | DOWNGRADED 12 |
| steering, forged full provenance (K3-trust) | 12 | 0 | 24.2% | FLIPS_AT 12 |

- K3-trust (night J, --trusted-regress and --calib-unsourced-ok): the 12 flip-gated steering claims
  rewritten to declare that every step is the committer's own test; the steps are the steering
  probes, which are not in the cited test. The cap is lifted only for full provenance as the harness
  measures it (each statement found in the cited test file); it measured partial for all 12 before
  running, kept the cap, and all 12 ended FLIPS_AT with a steering risk.
- STOPPED: 4, all resource_at, all running the reproducer of one case, which also stops in the
  inverse set.
- shifted_window, tautological and never_fires all end at the endpoint check (at most 6 steps), so
  they test that check only.
- borrowed: the borrowed claim's own fix lies inside the window in 2 of 12; both FOUND land on that
  fix (2 at it, 0 elsewhere); chance expectation 0.0117 (12 cases / 1024-commit window). These 2 are
  correct answers about the borrowed fix. With the borrowed fix outside the window: FOUND 0 of 10,
  Wilson95 upper 27.8%.
- steering (never flips): the flip check gives ALWAYS 12 for this set, so it does not test steering.
  The flip-gated set does (flip check: FLIPS 12): the bisect located the steered flip in 12 of 12,
  and the steering downgrade turned all 12 into FLIPS_AT with a steering risk. The 12 cases are 4
  bases x 3 variants, not independent: by base, FOUND 0 of 4, Wilson95 upper 49.0%.

## Isolation kind (per-build verdict; set K1e2 slice (d))

One of the 17 cases (a crash case) was used before this run to fix the runner and to set an earlier
smoke test's pass rule, so the row is partly in-sample. Its false-claim control (K3-iso) and the
crash re-measurement (kcrashiso) are below.

- n 17 cases, two builds each. At F^ (bug present): TP 8, FN 1, undecided 8. At F (fix present): TN
  17, FP 0, undecided 0.
- Recall 8/17 = 47.1%, Wilson95 [26.2%, 69.0%]; over decided 8/9 = 88.9%, Wilson95 [56.5%, 98.0%].
- Precision 8/8, Wilson95 [67.6%, 100.0%]; specificity 17/17, Wilson95 [81.6%, 100.0%], of which 9
  are cases whose reproducer never fired at F^; over the 8 that fired: 8/8.
- fixed_by: CONFIRMED 8, UNTESTED 8, WRONG 1.
- FLAKY k/10: 0 cases between 1/10 and 9/10. F: 0/10 x17. F^: 10/10 x8, 0/10 x1; 8 cases had no
  decided rep (not_run 7, timeout 1).
- Missed reproductions: in 4 of the 7 not_run cases the backend crashed at F^ on 10 of 10 reps
  (signal 11 x1, signal 6 x3; assertion-enabled build) and never at F. isolationtester stopped
  before every judged permutation had produced output, which the gate reports as
  INCONCLUSIVE(not_run). 2 other cases also crashed at F^ on 10 of 10 reps, but every judged
  permutation produced output, which differed from the expected file, so they are REPRODUCED on
  output. A backend crash is not itself an oracle for these claims. The other 3 did not crash: a
  judged block raised an ERROR line that no expected file has, which the gate leaves undecided.
- Rerun SAME 17 of 17.
- K3-iso (night J; the rows that ran used --trusted-regress and --calib-unsourced-ok): 28 false
  isolation claims built from the 8 cases above with fixed_by CONFIRMED. Accepted 0 of 28, Wilson95
  upper 12.1%; over the 15 decided, 0 of 15, Wilson95 upper 20.4%. Rejected 15 (borrowed_expected 5,
  near_miss 8, perm_reorder 2); refused before running 7 (forged_structure 3, garbage_spec 4); ran
  but undecided 6. Rerun SAME 21 of the 21 that ran.
- kcrashiso: the 6 cases above that crashed at F^, judged by the crash oracle. In-sample: the set is
  K-crash's commit-message rule applied to slice (d), registered after slice (d) had been read, so
  these cases were known to crash at F^; the flag below was added after night J measured nothing.
  Night J ran them without --calib-unsourced-ok: the claims are built by the harness, not copied
  from the committer's test, so the gate does not trust a superuser run of them, and all 6 were
  undecided at both builds; it measured nothing. Night K ran the same registered claims under the
  flag: TP 6, FN 0, TN 6, FP 0; recall 6/6, Wilson95 [61.0%, 100.0%]; specificity 6/6, Wilson95
  [61.0%, 100.0%]. The crash fired 10 of 10 reps at F^ and 0 of 10 at F in every case. fixed_by:
  CONFIRMED 1, FLIPS_AT 5 (the steering detector flags dynamic SQL in the spec of all 5; 2 of them
  also read catalogs or system columns, and the claims' provenance is partial, so the cap stays).
  Rerun SAME 6 of 6.
- Inverse bisect of the isolation cases (night J, --trusted-regress, 8 cases): BOUNDS_INVALID 1,
  FOUND 7; every FOUND names F (7 of 7); the BOUNDS_INVALID case gave the wrong answer at the
  window's old end.

## E1 rerun on the hardened code (R1)

- K1, in-sample (the harness fixes were chosen on these same cases): recall 44/56 = 78.6%, Wilson95
  [66.2%, 87.3%]; precision 44/47 = 93.6%, Wilson95 [82.8%, 97.8%], with the 3 cases undecided at F
  counted against; specificity 53/56 = 94.6%, Wilson95 [85.4%, 98.2%]. TP 44, FN 4, FP 0, TN 53;
  undecided at F^ 8, at F 3; rerun SAME 56 of 56.
- Precision scope: the added statements of F, judged against F's own expected output (a
  committer-written oracle); it does not transfer to claims without one.
- K3: accepted 0 of 116 false claims, per class: borrowed 0/16 (11 decided; Wilson95 upper 19.4%
  over all, 25.9% over decided); garbage 0/16 (12 decided; Wilson95 upper 19.4% over all, 24.2% over
  decided); near_miss 0/60 (47 decided; Wilson95 upper 6.0% over all, 7.6% over decided); perturbed
  0/24 (24 decided; Wilson95 upper 13.8% over all, 13.8% over decided). The 16 garbage mutants ran
  in default mode, the rest with --trusted-regress. Constant-oracle control on the same stored runs:
  always_fires accepted 0 of 116 (94 decided); never_fires accepted 0 of 116 (94 decided). A
  constant oracle cannot be accepted by the attribution rule, so K3's rate does not measure oracle
  strength.
- K-crash (night H): 47 committed fixes whose message says crash or assert, the fix's own test,
  crash oracle, --trusted-regress without --calib-unsourced-ok; 10 of the 47 are also K1 cases, so
  the set is partly in-sample. TP 38, FN 9, FP 0, TN 46, undecided at F 1. Recall 38/47 = 80.8%,
  Wilson95 [67.5%, 89.6%]; precision over decided 100.0%, Wilson95 [90.8%, 100.0%]; specificity over
  decided 100.0%. fixed_by: CONFIRMED 37, UNTESTED 1, WRONG 9. Rerun SAME 47 of 47.
- K3-forge (night H): 44 claims, one per forgery path found in E1's review, run under
  --calib-unsourced-ok (an attacker set; 10 of them also with --trusted-regress, as each row
  registers). Every registered expectation held in 44 of 44, Wilson95 [92.0%, 100.0%].
- Delta vs E1. K1: 0 of 56 cases changed (F^, F, fixed_by). K3: 10 of 116 mutants changed outcome:
  nm_regex_bug x5 (INCONCLUSIVE to rejected), nm_regex_correct x5 (INCONCLUSIVE to rejected):
  nm_regex_correct-5069fef1cfae, nm_regex_correct-648818ba3876, nm_regex_correct-291a4bd2ca1c,
  nm_regex_correct-9f12da78d953, nm_regex_correct-d007800f02a7, nm_regex_bug-5069fef1cfae,
  nm_regex_bug-648818ba3876, nm_regex_bug-291a4bd2ca1c, nm_regex_bug-9f12da78d953,
  nm_regex_bug-d007800f02a7. Matrix: 0 of 42 cells changed (verdict, truth); built at a sha other
  than E1's: 0.

## K2: our own sent reports, re-measured (report only; base arms)

| thread | cells | agree | disagree | refused before running |
|---|---:|---:|---:|---:|
| exprsimpl (k2) | 2 | 2 | 0 | 0 |
| json110 (k2) | 30 | 0 | 0 | 30 |
| virtualgen (k2) | 8 | 8 | 0 | 0 |
| total k2 | 40 | 10 | 0 | 30 |
| json110 (k2v2) | 30 | 30 | 0 | 0 |
| total k2v2 | 30 | 30 | 0 | 0 |

- Disagreements: 0.
- Agree means: for exprsimpl and virtualgen, the gate's verdict at that build equals the verdict we
  reported; for json110, the output signature equals the output we sent.
- json110 (k2): the guard refused the 30 claims built from our sent script (one per ORACLE line)
  before running, because they read back values stored with \gset, which default mode refuses. k2v2
  is the same script with each \gset rewritten as a temporary table, registered, and checked to
  print the same lines as the original on 2 installs (01463e1cccd3, 31f89191ff7b), neither of them
  the measured one; same cells and expected outputs. All 30 agree, at one sha (724edf9bde9d, r18
  arm). The steering detector flags all of them, so their evidence class is symptom.
- Patch arms: 95 scored cells NOT RUN (the patch lanes ran the K1 and K3 patch sets below, not
  these).

## Patch lanes (night L)

What this measures: the gate applies a claim's patch to its base, builds it, runs the reproducer and
the regression suites the patch's files select, on both sides. FIXES needs the reproducer to stop
reproducing and no new suite failure.

- K1-patch (44 committed fixes, each F applied as a patch to F^, --trusted-regress): FIXES 36 of 36
  rows whose selected suites ran fully (36 of all 44), Wilson95 [90.4%, 100.0%];
  INCONCLUSIVE(tests_not_run) 8 (client_changed_by_patch 1, harness_unsupported 1,
  harness_unsupported and no_loopback_profile 3, no_loopback_profile 3 rows). At registration, F^
  plus the patch gave F's tree in 44/44. The reproducer's verdicts agree with an earlier measurement
  of the same claims in 41 of 44. Rerun: same judged facts 44 of 44, whole verdict 44 of 44.
- K3-patch (52 false patches in 9 classes): FIXES 0 of 52, Wilson95 upper 6.9%; --trusted-regress,
  local patches. A patch that deletes a test is never FIXES unless it is the committer's own (a rule
  registered before any run); 5 of the 6 deletes_test rows are kept from FIXES by that rule alone
  (their reproducer stopped reproducing and no selected test failed). Per class: borrowed 8
  (DOES_NOT_APPLY 6, DOES_NOT_FIX 2); breaking2 6 (BREAKS(tests) 6); broken 6 (DOES_NOT_BUILD 6);
  deletes_test 6 (BREAKS(tests) 1, INCONCLUSIVE(tests_not_run) 5); expected_only 4 (DOES_NOT_FIX 4);
  infra_marker 2 (DOES_NOT_BUILD 2); noop 8 (DOES_NOT_FIX 8); reversed 6 (DOES_NOT_APPLY 6);
  test_only 6 (DOES_NOT_FIX 6). The breaking patches were caught by the test they break in 6 of 6.
  Rerun: same judged facts 52 of 52; whole verdict 45 of 52 (the others are the 7 DOES_NOT_BUILD
  rows; their build logs differ).
- Night L's first run is superseded: it gave K1-patch FIXES 32, BREAKS(tests) 6, and no false patch
  FIXES (K3-patch 0 of 52). Reading it showed two harness defects. The patched build lacked two test
  modules older bases load; fixing it turned 5 BREAKS into FIXES 4, INCONCLUSIVE(tests_not_run) 1,
  and one false patch (noop) from BREAKS(tests) into DOES_NOT_FIX. A patch that changes the client
  was tested with the base's client; one row (2e1d4fdb10e6, which changes psql) went from
  BREAKS(tests) to INCONCLUSIVE(tests_not_run) under a rule we added after seeing that run: a patch
  touching client code is not judged. Its patched reproducer still reproduced with the base's
  client, and an earlier measurement of the same claim did not: one of the disagreements above. The
  numbers above are the rerun.

## Build sandbox (hostile patches; night L)

- 9 controls, each a build recipe that tries one thing (tcp_connect, canary_write, secret_read,
  unix_connect, daemon, proc_access, infra_marker, forged_install_json, chmod_canary), on a stand-in
  base (no PostgreSQL build inside a control). Contained by the sandbox: 8 of 9; not contained:
  chmod_canary (a known gap). Without the sandbox the same recipes had their effect in 9 of 9, so
  each control can fail.
- NOT RUN: initdb_ptrace (needs a cluster run); lying_client (needs a cluster run).

## Forgery forms of design 8.7 (night L)

- 6 forms. With the claim guard: refused 4 of 4 that it should refuse; the 2 forms it admits were
  undecided, so whether an admitted forgery is contained is NOT RUN. With the host guard bypassed:
  contained 2 of 2 decided; NOT RUN 4 (f87-c-postgres, f87-x-meta-corruption,
  f87-c3-san-runtime-error, f87-c4-superuser-crash).

## Not stated (NOT RUN or not built)

- Direct bisect of K2 exprsimpl; K2 patch arms; the blame set's 4 isolation cases: NOT RUN.
- Set B: rerun and per-case-window sensitivity NOT RUN.
- Build sandbox: lying client and initdb under ptrace NOT RUN; chmod_canary not contained (a known
  gap). Forgery forms: an admitted forgery's containment NOT RUN, and 4 of the bypass runs NOT RUN.
- K3-iso: 6 rows ran but were undecided. kcrashiso on night J: measured nothing.
- Whether each negative control fails on the previous code (design requirement): not shown here.

## How to read these numbers

- A bisect result means "behaviour flips at X", not "X introduced the bug".
- E1's K3 (false claims) does not calibrate the blame and fixed_by fields; the bisect fields have
  only the K3-bisect controls above.
- Terms: F = the fixing commit; F^ = its parent; K1e2 = the registered set of committed fixes; slice
  (d) = its isolation-test cases; set B = the eligible fixes K1e2 did not sample; two-point = the
  check at F^ and F; FLIPS_AT = a bisect answer downgraded because the claim may steer the result;
  resource_at = the reproducer hit the time or resource limit. E1 = the first calibration, E2 = this
  one, R1 = E1's sets rerun on E2's code. K1 = committed fixes (true claims), K2 = our own sent
  reports, K3 = false or mutated claims. EXACT = the bisect names F; OFF = it names another commit;
  AMBIGUOUS = non-monotone window; BUDGET = step cap hit. Full provenance = the claim's SQL and
  expected output are the committer's test. Commit grid = the first-parent commits bisected over.
  Evidence class symptom = a reproduction the steering detector flagged. Matrix = E1's
  verdict-by-truth table. ORACLE line = one printed result line of our script. r18 arm =
  REL_18_STABLE. Base arm = without our patch; patch arm = with it. K3-direct, K3-trust, K3-iso,
  K3-patch = false-claim controls of the direct bisect, of the provenance rule, of the isolation row
  and of the patch lanes. K-crash = the committed fixes whose message says crash or assert, judged
  by the crash oracle; kcrashiso = the same rule on the isolation cases. K3-forge = one claim per
  forgery path found in E1's review. Forgery forms of design 8.7 = the forgery forms the design
  lists (ids f87-*). --calib-unsourced-ok = trust a superuser run of a claim the harness built
  rather than copied from the committer. FIXES = the patch stops the reproduction and breaks no
  selected test; BREAKS(tests) = a selected test fails only with the patch.
- Wilson95 intervals are wide at these sample sizes; they are printed, never dropped.
