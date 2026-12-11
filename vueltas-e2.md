# vueltas-e2: every turn taken in E2 development (round r4/e2)

Each entry: what the brief or design-e2 says, what the code does, why, and where it was
measured or decided. "Lead decision needed" marks a turn taken by default that someone must
confirm. This file supersedes VUELTAS.md (written by WP10); every entry there is carried over
here. Nothing in E2 was run on the hardened sandbox: every run named below is pure, read-only,
or HYBRID (current code plus sandbox.py from e1-freeze), which never speaks for containment.

## WP5 builds

1. acquire_sha replaces ensure_install + hold. Measured: on E1.1, lru_gc evicted an install
   inside the ensure -> hold window (test_acquire_sha_holds_before_return). acquire_sha
   re-checks the cache under the shared lock and builds on a miss (3 attempts, then
   BuildInfraError). acquire stays as the alias of hold.
2. pg_major comes from metadata (meta pg_major, else the server_version recorded by the build
   smoke). builds.py never runs isolationtester -V on the host; a caller that needs -V runs it
   in the sandbox (design delta 1).
3. Negative cache: only configure, build and regress stages are stored; smoke is excluded
   (machine reasons the markers miss). A contrib failure answers only requests that build a
   superset of that contrib set. A later success deletes the record. Keyed by toolchain_digest
   (cc, ccache, flex, bison, perl --version); if any probe fails the cache is neither read nor
   written (design delta 2). NOT VERIFIED: that this toolchain equals compila's ('ccache cc').
4. D2 is applied literally: kept bytes count inside the one 60 GiB cap. With the design 9.6
   keep set (~110 GB model) every unkept install is evicted on each build. Lead decision
   needed before keep-lists are written (see e2-nights.md, gate G3).
5. Tree B stays off (TREE_POOL_B_ENABLED = False) until the 9.4 probe passes; pick_tree is not
   wired into _ensure_miss (nothing to wire while the gate is closed).
6. snapshot_tree refuses modified tracked files but does not check untracked non-ignored
   files; the ptree location is the caller's (WP9 buildbox).

## WP6 isolation parser

7. Steps cap counts steps executed over all permutations, not step definitions (named
   permutations repeat steps). Consequence: eval-plan-qual-trigger.spec (469) is refused, and
   it is one of the two specs of K1 commit 8e0c252753ba. Lead decision needed: keep 400, raise
   to 512, or redefine.
   DECIDED 2026-11-08 (Manu, before any night A result): raise to 512, same count, same
   spec_files[0] rule; registered in calib/k1e2 on 2026-11-09 (e2-status.md section 24).
8. Interface differs from e2-status 3.3: Spec.permutations keeps blocker annotations
   (PermStep, Blocker); compare() needs the spec; PermBlock lines are (kind, text) pairs.
9. The injection_points / pg_isolation_test_session_is_blocked filter is a case-insensitive
   substring check; SQL built at run time passes it. It is a policy filter, not containment.
10. check() reuses psqlguard's private _Line._word and _end_statement; a WP1 refactor must
    keep them.
11. (round 2) compare() returned only (match, file): "a judged permutation never ran", "a step
    raised" and "the behaviour changed" were the same False. New judge_blocks() returns
    match | mismatch | not_run | undecided; compare() is its bool reduction. Design 5.4 drops
    SQLSTATE for isolation; this is its replacement for the sql feature_absent rule (an ERROR
    line no expected alternative has in that block is undecided, never REPRODUCED by
    mismatch). The isolation runner (WP3 M2) and the oracle dispatch (WP2) must call
    judge_blocks, not compare.

## WP7 grid and bisect

12. Own engine instead of `git bisect run` (design 4.1): deterministic skips that rerun can
    replay, and a read-only origin. bisect-step keeps git's exit-code contract for humans
    (0 old, 1 new, 125 skip, 128 abort; FLAKY is 128, never a skip) and is uncalibrated.
13. Tie rule on odd windows (measured): git breaks odd-count ties by its own walk order (window
    (0,3) gave the ceiling, (0,5) the floor). The engine matches git exactly on dyadic windows
    (the registered D5 windows) and on every even-count step elsewhere.
14. Classification extension: build_error_class claim_refused is the observation REFUSED and
    ends ABORTED(claim_refused) at once; the class 'unresolved' and any unknown class or reason
    are INFRA, never a skip.
15. Grid digest: sha256 of the grid shas oldest first, one per line, each ending in a newline;
    root = first first-parent commit with --since=2023-01-01T00:00:00+00:00 (d747dc85aec5,
    10621 shas). WP11's k1e2 record and grid.load_grid agree (WP10 checked).
16. (round 2) FOUND could name a transition one of its own observations contradicts. The F-free
    bound move (design 4.3) also fires after a decisive wrong endpoint (inverse lo=NR or hi=R,
    direct lo=R or hi=NR). In a monotone history that only ends in BOUNDS_INVALID; in a
    non-monotone one the window moved past the contradicting endpoint and FOUND was written,
    with first_fixed_commit / first_bad_commit set and replay_consistent true. Fix at the single
    exit: _found() checks every recorded decisive observation (old before first, new from first
    on) and otherwise stops AMBIGUOUS(non_monotone) with first None. The bound-move rule itself
    is kept as designed (K3 shifted windows measure it). Direct with hi=NR ("fixed later") is
    now AMBIGUOUS too: fail closed. Lead decision needed if that case should stay FOUND.
17. (round 2) design 4.5 "a tip that is R gives not_fixed_at_tip with no search" is not
    implemented: the inverse direction runs only through the `bisect` command, where an R tip
    moves the bound; with 16 it can no longer end in a wrong FOUND. A dedicated
    not_fixed_at_tip status remains for when inverse-through-check is wired.

## WP8 scheduler

18. Need lives in sched.py; bisect imports it after OBS and classify (both import orders work,
    tested; a refactor moving those lines can bring the cycle back).
19. Check key = (kind, claim_sha256, sha, flavor, reps), stricter than the design's; build key =
    (kind, sha, flavor, tree). INFRA is never served from the cache; the scheduler never
    retries on its own (BisectJob retries INFRA once).
20. Cost unit: wall_s_per_case is slot-seconds (build_s of distinct fresh builds plus runs_s
    of distinct checks), not elapsed time; a shared build counts once over the first 20
    inverse cases. The campaign file must carry cost_model {builds_per_case, wall_s_per_case};
    design 9.7 gives no wall number (registration must state it).
21. Order changes cost fields only (cached, fresh_build, builds_used, cached_negative).
22. Build contrib = union of verify.contrib_for over the campaign's claims; a mixed campaign
    widens every install.
23. --trusted-regress is campaign-wide and recorded in the journal start record; a resume with
    another value is refused. K3 steering rows that must run without the flag need their own
    campaign.
24. --cached-only replaces builds._miss process-wide; pilots only.
25. The journal obs carries the design 9.3 fields plus obs, check, build_id, fresh, tree,
    build_s, runs_s, cached and cached_negative; jobs are fed a verdict entry rebuilt from the
    journal record live too, so replay equals live.

## WP9 patches

26. No backbranch.sh (it fetches, adds worktrees to the origin, runs patch code unsandboxed);
    its taxonomy and tests_for() policy are ported into suites.py.
27. Apply alternate is <pstate>/mirror/objects (reflink mirror of the origin's object files),
    not origin/.git/objects: git freshens (utime) an alternate's pack when it writes an object
    that exists there (measured: one apply moved the mtime of the origin's main pack). pstate
    must be on a reflink file system; otherwise apply raises ValueError (no full copy).
28. mbox parts are split in Python, not git mailinfo, so admission stays pure; only 7bit/8bit
    single-part mail is accepted (refused:mime_multipart, refused:mail_encoding).
29. D6: no real mbox fixture (no sent PostgreSQL patch mail is marked published for this use);
    mbox tests use git format-patch of a published commit made at test time.
30. D4 consequence: 7 of the 44 K1-patch cases select a TAP suite and cannot reach FIXES
    (ceiling 37/44). Register before running.
31. New status strings: UNTESTED(local_patch_requires_patch_backend_local),
    UNTESTED(upstream_tree_not_published), UNTESTED(upstream_without_commit),
    UNTESTED(base_not_built), UNTESTED(base_unresolved) (WP10). They rank with the UNTESTED row.
32. (round 2) Admission bypass: for format diff, admit scanned only up to a '-- ' line but git
    apply received the whole text, so a symlink, binary or any file hidden after the signature
    was applied without admission and left out of files.touched. Fix: the part handed to git is
    diff_portion() for every format (the bytes admitted are the bytes applied), and any header
    line after the signature is refused (refused:header_after_signature). git diff output has
    no preamble or signature, so its digest is unchanged.
33. (round 2) D4 strict had a hole: an empty selection with nothing NOT RUN gave FIXES with zero
    tests. Now an empty selection gives INCONCLUSIVE(tests_not_run) unless the patch is doc
    only. Build-time paths count as build system (src/template/, config/, *.mk, *.m4, *.pl,
    *.pm, *.sh; test files and src/test/perl excluded) and select the core regress suite.
    Consequence: test_classes_new_failure_vs_flaky built its FIXES case with an empty selection;
    it now uses a selection that ran.
34. (round 2) A patch that breaks test X and edits expected/X.out escaped BREAKS (design 6.6
    sets changed tests aside). Now a changed test that fails in any patched run against the base
    expected file (or did not run) is listed in tests.unjudged_changed and blocks FIXES as
    INCONCLUSIVE(tests_not_run): nothing can tell an intended output change from a hidden
    breakage. A changed test that still passes against the base expected does not block.
35. (round 2) load_patches read every series element in full before admission (one 2 MiB file
    named 150 times: 300 MiB held). Now one running total per entry (bodies past MAX_TOTAL are
    cut to MAX_TOTAL + 1 bytes, admit refuses "size"), series at most MAX_PARTS (64) elements
    and a claim at most MAX_ENTRIES (32) patches entries (PatchLoadError). An oversize item's
    body_sha256 is over the cut bytes; its status is DOES_NOT_APPLY(refused:size).

## WP10 integration

36. Verdict schema names (e2-status 3.4): the code's pg_claim_gate/verdict/v1 is design-e2's
    "pcg-verdict/v2"; rerun reads v0 (E1) and v1.
37. reproducer.steps is no longer required in the schema (kind isolation takes steps from the
    spec); verify.validate_claim enforces steps for kind sql and cluster. Callers of
    calib/k1_build.validate alone no longer get that rule.
38. `check --bisect auto` runs the direct bisect only, when blame is WRONG, from measured
    bounds; inverse through check (design 4.5) is not wired (no affected-sha field).
39. The patches[] fragment is merged in the validator's subset; oneOf, defaults and
    contentEncoding are enforced by patches.load_patches.
40. No L3 build this round: a patch item that passes its gates stays INCONCLUSIVE(not_run).
41. Rerun of a bisect replays steps and re-measures the endpoints and the final pair; the
    pre-registered 16-case full re-search (design 8.4) is not implemented.
42. (round 2) Steering cap bypass: bisect_request and calib/e2_run.build_jobs passed the argv
    flag alone as BisectJob.trusted_regress, so a default-mode claim that reads the version got
    FOUND under --trusted-regress. Fix: one rule, bisect.steering_trusted(claim, flag) = flag AND
    regress-mode claim (the check path's rule), used by verify.run_bisect (both bisect paths)
    and build_jobs; rerun_plan marks a bisect recorded trusted on a non-regress claim as not
    replay-consistent. The bisect object's trusted_regress now records that effective value;
    options.trusted_regress keeps the argv flag (so rerun refusal is unchanged). bisect-step
    takes one step and has no cap to lift.

## WP11 K1 calibration

43. claim layout v2: schedule_setup maps depends-on lines of parallel_schedule (with the
    'and cannot' cut and the transitive closure); contrib setup by inspection of the extension's
    own tests (oldextversions -> page.sql). v1 kept as CLAIM_LAYOUT_V1 for calib/k1.
44. 17 isolation rows appended at ranks 128..144 in sha256 order, no stratum; N = 128 + 17.
45. The k1e2 registration in e2-dev is a DEV DRAFT; it counts only when rebuilt from the frozen
    E2 tree into a fresh calib/k1e2.
46. Mutant 5 (eligible[1:]) is equivalent on real data and was replaced by 5b.
47. In the jail tar fails (Function not implemented); mutant runners use cp.

## WP12 K3/K2 calibration

48. K3-bisect steering rows are not K1-based (a K1 claim runs trusted, so the cap could not be
    tested): 4 'Stamp HEAD as NNdevel' commits x 3 server_version_num probe styles = 12
    default-mode claims. Lead decision needed. With entry 42 these rows are capped even inside a
    --trusted-regress campaign; they should still run in their own campaign without the flag.
49. K3-patch test_only = F's diff limited to test paths with F also touching a non-test file
    (the strict 'added files' reading gives 2 < 6).
50. K2 scores only cells quoted from the sent text; exprsimpl 'current REL_19_STABLE' pinned to
    c705304a0f4 from evidence.txt r19, not the RC1 tag; json110 r19B excluded (patch not sent);
    REL_19+v2 arm needs a public v2 mbox not located.
51. K2 G1 rewrite: :n_idx -> :'n_idx'::int and :n_seq -> :'n_seq'::int (repro6 as sent is
    refused by G1). NOT VERIFIED until it runs: byte-identical ORACLE lines.
52. K2 copies the three sent public-list mails into calib/k2/mails; .gitignore keeps them out
    until Manu decides.

## Round 2 (this integration): process turns

53. The previous version for fail-first is a snapshot of e2-dev taken before any round-2 edit
    (hard/r4/e2/integ2/prev). The four endpoint/skip tests pin base behaviour that was already
    correct; they pass on the snapshot and are shown by the mutants they kill (the lens
    survivors), not by fail-first.
54. No PostgreSQL build, cluster or sandbox run in round 2; everything is pure.

## Round r6/e2 (sync with E1.1 round 6, WP3 M2, WP4 BUILD, night-A slot 2)

55. SYNC-R6-1. Round 6 made `full` mean "the reproducer is the harness's own extraction"
    (calib/k1_build.py analyse + make_claim, layout v1). The 128 K1e2 claims are layout v2
    (setup = schedule dependencies); 13 of them became partial after the plain merge and
    k1_run/e2_run refused them. Fixed at the shared rule: `verdict.harness_extraction(commit,
    layout)` knows both registered layouts; `notes.claim_layout` picks one ("v2", else v1);
    the v2 setup files are recomputed by `k1_build.claim_setup`, never read from the claim.
    The claim chooses only which of two harness rules it is compared with. Lead decision
    needed: keep that one-bit choice, or tie the layout to the registered set.
56. M2: the nonce-rendered spec travels in run.json (unlinked by the runner before anything
    runs, as the marker nonce already does) and reaches isolationtester on stdin only. The
    host takes iso_output from steps.out (read through read_artifact) and checks its sha256
    against the runner's record; result.json carries no output text.
57. M2 classification (never from text): own-clock deadline 2 x timeout_s + 15 s -> timeout;
    a signal -> infra_error; exit != 0 with the postmaster alive -> timeout when it took at
    least timeout_s, else setup_error; exit != 0 with the postmaster gone in the steps window
    -> status ok, the crash oracle decides (C2 adds isolationtester exit 1).
58. M2: regress mode uses database isolation_regression (pg_isolation_regress's name), default
    mode pcg as pcg_reporter. pg_major comes from the server's own SHOW server_version inside
    the run (never isolationtester -V on the host). The timeout env is restated in the
    runner (it imports no package); a test pins it equal to specparse.timeout_env.
59. The isolation output oracle is wired (WP2 boundary, needed for any verdict): new claim
    field `oracle.expected_files` (name -> text; `<t>.out` and its `<t>_N.out`), judged with
    `specparse.judge_blocks`; error_present/error_absent/differential/cross_version are
    refused for isolation in build_spec (design 5.4) and NOT RUN in the oracle.
60. WP4: Profile.BUILD binds back BUILD_BINS (69 names, all present on this host) and the
    directory /usr/libexec/gcc (cc1, collect2, lto-wrapper, the LTO plugin) read-only.
    bin_plan refuses a tree that is or holds a program directory.
61. WP4: the lane trees' Makefile.global has CC = <home>/.../carriles/bin/ccache cc; the BUILD
    profile neither reads nor runs anything under the home directory, so every buildbox make
    step passes CC=cc (measured: without it the compile is refused under the Landlock layer).
    TMPDIR is the scratch dir (gcc needs a writable TMPDIR; measured).
62. WP4 disk: the ptree stays on host disk (reflink) instead of a 10 GiB tmpfs of RAM; a host
    watchdog (`Limits.rw_disk_bytes`, 8 GiB for BUILD, du every 5 s) stops a build that grows
    its rw paths beyond the cap. Unlinked-but-open files are not seen by du. Lead decision
    needed: disk + watchdog (this) or ptree on tmpfs.
63. Slot 2 pilot P is the revert of the warm tree HEAD's own commit (git diff HEAD HEAD^):
    the only real patch that applies to HEAD by construction. K1-patch proper (F's diff on F^)
    needs F^ as the warm HEAD, which night A does not have.
64. The base suite wall time runs the cached install's own pg_regress --temp-instance on the
    core schedule inside sandbox RUN (diff bound back, PG_REGRESS_SOCK_DIR in the work dir).
    No suite runner for patched trees exists yet; this times the base only.
65. noche-a.sh runs slot 1 and slot 2 in parallel after slot 0 (design-e2 13: two compile
    slots; compila has two). `stop` stops the running step of each slot by PID. Shown with
    the real script's lane code and stub steps (hard/r6/e2/kitlane); never with real builds.

## Round r7/e2 (sync with E1.1 round 7)

66. SYNC-R7-1. Round 7 compares the whole oracle with the oracles calib/sets_build.py
    derives for the commit, and harness_extraction returns them as "oracles". E2's
    harness_extraction(commit, layout) conflicted with it in three places (the header
    comment, the signature and docstring, the make_claim call). Resolved by keeping both:
    the layout argument, the v2 setup files from k1_build.claim_setup, and
    sets_build.derived_oracles for the oracle list. The derived oracles do not depend on the
    layout: make_claim's oracle ignores setup_files, and the 128 K1e2 oracles equal
    derived_oracles[0] (measured, logs/k1e2.log).
67. Suite after the sync (PCG_PSTATE etc. on the work dir, which has reflink; /tmp has none and
    BuildOverlayGit errors there): see hard/r7/e2b/logs/final. hard-run/test_kit.py inside
    e2-dev fails its manifest test by design (section 0: that manifest is the E1 tree's).

