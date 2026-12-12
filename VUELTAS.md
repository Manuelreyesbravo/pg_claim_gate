# VUELTAS: E2 deviations from the brief and from design-e2

Superseded by vueltas-e2.md (round r4/e2), which carries every entry below.

Each entry: what the design or brief says, what the code does, why, and where it was measured.
Created by WP10 in round r4/e2 because WP7, WP9 and e2-status 4.6 asked for these entries; WP13
owns this file and rewrites it for the release.

## Bisect

- Own engine instead of `git bisect run` (design 4.1, e2-status 4.6a). Reasons: deterministic
  skips (rerun replays them) and a read-only origin. `bisect-step` keeps the brief's exit-code
  contract for humans (0 old, 1 new, 125 skip, 128 abort) and is uncalibrated.
- Tie rule on odd windows (WP7, measured): git bisect breaks ties on odd candidate counts by its
  own walk order. On window (0,3) it picked c2 (the ceiling), on (0,5) c2 (the floor). The
  engine matches git's checkout order exactly on dyadic windows only, which are the registered
  D5 windows; elsewhere even-count steps match and odd-count steps match up to that tie.
- Classification extension (WP7): build_error_class claim_refused is the observation REFUSED and
  ends the bisect ABORTED(claim_refused) at once; unknown classes and reasons are INFRA.
- `check --bisect auto` (WP10) runs the direct bisect only, when blame is WRONG, from measured
  bounds; the inverse bisect runs through the `bisect` command. Inverse through `check`
  (design 4.5, "bad = the claimed affected sha") is not wired: the claim schema has no
  affected-sha field.

## Patches

- No backbranch.sh (e2-status 4.6b): it fetches, adds worktrees to the origin and runs patch
  code unsandboxed. Its taxonomy and tests_for() policy are ported into suites.py.
- Apply alternate (WP9, measured): `<pstate>/mirror/objects`, a reflink mirror of the origin's
  object files, not `<origin>/.git/objects`: git freshens (utime) an alternate's pack when it
  writes an object that already exists there. calib/k3e2_build.apply_probe now uses the same
  environment (patches.pstate_env).
- mbox parts are split in Python, not by git mailinfo (WP9): admission runs before any git
  command. Only 7bit/8bit single-part mail is accepted.
- claim.schema.json carries the patches[] fragment in the validator's subset: "exactly one body
  source" (oneOf), defaults and contentEncoding are enforced by patches.load_patches, which
  verify.validate_claim calls when it knows the claim's directory.
- No L3 build this round: a patch item that passes its gates and applies stays
  INCONCLUSIVE(not_run) with build class not_run until the WP4 Profile.BUILD bins exist.

## Claims and verdicts

- Verdict schema names (e2-status 3.4): the code's `pg_claim_gate/verdict/v1` is design-e2's
  "pcg-verdict/v2"; rerun reads v0 (E1) and v1.
- reproducer.steps is no longer `required` with minItems 1 in the schema: kind isolation takes its
  steps from the spec. verify.validate_claim enforces at least one step for kind sql and cluster.
- Isolation interface (WP6): Spec.permutations keeps blocker annotations
  (tuple of PermStep), and compare() takes the spec; see specparse.py.

## E3 (round r30, 2026-12-11): bisect bound, Hou recheck, new direct-bisect set

- r30a (buildbox): the regress SPI modules are installed only when their source is in the tree.
  master dropped contrib/spi/refint in 5e90e0914cf, so every patched master build ended
  build_failed (a false DOES_NOT_BUILD on Hou's patch). The log of a failed patched build is now
  kept next to the untrusted tree (`<key>.failed.build.log`); before, it was kept only with
  out_dir, so the real path lost it. Tests: tests/test_r30a.py.
- r30b (bisect/v2): a direct bisect whose last old observation is feature_absent is
  PRESENT_SINCE (reason feature_boundary), never FOUND; the verdict gets `present_since`, not
  first_bad_commit. bisect/v1 documents (E1, E2) replay under the v1 rule, and a campaign
  without `bisect_schema` runs under v1. The rule was fixed after reading 6 E2 cases; part D is
  the new set measured under it. Tests: tests/test_r30b.py, tests/test_r30c.py.
- r30b, part B: the rule applied to the 26 recorded E2 final states (not an engine replay: the
  per-probe observations are in the frozen tree). results/e3/partb, preregistered in
  results/e3/preregistration-b.md before the recomputation.
- r30c, part D: 18 eligible cases, not the brief's ~40. Universe: 589 Reported-by commits since
  2023 touching the K1 test paths; 362 of them are already in a calib/**/*.json file (E1/E2) and
  are left out; 162 v3 claims remain, 18 of them blame-eligible (the K1e2 strict rule). No top-up
  (D1). Preregistered in results/e3/preregistration-d.md.
- r30d (lo_back): `bisect --lo-back N`, off by default, direct only. CAP_DEFAULT (16) and
  MAX_WINDOW (16384) are unchanged; the part C jobs ask for cap 24 because each move back is one
  more probe (4 moves + 2 endpoints + at most 14 midpoints = 20 <= 24). A gallop is bounded by
  the grid's first commit (d747dc85aec5, 2023), so an older behaviour stays BOUNDS_INVALID
  (reason lo_back). Tests: tests/test_r30d.py.

## E3 close (round r31, 2026-12-12): the results published

- results/e3/ is published (allowlist in .gitignore): campaigns, claims, journals, per-check
  verdicts and reports; the runner's pid and lock files stay out. Manifest results/e3/e3.sha256,
  checked by tests/test_r31.py.
- The campaigns named their claims by absolute path on the machine the runs used. The export
  makes them relative (`claims/<name>.json`, which e2_run already resolved against the campaign's
  directory) and lists each rewritten campaign with its sealed and exported sha256 in
  results/e3/REWRITES.json. calib/export_rewrites.campaign_sha256 gives the sealed sha256 for a
  listed copy; e2_inverse_report, e2_report, e2_flipcheck and e2_rerun use it where they compared
  the campaign's own sha256 with the one its runs name. e2_flipcheck.collect, e2_rerun and
  e2_campaign_c_report.collect_blame read a relative claim path from the campaign's directory.
  The four reports generated again from the export are identical but for generated_utc.
- results/e3/table-e3.md is written by results/e3/gen_table_e3.py from the published files only.
- The tree manifest hard-run-e2/tree.sha256 is checked at fef5955 (EXPORT.md); the relicense
  changed files it lists.
