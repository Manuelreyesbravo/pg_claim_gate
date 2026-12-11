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
