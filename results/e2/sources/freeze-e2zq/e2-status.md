# pg_claim_gate E2: status after the E1 hardening rounds (e2-dev)

Written 2026-11-06 in the E2 development copy. Nothing in this file was built or run against
PostgreSQL. "DONE" means present in the frozen E1.1 code with the evidence named; "remains"
means absent from the code as read now. NOT RUN means not executed, never passed.

> Update after round r4/e2 (integration round 2, 2026-11-06): section 10 is the current status
> of every WP; sections 1-9 are the pre-round baseline, kept as written except where marked
> "(r4/e2)". Turns taken are in vueltas-e2.md; the run plan is e2-nights.md; the Correos PG
> report draft is correos-pg-e2-draft.md.
> Later rounds: section 11 (r5/e2) and section 12 (r6/e2: sync with E1.1 round 6, WP3 M2
> run_isolation, WP4 Profile.BUILD, night-A slot 2) are the current status.
> Section 13 (r7/e2: sync with E1.1 round 7, NEW-PROV-2 whole oracle) adds to section 12.

## 0. The copy and its manifests

- Source: `/home/manu/lab-pg/report-gate/hard/freeze-e1.1/` (exists). Before copying,
  `sha256sum -c ../freeze-e1.1.sha256` inside it: OK (611 files).
- Copy: `/home/manu/lab-pg/report-gate/e2-dev/`, made with `shutil.copytree(symlinks=True)`.
- Manifest of the copy as made: `/home/manu/lab-pg/report-gate/e2-dev.base.sha256` (611 files,
  kept outside the copy so it does not hash itself). Sorted by path it is byte-identical to
  `hard/freeze-e1.1.sha256`. This file (e2-status.md) is the only addition.
- The live project tree (report-gate in the project checkout) equals the freeze except `.git` and
  `tests/.canary` (`diff -rq`, this pass).
- The frozen tree and its kit manifest stay valid: nothing was written under
  `hard/freeze-e1.1/`, and `e2-dev/hard-run/tree.sha256` is the E1.1 kit manifest, which
  must not be regenerated inside e2-dev (the kit there will, correctly, say TREE DIFFERS as soon
  as E2 code lands). An E2 kit manifest is made only from a new freeze of e2-dev.
- Suite baseline: the freeze's own run, `hard/r4/kit/tests_final.log` (488 tests, OK, 121
  skipped). The suite was NOT re-run in e2-dev (see 9.1: a whole `discover` includes host plain
  twins that call setpriority/sched_setaffinity on a host process).

## 1. Design-e2 sections: done by hardening, and what remains

Status words: DONE, PARTLY, REMAINS, DROPPED (superseded by a hardening decision).
Hardening ids refer to hardening-e1.md section 8 (audit statuses).

Format: design section: STATUS. Evidence, then what remains.

- 0.1 root holes: DONE. Regress gate (R30); lost_connection no longer corroborates (R03,
  X07); a UBSan line alone never fires (X19). L3 log text remains with 2.8.
- 0.3 public table: REMAINS. No E2 row is backed. K3-forge: 29 passed + 5 BLOCKED of 34
  (hardening 8.3), HYBRID only.
- 2.1 G1 `:name`: DONE. psqlguard `_var_refusal`, `_digit_vars_unsafe` (R10, H01, X08).
- 2.2 regress gate: DONE. run.build_spec(trusted_regress=) raises REGRESS_REFUSED; cli
  `--trusted-regress` on check and rerun; verdict.rerun takes it from argv only (R30, R32).
- 2.3 G2 COPY: PARTLY. Default mode only (psqlguard.py docstring :73-80); regress mode keeps
  data to EOF and plain `:name` (critic item 1, section 4).
- 2.4 C1-C4: DONE, by a stronger rule. P2 csvlog origin (oracles.crash_origin, R03) replaces
  C1; C2 = postmaster_exited_in_steps; C3 by origin (X19); C4 widened by P3 (R11).
- 2.4 SAN_ENV: REMAINS. UBSAN_OPTIONS is `print_stacktrace=1:print_summary=1` (run.py:55).
  No san install exists (323 of 323 cached installs are cassert, counted this pass).
- 2.5 A1 pg_hba: DONE. Runner.hba_lockdown/hba_restore, result `hba_lockdown` (X14), HYBRID.
- 2.6 hygiene: PARTLY. initdb/pg_isready under exec_lockdown (X13). `client_bindir` and
  `client_libdir` remain: client_env uses the server bindir (runner_inner.py:688-705).
- 2.7 S1 RESOLVE_UNIX: DONE as a layer (apply_landlock unix=, ABI < 9 refused, A12). Full
  sandbox BLOCKED_OUTSIDE_JAIL (R08).
- 2.7 S2 UDP: DONE as a layer (ABI >= 10; seccomp socket filter, A09, R3-F8).
- 2.7 S3 Profile: PARTLY. `sandbox.Profile.RUN` and `.BUILD` exist (sandbox.py:431-447);
  BUILD has `noexec_work=False` but no toolchain bind-back (critic item 4).
- 2.7 S4 mount ns: DONE as code, `SandboxResult.mountns`; never ran (A08, jail).
- 2.8 no L3 log text: REMAINS. verify.py:397 copies `log_tail[-600:]` (right for L1 only).
- 2.9 F1 tests: DONE under other names (test_psqlguard, test_r3_*, test_r4_*).
- 2.10 security note: DONE (rows marked POSSIBLE SECURITY; harness holes, not PostgreSQL).
- 3 build layer: REMAINS (WP5): acquire is an alias of hold; no keep-lists, negative cache,
  isolationtester field, snapshot_tree or tree pool. R24, R25, R26 are DONE.
- 4 bisect: REMAINS. No grid.py/bisect.py; `_commit_check` writes `bisect: "NOT RUN"`
  (verify.py:527-528).
- 4.4 steering flag: DONE and wider (steering_scan + steering_policy: R28, A03, R3-F1,
  R3-F6). A steered FOUND maps to FLIPS_AT, not to class symptom (3.4).
- 5 isolation: REMAINS. run.build_spec refuses kind != sql (run.py:170-171); REPS
  isolation = 10 is wired (verify.py:49).
- 6 patches: REMAINS. Schema patches[] is {branch, base, body}; claimed_vs_measured says
  "patch verification is E2" (verify.py:609-611).
- 7 K1 extractor v2: REMAINS. No schedule_setup, no calib/k1e2; k1_run has `--runs-dir`,
  not `--dir`.
- 8 sets: PARTLY. HYBRID recalibration exists (calib/recal); every hardened figure NOT RUN.
- 9 throughput: REMAINS. No sched.py, journal or keep-lists.
- 10 contract v1: PARTLY. Sections 2, 2.1, 3.1, 3.2, 4, 5, 7 rewritten by hardening (R3-I5);
  the E2 additions remain.
- 11 R1: PARTLY. HYBRID recalibration (hard/r4/calib); the hardened R1 needs the sandbox
  outside the jail.
- 13 run plan: REMAINS. Every night needs mount(2), so it runs outside the jail.

## 2. Work packages WP0-WP13

### WP0 ops (Manu-gated)
- DONE: none of the git items (the report-gate repo still has no commit). E1.1 sealing is
  done as a freeze, not a tag: `hard/freeze-e1.1` + `freeze-e1.1.sha256`, kit manifest
  `hard-run/tree.sha256` (sha256 c5c98169..., hard/r4/kit/freeze.log).
- Remains: commit + tag (D3: Manu commits, canonical author, no trailer); keep-lists; the
  report.md addendum is replaced by D4-K1REPORT (sealed report kept, E1.1 in calib/recal/).
- Interfaces: `calib/keep_lists.py` writes `~/lab-pg/report-gate/keep/<set>.list`, one
  install key `<sha12>-<flags8>` per line, `#` comments; consumed by WP5 `keep_keys()`.

### WP1 guard: DONE except the G2 regress-mode question
- Evidence: R10, X08, H01, R3-G1, R28/R3-F1/R3-F6 (section 8.1).
- Remains: decide G2 in regress mode (4); `specparse.check` reuses
  `psqlguard._is_copy_from_stdin` (exists, psqlguard.py:250) for 5.1 COPY refusal.

### WP2 oracles: DONE for sql; isolation dispatch remains
- Evidence: R03, R04, R11, R27, X02, X05, X10, X15, X19, A01, A02.
- Remains: `_DISPATCH` (oracles.py:1058) gains the isolation compare via
  `specparse.compare`; error_present/error_absent/differential/cross_version return
  `OracleOutcome(fired=None, reason="not_run")` for kind isolation.

### WP3 runner: M1 mostly DONE; client dirs, `suite`, M2 remain
- DONE: regress gate, A1, lockdown of initdb/pg_isready, `pm_pid` (runner_inner.py:850).
- Remains M1: run.json `client_bindir`, `client_libdir`, `regress_libdir`, `suite`; SAN_ENV
  UBSAN halt_on_error. M2: `run_isolation`.

### WP4 sandbox: layers DONE, BUILD profile incomplete
- DONE: S1, S2 (layers), S3 skeleton, S4 code; seccomp, memfd, keyring, host-process filters.
- Remains: Profile.BUILD toolchain bind-back and exec of the ptree (4); everything
  BLOCKED_OUTSIDE_JAIL (A08) runs with PCG_REQUIRE_SANDBOX=1 outside.

### WP5 builds: R24/R25/R26 DONE, every section-3 item remains (this round, 5.1)
### WP6 isolation parser: remains (this round, 5.2)
### WP7 grid and bisect: remains (this round, 5.3)

### WP8 scheduler: remains (not this round)
- Needs WP5 `acquire_sha`, `keep_keys`, WP7 `BisectJob`. D5 grid windows mean shared probes.

### WP9 patches: remains (this round, pure part only, 5.4)

### WP10 integration: partly DONE by hardening
- DONE: `check --trusted-regress`, rerun from argv only, signed verdicts (HMAC key
  PCG_VERDICT_KEY), provenance gates (PARTLY: D4-PROV), calibration labels, steering cap.
- Remains: schema bump, bisect wiring, `bisect`/`bisect-step` commands, patches items,
  PatchedTarget, no L3 log text, isolation kind in claim validation paths.

### WP11 K1 calibration: remains (this round, 5.5)
### WP12 K3/K2 calibration: remains (this round, 5.6)

### WP13 docs
- DONE by hardening: contract 2, 2.1, 3.1, 3.2, 4, 5, 7 re-read (R3-I5).
- Remains: section 10 additions; VUELTAS.md; verified.sha256 (lowercase).

## 3. Interfaces, reconciled with the code as it is now

### 3.1 builds.py (WP5)
- Keep `acquire(install, timeout_s=60)` as it is (tests/test_builds.py:453 relies on it; it is
  the shared install lock). Add, instead of changing its meaning:
  `acquire_sha(sha, *, flavor="cassert", contrib=..., extensions=(), regress_assets=True,
  timeout_s=880) -> ContextManager[Install]`: takes the shared lock, re-checks `_hit` under it,
  builds on a miss through `_ensure_miss`, yields the Install, releases on exit.
  `ensure_install` keeps its signature (verify.py and calib call it).
- `ensure_install(..., **kw)`: today an unknown `patches=` raises TypeError; E2 makes it an
  explicit `ValueError("patched trees never go through ensure_install")` (both entry points).
- `keep_dir() -> str` (`$PCG_HOME/keep`); `keep_keys(path=None) -> set[str]`;
  `lru_gc(cap_bytes=60 << 30, keep=None) -> list[str]`: kept keys are never evicted and, under
  D2, their bytes count against the same cap (no extra budget). An unreadable keep-list
  evicts nothing (prior art: `/home/manu/lab-pg/report-gate/e2/partial-f1-stopped/` has
  `keep_keys` and 6 keep tests from before the hardening rounds; port, do not copy blindly:
  it predates R24/R26).
- Negative cache: `neg_path(sha, flags_digest, tc8) -> str` =
  `$PCG_HOME/logs/neg/<sha12>-<flags8>-<tc8>.json` with {stage, log_sha256, toolchain, utc};
  `toolchain_digest() -> str` (8 hex over cc, ccache, flex, bison, perl `--version`);
  `BuildError.cached: bool = False`. Only `BuildError` from a trusted sha is stored.
- Install metadata: `Install.isolationtester` (path
  `<prefix>/lib/postgresql/pgxs/src/test/isolation/isolationtester`, present in 323/323 cached
  installs, counted this pass) and `Install.pg_major: int | None` (from `isolationtester -V`
  only when a run needs it; never executed on the host for an untrusted install).
- `snapshot_tree(base_sha, dest) -> str` (lane flock, HEAD check, `cp -a --reflink=always`
  minus .git); `TREE_POOL` and `pick_tree(sha, grid) -> str`.
- `regress_assets` stays a keyword; the bisect passes False unless mode is regress.

### 3.2 run.py / runner_inner.py (WP3, consumed by WP6 and WP9)
- `build_spec(claim, install, nonce, *, corruption=False, trusted_regress=False,
  client=None, suite=None) -> dict`. New run.json keys: `client_bindir`, `client_libdir`
  (default = server bindir/libdir), `regress_dir` (sql/expected/data, base install for patched
  runs), `regress_libdir` (PG_LIBDIR, default = regress_dir; the patched install's regress.so
  for patched runs, see 4), `suite: [test names]`, `kind: "sql"|"isolation"`, `spec` (the
  nonce-rendered isolation spec text, passed on stdin only).
- result.json already carries `pm_pid`, `postmaster_exited_in_steps`, `hba_lockdown`,
  `superuser_effective`, `trusted_regress`; isolation adds `iso_exit`, `iso_output` (merged
  stdout/stderr, capped) and `perm_blocks` is computed on the host, never in the runner.

### 3.3 specparse.py (WP6), pure
```
@dataclass(frozen=True) class Step: session: str; name: str; sql: str
@dataclass(frozen=True) class Spec: setup: tuple[str, ...]; teardown: tuple[str, ...]
    sessions: tuple[Session, ...]; permutations: tuple[tuple[str, ...], ...] | None
def parse(text: str) -> Spec                       # SpecError on anything unparseable
def check(spec: Spec, *, mode: str) -> psqlguard.GuardResult
def render(spec: Spec, nonce: str) -> str          # step <name>__<nonce>
def permutation_count(spec: Spec) -> int
def split_blocks(output: str, spec: Spec, nonce: str) -> list[PermBlock]
def compare(blocks, expected: dict[str, str]) -> tuple[bool, str]   # (match, file)
def timeout_env(pg_major: int, timeout_s: float) -> dict[str, str]
LIMITS = {"sessions": 30, "permutations": 64, "steps": 400, "bytes": 256 << 10}
```
Claim field: `reproducer.kind = "isolation"`, `reproducer.spec` (exists in the schema),
`reproducer.judge_permutations: [int]` (new). Step marker permutations: block-level
`(<step> <marker>)` annotations must be parsed (present in master specs since PG 14).

### 3.4 grid.py / bisect.py (WP7), pure
- `Grid(root, tip, shas)`, `idx`, `at`, `load_grid(root, tip, *, origin=None)`,
  `block_window(t_idx, W=1024, min_last=64) -> (lo, hi)`, `lane_grid` (NOT RUN in E2:
  cross-lane bisect is out). Origin reads go through `builds._git` with the read-only origin.
- Grid facts this pass (read-only rev-list on the origin): root = first first-parent commit
  with committer date >= 2023-01-01 = d747dc85aec5; root..31f89191ff7b inclusive = 10621
  commits, 0 merges. The registration must say "committer date" (author date can differ).
- `Obs` and statuses as design 4.3. Reconciled with hardening: `classify(entry)` maps
  `INCONCLUSIVE(feature_absent)` to FA, `INCONCLUSIVE(nondeterministic)` to FLAKY,
  `INCONCLUSIVE(timeout|resource)` to RES, `build_error_class` build_failed to SKIP,
  build_timeout/build_infra to INFRA, `bad_ref` to INFRA (never a skip).
- FOUND on a claim whose `steering_policy(...)["cap"]` is true reports status `FLIPS_AT`
  with `steering_risk: true` (P6), matching `_commit_check`; design 4.4's "class symptom" is
  replaced by this.
- Verdict JSON: `claimed_vs_measured.{blame|fixed_upstream}.bisect` = design 4.5 object, plus
  `trusted_regress` (from argv) in the bisect provenance. Schema string bump:
  `pg_claim_gate/verdict/v1` (the code's name is `pg_claim_gate/verdict/v0`, verdict.py:31;
  design's "pcg-verdict/v2" is not the code's naming). rerun accepts v0 and v1.

### 3.5 patches.py / buildbox.py / suites.py (WP9)
- Schema patches[] as design 6.1. `load_patches(claim, claim_dir) -> list[Patch]`,
  `admit(p) -> Admitted | Refused` (pure), `apply_to_tree(base, parts, *, pstate) ->
  AppliedTree(tree, rejected)`, `patch_digest(parts) -> str`, `patch_verdict(item) -> str`,
  `PRECEDENCE: tuple[str, ...]` (design 6.7, 9 rows).
- Apply without clone (reconciled with the no-clone rule and probed this pass):
  `GIT_INDEX_FILE=<tmp>/index GIT_OBJECT_DIRECTORY=<pstate>/objects
  GIT_ALTERNATE_OBJECT_DIRECTORIES=<origin>/.git/objects git -C <origin> read-tree <base>`,
  `git -c core.hooksPath=/dev/null apply --cached -p1 <part>`, `git write-tree`. New objects
  land in pstate only. Probe: `git diff --binary --full-index F^ F` applied to F^ for
  F = 31f89191ff7b gave tree f043e39be97b = tree(F); the origin's index was untouched
  (scratch `hard/e2prep/gitprobe/`).
  Reconciled after WP9 (round r4/e2): the alternate is NOT `<origin>/.git/objects` but
  `<pstate>/mirror/objects`, a `cp --reflink=always` mirror of the origin's object files
  (`patches.pstate_env`). Measured by WP9: when git writes an object that already exists in an
  alternate it utime()s the origin's pack. pstate must be on a reflink file system (btrfs
  /home); without reflink apply refuses (no full copy). calib/k3e2_build.apply_probe uses
  `patches.pstate_env` too (WP10, pstate = $PCG_PSTATE or $PCG_HOME/pstate).
- `buildbox.build_spec(base_inst, ptree, tmp_prefix, flags) -> dict` and `buildbox.main(argv)`
  (runs only under compila, never in this round); install validation
  `validate_install(tmp_prefix) -> list[str]` is pure and testable on a cached install copy.
- `suites.select(touched, added, deleted, renamed) -> list[Suite]`,
  `suites.classify(base_runs, patched_runs) -> dict` (new_failure, flaky, preexisting, ...).
- Verdict item JSON as design 6.7, with `patch_controlled_text: true` on any L3-derived text.

### 3.6 calib (WP11, WP12)
- `k1_build.schedule_setup(src, sha, test) -> list[str] | None` (setup file list, None =
  NOT_EXPRESSIBLE); `k1_build.ALGORITHM["claim_layout"]` v2 text.
- `k1_run.py --dir calib/k1e2` sets SELECTION, REGISTRATIONS, CASES, RUNS together (today
  only `--runs-dir`, k1_run.py:979).
- `calib/negatives/mutants.py`: new entries with the existing shape
  `{"capability", "what", "swaps": {file: (old, new)}}` (replace-once, variant.py:38).

## 4. Critic's pending items

1. G2 is default mode only. Regress mode (only `--trusted-regress`) still lets COPY data
   run to EOF and keeps plain `:name`. Harness-extracted tests are trusted text, so this is
   not a forgery path today, but K1e2 adds 72 new cases and contrib setups: either extend G2
   to regress mode with a NOT_EXPRESSIBLE count, or state in contract 2.1 that regress mode
   is outside G2. Owner WP1; decision needed before K1e2 registration.
2. rerun takes trusted_regress from its own CLI only (verdict.py rerun, cli.py:133-135):
   DONE for `rerun`. The new `bisect`, `bisect-step` and the E2 campaign driver must follow
   the same rule; a bisect rerun of a trusted claim without the flag must give
   claim_refused, never a silent default-mode rerun. Test in WP7 (pure) and WP10.
3. regress.so from the patched build. client_env sets PG_LIBDIR = regress_dir
   (runner_inner.py:702). Design 2.6 takes regress assets from the base install, but
   regress.so is server-side C linked against the server's ABI; loading the base's into a
   patched server can fail or mislead. Split: sql/expected/data from base (judge side),
   `regress_libdir` from the patched install (server side, same trust as the patched
   server, L2 only). Owner WP3 (run.json) and WP9 (which install provides it).
4. BUILD profile needs exec in the ptree. `Profile.BUILD.noexec_work=False` makes rw paths
   executable for Landlock, but the mount layer empties /usr/bin, /usr/libexec and friends and
   binds back only `bins`; gcc needs cc1 under /usr/libexec/gcc, plus make, sh, perl, flex,
   bison, sed, awk, ld, as. Also: the ptree lives on host disk as a Landlock rw path (not on
   the capped tmpfs), so the disk cap does not cover it. WP4 must add `BUILD_BINS` (and
   library dirs for cc1) and decide ptree-on-tmpfs (10 GiB is host RAM) vs disk + watchdog.
5. git allowlist gaps. Probed in the jail this pass: rev-parse, rev-list, cat-file,
   merge-base, diff, mailinfo, read-tree, apply --cached, write-tree work with a private
   index and object dir; commands must not start with `git` (prefix `set -u;`). Not usable
   here: `clone --shared` (forbidden) and anything writing the origin. Design 6.2's pstate
   clone is replaced by the alternates form (3.5). `git archive` (6.6, 6.3 fallback) and
   `git bisect` were not probed.
6. Brief deviations, to log in VUELTAS.md: (a) own bisect engine instead of `git bisect run`
   (reasons in design 4.1: deterministic skips for rerun, read-only origin); `bisect-step`
   keeps the brief's exit-code contract for humans, uncalibrated; (b) no backbranch.sh: it
   fetches, adds worktrees to the origin and runs patch code unsandboxed (design 6); its
   applies/builds/tests taxonomy and tests_for() policy are ported into suites.py.
7. Correos PG E2 report: outline in section 7.

## 5. This round: WP5, WP6, WP7, WP9, WP11, WP12

Rules for every package this round: pure tests and cached-install tests only. No build, no
compila, no cluster, no sandbox start. Cached-install tests read
`~/lab-pg/report-gate/inst/` only through `_load_meta`/`_from_meta` (no `ensure_install` on a
key that may miss, never `lru_gc` outside a tmp PCG_HOME). Every new test is run once on the
E1.1 freeze copy (must fail or error) and once on e2-dev (must pass); both logs are kept under
`hard/e2/<wp>/`. Run explicit test modules, never a whole `discover` (9.1). No two packages
own one file; a needed change in a file owned by another package is written as an interface
note to that owner, not edited.

### 5.1 WP5 builds
- Owns: `pg_claim_gate/builds.py`, `tests/test_builds.py`, new `tests/test_builds_e2.py`.
- Accept (pure, monkeypatched, tmp PCG_HOME):
  - `test_acquire_sha_holds_before_return`: lru_gc in a thread between `_hit` and yield
    cannot evict (fails on E1.1: no acquire_sha; the alias acquire does not cover the window).
  - `test_lru_gc_skips_keep_list`, `test_kept_bytes_count_against_cap` (D2),
    `test_unreadable_keep_list_evicts_nothing`, `test_keep_keys_parse`.
  - `test_negative_cache_hit_no_rebuild`, `test_negative_cache_keyed_by_toolchain`,
    `test_negcache_never_stores_infra` (BuildInfraError, BuildTimeout).
  - `test_ensure_install_refuses_patches` (ValueError, both entry points).
  - `test_tree_pool_prefers_nearest_head` (fake grid indices).
  - `test_snapshot_tree_checks_head` on a synthetic git repo in tmp (no lane tree touched).
- Accept (cached install, read-only): `test_isolationtester_path_from_meta` on
  `inst/31f89191ff7b-fea428f9` (exists): path resolves, is a regular executable file, never
  executed; `test_install_digest_unchanged_by_reading` (digest before == after).
- NOT RUN this round: reflink timing, rebuild-digest probe, tree-B probe (pilot, slots).

### 5.2 WP6 isolation parser
- Owns: `pg_claim_gate/specparse.py`, `tests/test_specparse.py`,
  `tests/fixtures/specparse/` (spec texts copied from the origin by `git show <sha>:<path>`,
  each with its sha and path in an index file; never hand-written).
- Accept (pure):
  - `test_roundtrip_all_master_specs`: parse -> render(nonce="") -> parse is identity for all
    136 specs of src/test/isolation/specs at 31f89191ff7b (count from ls-tree this pass) and
    the 45 under contrib/ and src/test/modules (report each refusal, e.g. a `}` in SQL).
  - `test_render_roundtrip_17_k1_specs` (the 17 isolation_only exclusions of K1 selection).
  - `test_brace_refused`, `test_perm_bomb_refused`, `test_sessions_cap`,
    `test_copy_stdin_refused`, `test_nonce_rename`, `test_forged_completed_line_via_notice`,
    `test_forged_starting_permutation_ignored`, `test_any_alternative_match_records_file`
    (expected `_N.out` files from the origin), `test_timeout_env_per_major` (14, 15: 
    PGISOLATIONTIMEOUT; 16+: PG_TEST_TIMEOUT_DEFAULT = ceil(t/2)),
    `test_injection_points_refused_default_mode`.
- Fail-first: on E1.1 the module is absent (ImportError counts as failing); plus the mutants
  isospec_trust_unnonced_lines, isospec_no_perm_cap, isospec_first_alternative_only (WP12
  writes them) each fail at least one of these tests.
- NOT RUN: every runner-side test (needs WP3 M2 and a cluster).

### 5.3 WP7 grid and bisect
- Owns: `pg_claim_gate/grid.py`, `pg_claim_gate/bisect.py`, `tests/test_grid.py`,
  `tests/test_bisect.py`, `tests/fixtures/bisect/`.
- Fixtures: observation tables taken from real K1 verdict.json files
  (`calib/k1/runs/*/` of the live project tree, not copied; 236 files), each row
  {sha, verdict, reason, source path, sha256 of the source file}; the fake observer only
  replays those observations on a synthetic monotone grid. Nothing invented.
- Accept (pure): design 4.6 list, plus `test_classify_maps_hardened_reasons`
  (nondeterministic -> FLAKY, bad_ref -> INFRA), `test_steered_found_is_flips_at`,
  `test_trusted_regress_never_from_document` (a bisect replay of a document with
  `trusted_regress: true` and no argv flag refuses), `test_block_window_D5` (aligned W=1024,
  short last block merged below 64), `test_grid_from_rev_list` on the real origin (read-only):
  root d747dc85aec5, n = 10621 for tip 31f89191ff7b.
- `test_engine_matches_git_bisect_order_without_skips` needs `git bisect` on a tmp repo:
  run it only if `git init` in tmp works in the jail; else NOT RUN with the reason.
- Fail-first: module absent on E1.1; mutants bisect_skip_as_good, bisect_infra_as_skip,
  bisect_flaky_as_skip, bisect_returns_last_R, bisect_random_skip, bisect_no_endpoint_check,
  bisect_cap_ignores_cached each fail at least one test.

### 5.4 WP9 patches (pure part)
- Owns: `pg_claim_gate/patches.py`, `pg_claim_gate/buildbox.py`, `pg_claim_gate/suites.py`,
  `tests/test_patches.py`, `tests/test_buildbox.py`, `tests/test_suites.py`,
  `tests/fixtures/patches/` (real diffs: `git diff --binary --full-index F^ F` of K1
  CONFIRMED fixed_by shas; real mbox only from mails already sent, D6).
- Does not own: run.py (suite field: WP3), sandbox.py (BUILD bins: WP4), claim.schema.json
  (patches[] shape: WP10); it ships the schema fragment as `tests/fixtures/patches/schema.json`
  for WP10 to merge.
- Accept (pure): design 6.8 [py] list, plus `test_apply_cached_tree_equals_F` over the 44 K1
  CONFIRMED fixed_by cases (host git only, private index and object dir: the K1-patch tree
  check, expected 44/44 by construction, printed k/44), `test_apply_never_writes_origin`
  (origin .git/index and objects unchanged: mtime and count), `test_precedence_table`
  (every pair of the 9 rows), `test_tests_not_run_blocks_fixes` (D4 strict: TAP selected ->
  INCONCLUSIVE(tests_not_run)), `test_external_trust_untested`.
- Accept (cached install): `test_validate_install_refuses_forged_json` and
  `test_validate_install_exec_bits` on a tmp copy of one cached install (copied with shutil,
  never run).
- NOT RUN: buildbox under compila, hostile build controls, suites on clusters.

### 5.5 WP11 K1 calibration
- Owns: `calib/k1_build.py`, `calib/k1_run.py`, `calib/k1e2/`, `tests/test_k1_build.py`.
- Accept (pure, read-only origin):
  `test_schedule_setup_maps_three_failing_cases` (e28cf96e9351 -> create_misc,
  fedfcf66506f -> create_aggregate, 957ba9ff1406 -> page; [map], verified by this test),
  `test_k1e2_prefix_equals_parent` (rows [0:56] equal calib/k1/selection.json, sha256
  de1e8dc7626b..., field by field), `test_k1e2_isolation_appended_not_stratum` (17, ranked by
  sha256), `test_analyse_360_zero_eligibility_mismatch` (design 11), `test_k1_run_dir_flag`.
- D1: N = 128 core/contrib + 17 isolation; the report says so if fewer than 100 are bisected.
- The k1e2 registration written in e2-dev is a dev draft; it counts only when re-written from
  the frozen E2 tree before any run.
- NOT RUN: every K1e2 check.

### 5.6 WP12 K3/K2 calibration and mutants
- Owns: `calib/k3e2_build.py`, `calib/k1patch_build.py`, `calib/k2_build.py`, `calib/k3e2/`,
  `calib/k2/`, `calib/negatives/mutants.py`, `tests/test_capability_negatives.py`.
- Accept (pure): every mutant named in 5.2, 5.3, 5.4 applies exactly once
  (`variant.replace_once`) and the matching test module fails on the variant and passes on
  e2-dev (variants built under a tmp PCG_HOME, never the real `neg/`);
  `test_k1patch_set_is_the_44` (from calib/k1/results.json); `test_k3e2_classes_counts`
  (design 8.5, 8.9 sizes); `test_k2_claims_pin_shas_and_cite_mail_lines` (D6: published mails
  only; 7426 gap1 and citext 19602 only if Manu marks them published); K2 claim JSONs validate
  against the schema and pass `check_reproducer` (repro6 must pass G1).
- D7: K1e2-blame uses the strict-regex set only (26 + 1); loose candidates are not built.
- NOT RUN: every set.

## 6. Decisions taken (D1-D7) and what they change

- D1 100 bisected: N = 128 + 17; no top-up; shortfall printed.
- D2 no extra budget: kept bytes count inside the 60 GiB LRU cap. inst/ holds 323 installs,
  37879 MiB now (du this pass). The design 9.6 keep set (E1 keys + every endpoint and final
  pair, ~110 GB model) does not fit: see open issues.
- D3 Manu commits: no commit or tag in any package; WP0 prepares, Manu runs it.
- D4 strict: TAP or harness_unsupported selected -> INCONCLUSIVE(tests_not_run), never FIXES.
- D5 grid: aligned W=1024 windows primary; the 16-case per-case sensitivity subset stays.
- D6 published only: K2 and K1-patch mbox fixtures only from sent, public mails.
- D7 strict set: K1e2-blame = strict-regex introducers only.

## 7. Correos PG E2 report: outline

A report on our own mails to the PostgreSQL lists, scored by K2 (D6: published mails only).
Every number below is a placeholder until K2 runs; none exists today.

1. Scope: which threads, each with the sent mail's date and list archive id; excluded
   threads with the reason (unpublished, POSSIBLE SECURITY: "excluded: internal").
2. Method: claims pin shas, `measured_at` per column, expected matrix copied from the sent
   text (quoted line numbers), tool code sha256 and verdict signature status.
3. Per thread (virtualgen repro-ce-on, exprsimpl, json #110 repro6):
   - matrix: cells agreeing / cells; every disagreement listed with both values;
   - FLAKY and INCONCLUSIVE cells in their own column, never counted as agreement;
   - patch arms (trust local), only after the patches land, else NOT RUN;
   - exprsimpl only: direct bisect toward the claimed blame e2debb64380 (status, steps).
4. Total: cells agreeing / cells over all threads; no averaging across threads.
5. Not run, with reasons: ILIKE (encoding, -funsigned-char), 19692 (timeout), 19715
   (pg_dump), 19774 (cluster).
6. Errata: where our sent text and the measurement disagree, the sentence that would change
   (for Manu to decide whether a correction mail is due; nothing is sent by the tool).
7. Caveats: K2 is a report, not a calibration; "behaviour flips at X" wording for bisect.

## 8. Evidence pointers

- Hardening statuses: hardening-e1.md section 8; `hard/review3/audit.json`.
- Freeze: `hard/freeze-e1.1.sha256`; kit `hard/r4/kit/freeze.log`, `tests_final.log`.
- This pass: `/home/manu/lab-pg/report-gate/e2-dev.base.sha256`;
  git probes in `/home/manu/lab-pg/report-gate/hard/e2prep/gitprobe/`.

## 9. Notes for whoever runs the next round

### 9.1 Host safety of the existing suite
`tests/test_r4_integ.py::HostProcessLayer` runs `PROC_BODY` with `layers=False` as its plain
twin: setpriority, sched_setaffinity, sched_setscheduler and ioprio_set on a host sleeper the
test spawned (same value for nice, but affinity and scheduler do change on that process).
That violated the read-only rule for plain twins. (r4/e2: fixed by WP10; the plain twin now
only reads, and the whole suite was run twice in round r4/e2, see section 10.)
A whole-suite `discover` was started in
this pass and stopped by PID during test_r3_sandbox, before test_r4_integ (log
`hard/e2prep/base_suite.log`, rc 143); no victim process was left. Until the twin is made
read-only, run explicit modules only.

### 9.2 Host state
This shell's nice value reads 19 (the R3-F10 incident, hardening 8.4); not changed here.

## 10. Status after round r4/e2

Nothing in this round was built, and nothing ran on the hardened sandbox (the outer jail
refuses it, correctly). Evidence is pure tests, read-only origin reads, and two short HYBRID
runs on cached installs (WP8 pilot, WP10 end-to-end bisect) that speak for verdict logic only.

### 10.1 Whole suite (e2-dev, in the jail)

`bash hard/r4/e2/integ2/suite/run_suite.sh` (unittest discover, PCG_VERDICT_KEY, PCG_PSTATE,
PCG_PATCH_TMP, PCG_SCHED_TMP in scratch): 680 run, 559 pass, 0 fail, 121 skip, exit 0 (log
hard/r4/e2/integ2/suite/suite.log). Every skip is a sandbox refusal / BLOCKED_OUTSIDE_JAIL or
an opt-in class (PCG_NEGATIVES_K1, PCG_NEGATIVES_HOST, PCG_K1_REBUILD, podman, no complete
install of master's tip). The 15 origin pack files kept size and mtime
(hard/r4/e2/integ2/logs/origin_packs_now.txt against wp10/logs/origin_packs_final.txt).

### 10.2 Work packages

Format: WP: DONE part. NOT RUN / open part (details in each package report, vueltas-e2.md).

- WP5 builds: acquire_sha, keep-lists, negative cache, snapshot_tree, tree pool DONE (pure).
  Reflink timing, rebuild-digest and tree-B probes NOT RUN; D2 cap conflict open.
- WP6 specparse: parser, checks, nonce, compare DONE; judge_blocks (4 states) in round 2.
  Every runner-side isolation test NOT RUN (WP3 M2); steps-cap decision open.
- WP7 grid/bisect: DONE (pure); FOUND consistency rule in round 2. End to end on real builds
  NOT RUN; lane_grid not in E2.
- WP8 sched/e2_run: DONE (pure plus HYBRID pilot). PatchJob absent; real campaigns and a real
  power loss NOT RUN.
- WP9 patches: admission, apply, suite selection, precedence DONE (pure), round-2 fixes.
  buildbox under compila, hostile builds and suite runs NOT RUN.
- WP10 integration: schema v1, bisect wiring, bisect/bisect-step CLI, patch items DONE. L3 is
  a hook only; inverse through check not wired; full re-search absent.
- WP11 K1e2: selection, layout v2, k1_run --dir DONE (dev draft). Registration from a freeze,
  every K1e2 run and the isolation claims NOT RUN / not written.
- WP12 K3/K2: sets, claims, 28 E2 mutants (20 + 8 of round 2) DONE. Every set NOT RUN;
  seal.py REQUIRED_NEGATIVES and the K2 mails decision open.
- WP13 docs: vueltas-e2.md, e2-nights.md, correos-pg-e2-draft.md, this section DONE.
  contract.md section 10 and verified.sha256 remain (at the E2 freeze).
- WP0-WP4: as in section 2 (G2 regress mode, run.json client dirs, M2, Profile.BUILD).

### 10.3 Round 2: lens findings fixed (tests/test_lens_r4.py, 18 tests)

Fail-first: the new file on the pre-round snapshot (hard/r4/e2/integ2/prev): 18 run, 13 fail
(23 failures counting subtests, 2 errors), log prev_lens.log; on e2-dev 18 pass. The 4
EndpointObservations tests and the monotone control pin behaviour that was already right; they
are shown by mutants. Mutants: 24 of 24 killed (hard/r4/e2/integ2/mutants.log), and 8 of them
ship in calib/negatives/mutants.py (lens_*), checked by E2MutantPairs in the suite.

1. bisect: FOUND only when every recorded decisive observation agrees with the transition,
   else AMBIGUOUS(non_monotone) (bisect._found / _contradictions).
2-4. bisect test gaps: SKIP at lo or hi, direct skips straddling, FA at inverse hi.
5. patches: the bytes admitted are the bytes applied (diff_portion for every format); headers
   after a '-- ' line refused (header_after_signature).
6. steering: bisect.steering_trusted(claim, flag) = flag AND regress mode, used by
   verify.run_bisect and e2_run.build_jobs; rerun_plan rejects a trusted bisect on a
   default-mode claim.
7. D4: an empty selection is FIXES only for a doc-only patch; src/template/, config/, *.mk,
   *.m4, *.pl, *.pm, *.sh count as build system.
8. suites: a test the patch changed that fails against the base expected is unjudged_changed
   and blocks FIXES.
9. specparse.judge_blocks: match | mismatch | not_run | undecided; compare() is its bool.
10. load_patches: running total per entry, MAX_PARTS per series, MAX_ENTRIES (32) per claim.

### 10.4 Interfaces changed in round 2

- BisectJob(trusted_regress=...) takes the effective value (steering_trusted); the bisect
  object's trusted_regress records it, options.trusted_regress keeps the argv flag.
- New bisect status reason AMBIGUOUS(non_monotone) (first None, range set).
- specparse.judge_blocks and JUDGE_STATES; WP2/WP3 must call judge_blocks.
- tests section gains unjudged_changed; suites.DOC_ONLY, BUILD_SYSTEM_DIRS,
  BUILD_SYSTEM_SUFFIXES; patches.MAX_ENTRIES; refused:header_after_signature.
- calib/negatives/variant.COPY and E2_VARIANT_EXTRA carry calib/e2_run.py.

## 11. Round r5/e2: sync with E1.1 round 5, WP10 wiring, night-A kit (2026-11-06)

Nothing was built and nothing ran on the hardened sandbox (the jail refuses it, correctly).
Evidence: `/home/manu/lab-pg/report-gate/hard/r5/e2/` (sync/, suite/, prev/, before/).

### 11.1 Sync (3-way: base hard/freeze-e1.1, theirs = the E1 project tree, ours = e2-dev)

Scope pg_claim_gate/, tests/, calib/, contract.md, claim.schema.json. 130 files taken as they
are in the E1 tree (E2 had not touched them), 4 merged, 0 deleted; `calib/<set>/runs/` (1646
run outputs, outside every kit tree) not copied. Conflicts, all resolved as a union:
calib/k1_run.py (2: NOT_RUNNABLE listing + registry.refuse_unsourced; `configure(..., a.dir)` +
`UNSOURCED_OK`), pg_claim_gate/cli.py (2: check keeps --bisect/--grid-*/--patch-backend/
--no-negative-cache and adds --calib-unsourced-ok; the flag only on check and rerun),
pg_claim_gate/verify.py (1: Options keeps the E2 fields and adds calib_unsourced_ok);
verdict.py merged clean. Semantic merges (no text conflict): SYNC-F2, the bisect paths took the
steering exemption from bisect.steering_trusted (flag AND regress mode) while round 5 made it
need full provenance: fixed at the shared rule (bisect._exempt_claim, also used by rerun_plan);
SYNC-F3, calib/e2_run.py now refuses absent/partial provenance like every calibration runner,
unless --calib-unsourced-ok (passed to every check and to the printed resume command).

### 11.2 WP10 wiring

- Already DONE in r4/e2 and re-shown here (tests on e2-dev OK; on hard/freeze-e1.1 they cannot
  load): schema v1 + rerun v0/v1 (VerdictSchemaE2), first_bad_commit from the BisectJob
  (BisectWiring), measure via acquire_sha (AcquirePath), judge_permutations in the schema
  (ClaimValidationE2, test_specparse), isospec mutants (E2MutantPairs), k3e2 apply_probe on the
  WP9 mirror (CrossPackageE2). atk.json: every medium+ finding is closed by e2fix (10.3).
- New: pick_tree wired. builds._tree_for chooses the warm tree of a miss (explicit pool tree,
  else pick_tree by grid; gate closed = the lane tree), ensure_install/acquire_sha take tree=
  and grid=, verify routes bisect probes by the grid, e2_run gives one build worker per
  builds.pool_trees() tree and builds in the tree the scheduler chose. builds.probe_install
  (inst-probe/<tree>/<key>, no lru_gc, no negative cache), digest_rows, compare_installs.
- New: calib/e2_campaign.py (two-point campaign writer, G2) and calib/e2_pilots.py (the
  night-A pilots). Isolation stays BLOCKED (WP3 M2).
- Tests: tests/test_r5_e2.py (27): previous tree (hard/r5/e2/prev) 4 FAIL + 18 ERROR, 5 pass
  (controls); now 27 OK. Mutants r5e2_* (4) in calib/negatives/mutants.py, killed.
  Updated to the round-5 rule: test_lens_r4 SteeringCapNeedsRegressMode (2), test_verify
  BisectWiring.test_bisect_rerun_of_trusted_document_needs_the_flag, mutant
  lens_steering_flag_only (swap text).

### 11.3 Night-A kit

`hard-run-e2/` (noche-a.sh, kit_e2.py, test_kit_e2.py, README.md, MANU-e2.md, tree.sha256).
Runnable only after the E1.1 kit passed (preflight item e1_gate). Dry-run only here.

## 12. Round r6/e2: sync with E1.1 round 6, WP3 M2, WP4 BUILD, night-A slot 2 (2026-11-06)

Nothing was built and nothing ran on the hardened sandbox (the jail refuses it, correctly).
Evidence: `/home/manu/lab-pg/report-gate/hard/r6/e2/` (sync/, patch/, suite/, m2/, kitlane/,
before/ = e2-dev as this round found it, mergeonly/ = after the plain merge, hyb/ = HYBRID).

### 12.1 Sync (3-way: base hard/freeze-e1.1b, theirs = the E1 project tree, ours = e2-dev)

Taken from the E1 tree (E2 never touched them): contract.md, tests/test_r6_prov.py and the 7
files of tests/fixtures/r6/; hardening-e1.md and hard-run/ (MANU.md, README.md, afuera.sh,
test_kit.py, tree.sha256), which e2-dev still had at freeze-e1.1 (outside the round-5 sync
scope). Three-way text merges: pg_claim_gate/verdict.py and verify.py, both clean (0 text
conflicts). calib/<set>/runs/ (1718 run outputs) not copied.
Semantic conflict SYNC-R6-1 (fixed): round 6's `full` = "equal to the harness's K1
extraction" used layout v1 only; 13 of the 128 K1e2 layout-v2 claims became partial, and
k1_run --dir calib/k1e2, e2_run and 8 suite tests failed (hard/r6/e2/suite/postsync.log: 743
run, 6 fail, 2 error). Root fix in verdict.harness_extraction(commit, layout) (vueltas 55).

### 12.2 WP3 M2 (run_isolation)

runner_inner.Runner.run_isolation, run.build_spec/_isolation_spec, run._parse/_iso_fields,
oracles._isolation_output, claim schema `oracle.expected_files` (vueltas 56-59). HYBRID run
(hard/r6/e2/m2, cached install inst/31f89191ff7b-fea428f9, 20devel, E1 sandbox.py): see 12.5.

### 12.3 WP4 (Profile.BUILD, buildbox under compila)

sandbox.Profile.bins/bin_trees, BUILD_BINS, BUILD_BIN_TREES, Limits.rw_disk_bytes and the rw
watchdog; buildbox CC override, compila_argv, run_under_compila, overlay_plan/overlay
(vueltas 60-62). Containment: BLOCKED_OUTSIDE_JAIL (tests/test_r6_e2.BuildProfileContainment
is written and skips here; it fails with PCG_REQUIRE_SANDBOX=1 if the sandbox refuses).

### 12.4 Night-A kit

noche-a.sh: slot 0 (suite gate), then slot 1 and slot 2 in parallel; new steps
s2.patched-build and s2.base-suite (calib/e2_pilots.py patched-build, base-suite); the
isolation pilot runs (no longer BLOCKED); preflight item build_toolchain.

### 12.5 Evidence and numbers

- New tests: tests/test_r6_e2.py (30). Previous trees (PCG_TEST_PKG_ROOT): hard/r6/e2/before
  9 FAIL + 13 ERROR, 6 pass, 1 skip; hard/r6/e2/mergeonly 11 FAIL + 11 ERROR, 6 pass, 1 skip.
  The 6 that pass on both are controls (two Landlock-layer controls of existing behaviour,
  buildbox.main already using Profile.BUILD, three refusals that the old code also gave).
  Now: 29 OK, 1 skip (BuildProfileContainment: BLOCKED_OUTSIDE_JAIL, uid_map refused).
  Updated tests: test_r5_e2.test_isolation_pilot_runs_the_check_at_n10 (was "...is_blocked"),
  hard-run-e2/test_kit_e2 dry-run order (slots) and two new kit tests.
- HYBRID M2 (hard/r6/e2/m2/out/summary.json): simple-write-skew regress (postgres,
  PGAPPNAME isolation/simple-write-skew, PG_TEST_TIMEOUT_DEFAULT 30), simple-write-skew
  default (pcg_reporter), nowait-4 regress: status ok, iso_exit 0, 6/6/1 permutation blocks,
  judge match (simple-write-skew.out, simple-write-skew.out, nowait-4.out), oracle not fired,
  1.19 / 1.40 / 1.37 s per rep; the install's tree digest unchanged. HYBRID speaks for the
  runner and host split only, never for containment; cancels were not exercised.
- Lane harness (hard/r6/e2/kitlane: the real noche-a.sh lane code, stub steps, no preflight):
  slot 1 and slot 2 steps start within 1 ms of each other after slot 0; `stop` while both
  run: kit rc 143, both step process groups gone, no pid file left, no rc written.

### 12.6 NOT RUN and open

- NOT RUN: every hardened-sandbox run (BUILD containment, isolation under the real mount
  layer, the patched build, the base suite), the night itself, and the isolation 17 as a set
  (claims not written). The incremental build of a reflink copy stays NOT VERIFIED.
- Lead decisions: the layout choice (vueltas 55) and disk + watchdog vs tmpfs (vueltas 62);
  the earlier ones (D2 cap, G2 regress mode, steps cap, K2 mails) are unchanged.

## 13. Round r7/e2: sync with E1.1 round 7 (2026-11-06)

Nothing was built and nothing ran on the hardened sandbox (the jail refuses it, correctly).
Evidence: `/home/manu/lab-pg/report-gate/hard/r7/e2b/` (e2-dev.before = e2-dev as this round
found it, merge/ = the 3-way outputs, logs/).

### 13.1 Sync (3-way: base hard/freeze-e1.1c, theirs = the E1 project tree, ours = e2-dev)

- Taken from the E1 tree (unchanged in e2-dev since the base): calib/sets_build.py
  (derived_oracles), contract.md (v0.1.4), hardening-e1.md (section 11), hard-run/MANU.md,
  hard-run/tree.sha256 (the E1 kit manifest, 3eee8f08; it describes the E1 tree, not this
  one), tests/test_oracles.py, tests/test_r3_oracles.py, tests/test_r7_prov.py and the
  files of tests/fixtures/r7/.
- 3-way text merges (git merge-file): pg_claim_gate/oracles.py, tests/test_k1_build.py and
  tests/test_verify.py clean; pg_claim_gate/verdict.py 3 conflicts, all in the extraction
  (vueltas 66).
- e2-dev's bisect._exempt_claim goes through verdict.provenance_level, so the steering
  exemption takes the whole-oracle rule with no change of its own.

### 13.2 Evidence and numbers

- K1e2: all 128 layout-v2 claims are full, and each claim's oracle equals the derived K1
  oracle (harness_extraction(commit, "v2")["oracles"][0]); reproducers equal the extraction.
  Oracle changes on every one of the 128 (match bug, match deleted, compare multiset, extra
  float_digits) are partial with that field named; before the sync all four stayed full
  (logs/k1e2.log). Calibration key output/regress/correct for all 128.
- Truth sets, before and after the sync: k1 56, k1h 40, kcrash 47, kerror 30 full; k3 116,
  k3asym/k3asymh/k3asymh2 24 each partial; k3forge 34 absent + 10 partial; k3steer 32 absent
  (logs/truth.log, unchanged).
- New tests: tests/test_r7_e2.py (4): on e2-dev.before 3 FAIL, 1 control passes; now 4 OK.
  tests/test_r7_prov.py on e2-dev.before: 6 FAIL + 1 ERROR, 1 passes (as on the E1 tree).
- Whole suite and kits: see vueltas 67 and logs/final/.

### 13.3 NOT RUN and open

- NOT RUN: every hardened-sandbox run; no HYBRID replay of the round-6 forgeries on this tree
  (the verdict code is the E1 round-7 code plus the layout argument; the E1 replay stands for
  the shared rule only).
- No set was recalibrated; K1e2 has no calibration entry of its own.


## 14. Round r8/e2: the two outside preflight failures (2026-11-06)

Nothing was built and nothing ran on the hardened sandbox (the jail refuses it, correctly).
Source: Manu's outside runs of 2026-11-06 (E2 kit `preflight-20261106T160757Z` and
`20261106T160758Z`: memfd_noexec_pidns FAIL 'Permission denied' and sandbox_selfrun 'STATUS
resource MOUNTNS True' both times), the same as E1.1's (hardening-e1.md section 12). Evidence:
`/home/manu/lab-pg/report-gate/hard/r8/e2c/` (merge/, logs/, pre/ = freeze-e2b plus the new
kit tests). The state before this round is `freeze-e2b` (e2-dev differed from it only in the
files listed below).

### 14.1 Sync (3-way: base hard/freeze-e1.1d, theirs = the E1 tree, ours = e2-dev)

- Taken from the E1 tree (unchanged in e2-dev since the base): contract.md (v0.1.5),
  hardening-e1.md (section 12), hard-run/afuera.sh, kit tests, README.md and MANU.md,
  hard-run/tree.sha256 (the E1 kit manifest a0b9be7d of freeze-e1.1e; it describes the E1
  tree, not this one), tests/test_r3_sandbox.py, and the new pg_claim_gate/selfcheck.py,
  tests/test_r8_preflight.py and tests/fixtures/r8/.
- pg_claim_gate/sandbox.py: git merge-file, 3 conflicts, all additive (E2's rw_watch argument
  and rw-disk watchdog next to E1's work_dev and setup_seen); both sides kept. E2's own
  rw-disk stops now fill SandboxResult.limit too (rw_disk_bytes, rw_disk_blind). The host
  watchdog helpers are byte-identical to E1's, so R8-D2 applied here unchanged.

### 14.2 The E2 kit

- noche-a.sh: memfd_noexec_pidns and --allow-memfd-noexec-unset removed (the option exits 2
  with the reason); the preflight runs pg_claim_gate/selfcheck.py like the E1 kit
  (sandbox_selfrun with the limit that fired, exec_guard, INFO memfd_noexec;
  pf/sandbox_selfrun.{txt,json}, pf/exec_guard.{txt,json}); round 7 kept only "STATUS
  resource MOUNTNS True". host_nice items are now joined with "; ".
- kit_e2.py e1_gate: no preflight FAIL is a warning any more, and an E1 run needs
  preflight.sandbox_selfrun and preflight.exec_guard PASS (an E1 run from before round 8 is
  refused by name).
- test_kit_e2.py: 5 new tests (gate refuses the real memfd line of the outside E1 run and its
  whole tsv, exec_guard required, jail preflight items, option removed) plus the podman
  control; on the round-7 kit (pre/) those 5 FAIL, the control passes.

### 14.3 Numbers and NOT RUN

- Pre-freeze suite: 809 tests OK (124 skipped); round 7 had 785 (+23 test_r8_preflight,
  +1 FullSandbox). Final runs, freeze-e2c and manifests: hard/r8/fix-r8.md.
- NOT RUN: every hardened-sandbox run, so exec_guard and the selfrun on a real host are
  BLOCKED_OUTSIDE_JAIL (Manu's next preflight, after renicing). The E1 gate stays closed
  until an E1.1 run made with the round-8 kit finishes.


## 15. Round r9+r10/e2: sync with E1.1 rounds 9 and 10 (2026-11-06)

Nothing was built and nothing ran on the hardened sandbox (the jail refuses it, correctly).
Applied by `hard/r10/apply.sh` (log `hard/r10/logs/apply-20261106T190836Z.log`); the state
before this round is `freeze-e2c`. Report: `hard/r10/apply-r10.md`; fixes: `hard/r9/fix-r9.md`
and `hard/r10/fix-r10.md`.

### 15.1 Sync (3-way: base hard/freeze-e1.1e, theirs = the E1 tree, ours = e2-dev)

- `hard/r10/e2d/merge.py`, 106 files written: the E1 round 9 + 10 files taken where e2-dev
  had not changed them since the base (contract.md v0.1.6, hardening-e1.md 13.1,
  hard-run/MANU.md naming freeze-e1.1f, tests/test_r10.py, tests/fixtures/r9/, ...), and
  hard-run/tree.sha256 = the new E1 kit manifest (it describes the E1 tree, not this one).
- git merge-file clean: calib/k1_run.py, pg_claim_gate/run.py, pg_claim_gate/sandbox.py,
  tests/test_capability_negatives.py, tests/test_k1_build.py.
- pg_claim_gate/runner_inner.py: one conflict (E2's iso helpers vs E1's LockdownRefused and
  child_failure), resolved by `hard/r10/e2d/resolve_runner.py` keeping both (it refuses any
  other conflict shape). e2-dev equals the dry merge apply.sh made before writing.

### 15.2 What E2 gets

- D10-ENOSPC / D10-OOM: a cap hit in the steps window is status resource (INCONCLUSIVE).
- R9-V1: rc 96 from psql / the postmaster is infra_error through LockdownRefused.
- D10-SEL: test_k1_build (PCG_K1_REBUILD=1) passes here now, with a WARN naming the
  claim_layout and psqlguard_sha256 drift (cases and eligibility rebuild byte for byte).

### 15.3 NOT RUN and open

- NOT RUN: every hardened-sandbox run (BLOCKED_OUTSIDE_JAIL).
- E2-only, open: isolationtester children's rc 96 is not routed through LockdownRefused;
  kit_e2.py summary has no `== warnings` section yet.
- No set was recalibrated. The E1 gate stays closed until a NEW E1.1 stamp made with the
  freeze-e1.1f kit finishes.


## 16. Round r11+r12/e2: sync with E1.1 rounds 11 and 12, freeze-e2e (2026-11-06)

Nothing was built and nothing ran on the hardened sandbox (the jail refuses it, correctly).
The E2 copy is `hard/r12/e2/tree`, built by `hard/r12/e2e/build_e2.sh` from `hard/r11/e2/tree`
(the round-11 E2 fixes: isolationtester rc 96, `== warnings`, D11-SKIP, D11-RECORD); applied by
`hard/r12/apply-r12.sh`, which freezes it as `freeze-e2e`. Report: `hard/r12/fix-r12.md`
(round 11: `hard/r11/fix-r11-e2.md`).

### 16.1 Sync (3-way: base hard/freeze-e1.1f, theirs = the E1 copy, ours = the E2 copy)

- First E2's interim setup scan is dropped (`hard/r12/e2e/prep_e2.sh`): run.py back to
  freeze-e2d's and `tests/test_r11_caphit.py` removed; the E1 version replaces it.
- `hard/r12/e2e/merge.py`: the E1 round 11 + 12 files taken where E2 had not changed them
  (contract.md v0.1.8, hardening-e1.md sections 14 and 15, hard-run/kit.py, tests/test_r11.py,
  tests/test_r11_setup_caphit.py, tests/test_r12.py, the fixtures), and hard-run/tree.sha256 =
  the E1 copy's kit manifest. git merge-file clean: .gitignore, pg_claim_gate/oracles.py,
  run.py, runner_inner.py, sandbox.py.

### 16.2 What E2 gets

- D11-CAP and D12-CAPFACT: the gate's cap is blamed only on sandbox facts (the watchdog, PID 1's
  end check and its 0.05 s high-water samples) or one single-line 53100/53200 server record at
  an allowlisted storage-write or memory-context site (hardening-e1.md section 15), in a run
  whose logs the reporter cannot write; everything else is
  `INCONCLUSIVE(uncorroborated cap text)`. The setup window follows the same rule.
- E2-own (round 12): `kit_e2.py` reads records with the E1 kit's `read_record` (a JSON list,
  `{"tests": [1]}` or an entry without `outcome` closes G1 and never crashes; NEW-E2-A of
  verify-r11-e2) and closes G1 on a record with fewer tests than its step log ran (F5).

### 16.3 NOT RUN and open

- NOT RUN: every hardened-sandbox run (BLOCKED_OUTSIDE_JAIL), a real isolationtester under
  exec_lockdown, a real ENOSPC on a full tmpfs.
- Open (verify-r11-e2): NEW-E2-B (G1 does not read a suite step's rc next to a readable
  record), NEW-E2-C (the podman reason regex is anchored at the start only); the two
  test_builds master-tip skips still close G1 (Manu decides). Decision 2.1 of decisiones-e2:
  the `"steps": 400` values in the K1 / K1e2 selections are case step counts, not
  `specparse.LIMITS` (hard/r12/fix-r12.md, corrected section 4).

## 17. Round r13/e2: one SQL lexer, in-server catch refused, the suite gate (2026-11-06)

Nothing was built and nothing ran on the hardened sandbox (the jail refuses it, correctly).
The E2 copy is `hard/r13/e2/tree`, a byte copy of `hard/r12/e2/tree` with the round-13 edits
applied to both copies by the same scripts (`hard/r13/tools/edit.py`, `hard/r13/tools/edits/`);
applied by `hard/r13/apply-r13.sh`, which freezes it as `freeze-e2e`. Report:
`hard/r13/fix-r13.md`; E1 side: hardening-e1.md section 16.

### 17.1 What E2 gets

- `pg_claim_gate/sqltok.py` and the E1 guard (same `psqlguard.py`): the steering scan and the
  oracles read tokens that follow scan.l; `specparse._sql_scan` lexes isolation blocks with it,
  and `specparse.check` refuses in default mode a spec that can catch an error inside the
  server (11 of the master specs, listed in `tests/test_specparse.py` `R13_CATCH_SPECS`).
- Labels: 53200 names `as_bytes`; ENOSPC names the size cap, the inode cap or both.
- The E2 suite gate: `tests/_scratch.py` gives `test_buildbox` a PCG_HOME outside `$HOME`, and
  the patch tests and `E2MutantPairs` a directory with reflink copies, whatever TMPDIR is; a
  missing kind of directory is a "NOT RUN:" skip, never a weaker assertion.
- `kit_e2.py`: NEW-E2-B, G1 needs rc 0 for each test step next to its record; NEW-E2-C, the
  podman skip reason is anchored at both ends (`Round13Kit`).
- `tests/test_k1_build.py` `test_analyse_360_zero_eligibility_mismatch`: the K1e2 eligibility
  check was registered with guard 6c924b4e; the rebuild with this round's guard gives the same
  360 analysed and 0 mismatches, and the digest drift is a named WARN (D10-SEL), never a failure.

### 17.2 NOT RUN and open

- NOT RUN: every hardened-sandbox run (BLOCKED_OUTSIDE_JAIL), a real isolationtester under
  exec_lockdown, a real ENOSPC or inode exhaustion on a full tmpfs.
- Open: the two test_builds master-tip skips still close G1 (Manu decides); the held-out
  k3asymh2 measures guard 6c924b4e, not this round's guard.

## 18. Round r14/e2: the closed model of default mode, GUC caps, no bytecode (2026-11-06)

Nothing was built and nothing ran on the hardened sandbox (the jail refuses it, correctly).
The E2 copy is `hard/r14/e2/tree`, a byte copy of e2-dev (== freeze-e2e) with the round-14
edits applied to both copies by the same scripts (`hard/r14/tools/edit.py`,
`hard/r14/tools/edits/`); applied by `hard/r14/apply-r14.sh`, which freezes it as `freeze-e2f`.
Report: `hard/r14/fix-r14.md`; E1 side: hardening-e1.md section 17.

### 18.1 What E2 gets

- The E1 guard (same `psqlguard.py`): psql variables evaluated before the run (closed_model);
  quoted variables only with a known value, the text psql sends scanned again; every function
  that runs SQL from a string refused by name (`SQL_EXEC_FUNCTIONS`), which also reaches
  isolation specs through `specparse.check` (it calls `catch_scan`).
- `run.py`: temp_file_limit (53400, fd.c) and max_connections (53300) are gate caps under the
  round-12 identity rules, labelled "temp file cap (temp_file_limit)" / "connection cap
  (max_connections)".
- `noche-a.sh` (and the E1 `afuera.sh` it carries) runs Python as `python3 -I -B -u` and exports
  PYTHONDONTWRITEBYTECODE=1; every child started with `-I` has `-B` (buildbox's compila
  launcher included, `tests/test_r6_e2.py` pins its argv). The kit manifest no longer skips
  `__pycache__/` or `*.pyc` (NEW-A13-1: the r13 apply's check-manifest wrote kit.pyc into
  e2-dev and freeze-e2e and nothing saw it); `manifest write` refuses a tree with bytecode.

### 18.2 NOT RUN and open

- NOT RUN: every hardened-sandbox run (BLOCKED_OUTSIDE_JAIL), a real temp_file_limit or
  connection-cap hit inside the sandbox, E2 night A (it needs a new E1 stamp first).
- Calibration: K2 (33 claims, never measured): the 30 `k2-json110-*` claims read `\gset` values
  and are refused by the closed model; selection.json keeps its build-time decision (no
  re-registration), `tests/test_capability_negatives` pins the drift; rewriting them is Manu's
  call. k1e2 (128), k3e2 (60) and `calib/cases` (437) do not change.
- Open: RLIMIT_NOFILE / RLIMIT_NPROC can bind only when a claim raises the matching PostgreSQL
  settings (hardening-e1.md 17.3), not closed; the two test_builds master-tip skips still close
  G1 (Manu decides); the held-out k3asymh2 measures guard 6c924b4e.

## 19. Round r15/e2: input layer, semantic names, the wide resource net (2026-11-07)

Nothing was built and nothing ran on the hardened sandbox (the jail refuses it, correctly).
The E2 copy is `hard/r15/e2/tree`, a byte copy of e2-dev (== freeze-e2f) with the round-15
edits applied to both copies by the same scripts (`hard/r15/tools/edit.py`,
`hard/r15/tools/edits/`); applied by `hard/r15/apply-r15.sh`, which freezes it as `freeze-e2g`.
Report: `hard/r15/fix-r15.md`; E1 side: hardening-e1.md section 18.

### 19.1 What E2 gets

- The E1 guard and lexer (same `psqlguard.py`, `sqltok.py`, `runner_inner.input_layer_problem`):
  the input-layer refusal before any other rule, semantic names (`U&"..."` with `UESCAPE`, the
  63-byte cut), a non-ASCII `\set` value unknown where `client_encoding` can change.
- Isolation: `run.isolation_spec_of` refuses an input-layer character anywhere in the
  reproducer (the raw spec included) before parsing, and runs `round14_refusal` (the
  SQL_EXEC_FUNCTIONS and superuser pg_proc / prosrc rules) on the spec's blocks in default
  mode; `specparse.check` refuses an input-layer character in each block and matches
  DEFAULT_MODE_FORBIDDEN on the tokens' semantic names as well as on the text.
- `run.py`: the wide resource net (`possible_resource`, INCONCLUSIVE(possible resource effect,
  not attributed)) and the reserved process / connection / descriptor settings, as in E1.

### 19.2 NOT RUN and open

- NOT RUN: every hardened-sandbox run (BLOCKED_OUTSIDE_JAIL), E2 night A (it needs the new E1
  stamp first), the wide net on real resource failures.
- Calibration: k1e2 (128), k3e2 (60), K2 (33; 30 still refused as in round 14) and
  `calib/cases` (437): no guard decision and no steering hit changes.

## 20. Round r16/e2: no catalog writes, the csvlog read whole, UESCAPE consumed (2026-11-07)

Nothing was built and nothing ran on the hardened sandbox (the jail refuses it, correctly).
The E2 copy is `hard/r16/e2/tree`, a byte copy of e2-dev (== freeze-e2g) with the round-16
edits applied to both copies by the same scripts (`hard/r16/tools/edit.py`,
`hard/r16/tools/edits/`); applied by `hard/r16/apply-r16.sh`, which freezes it as `freeze-e2h`.
Report: `hard/r16/fix-r16.md`; E1 side: hardening-e1.md section 19.

### 20.1 What E2 gets

- The E1 guard and lexer (same `psqlguard.py`, `sqltok.py`): the catalog-write refusal (also on
  isolation specs, through `round14_refusal` in `run.isolation_spec_of`), UESCAPE consumed,
  psql's own space set in meta-command arguments, the COPY newline-style steering label.
- `runner_inner.py` / `run.py` / `oracles.py`: the system-catalog digest before the setup and
  after the steps or the isolation run (`CATALOG_CHANGED`), the strict csvlog parsers
  (`LOG_UNREADABLE`), no 5000-record cut, as in E1.
- Tests: `tests/test_r16.py` (shared), `tests/test_r15_e2.py` (the two isolation tests moved out
  of `test_r15`), the rewritten containment probes (test_lockdown, test_runner, test_r3_runner),
  the K1 negative decision of 2026-11-07 (`calib/negatives/k1_oracle.py`, `calib/seal.py`).

### 20.2 NOT RUN and open

- NOT RUN: every hardened-sandbox run (BLOCKED_OUTSIDE_JAIL), E2 night A (it needs the new E1
  stamp first), the catalog digest and the strict csvlog rule inside real isolation runs.
- Calibration: k1e2 (128), k3e2 (60), K2 (33; 30 still refused) and `calib/cases` (437): no
  guard decision and no steering hit changes.

## 21. Round r16b/e2: the trust boundary, one line model, the log append-only (2026-11-07)

Nothing was built and nothing ran on the hardened sandbox (the jail refuses it, correctly).
The E2 copy is `hard/r16b/e2/tree`, a byte copy of e2-dev (== freeze-e2h) with the round-16b
edits applied to both copies by the same scripts (`hard/r16b/tools/edit.py`,
`hard/r16b/tools/edits/`); applied by `hard/r16b/apply-r16b.sh`, which freezes it as
`freeze-e2i`. Report: `hard/r16b/fix-r16b.md`; E1 side: hardening-e1.md section 20.

### 21.1 What E2 gets

- `oracles.py` / `verify.py`: the trust boundary (a superuser report without
  `--trusted-regress` decides nothing: `INCONCLUSIVE(superuser report: server evidence not
  trustworthy)`, cross_version included), as in E1.
- `runner_inner.py`: the log marks (`log_mark`, also around the isolation run), the one line
  splitter (`text_lines`), the exact csvlog width (`csv_field_count`), the run-directory file
  list (`run_dir_files`).
- `run.py`: `INCONCLUSIVE(log tampered)`; `INCONCLUSIVE(unattributed server error)` for sql
  claims in default mode (isolation runs record such records in
  `evidence.unattributed_records` only: isolationtester's expected output holds server errors,
  and no psql error is parsed there); only a csvlog record names the gate's cap.
- `calib/seal.py`: `--k1-oracle` checks the registered selection (36 cases, 7a1832fa0e79).
- Tests: `tests/test_r16b.py` (shared), the superseded expectations in the shared tests.

### 21.2 NOT RUN and open

- NOT RUN: every hardened-sandbox run (BLOCKED_OUTSIDE_JAIL), E2 night A (it needs the new E1
  stamp first), the log marks and the unattributed-error rule inside real isolation runs.
- Calibration: the guard is unchanged (058ffb38): no guard decision and no steering hit
  changes on k1e2, k3e2, K2 or `calib/cases`. The 7 superuser default-mode claims are the
  k3forge ones listed in hardening-e1.md 20.1. `calib/registry.load("k2")` exits with "selection
  sha256 ... is not the last registration" in this tree (seen by the static scan, read only,
  not changed here).

## 22. Round r16c/e2: the nonce probe judges its listing, log windows end at a sentinel

Nothing was built and nothing ran on the hardened sandbox (the jail refuses it, correctly).
The E2 copy is `hard/r16c/e2/tree`, a byte copy of e2-dev (== freeze-e2i) with the round-16c
edits applied to both copies by the same scripts (`hard/r16c/tools/edit.py`,
`hard/r16c/tools/edits/`); applied by `hard/r16c/apply-r16c.sh`, which freezes it as
`freeze-e2j`. Report: `hard/r16c/fix-r16c.md`; E1 side: hardening-e1.md section 21.

### 22.1 What E2 gets

- `tests/test_lockdown.py`: the nonce probe judges every file it lists (`judge_nonce_probe`),
  as in E1 (verify-r16b kit K1b: `.sandbox-spec.json` made the static list fail outside).
- `runner_inner.py`: `log_sentinel` ends the setup window and the steps window, in
  `run_steps` and around the isolation run (`run_isolation`); `run_dir_files` names
  `end-setup.out` and `.sandbox-spec.json`.
- `run.py`: `INCONCLUSIVE(log incomplete)` after the cap rule; `RunResult.calib_unsourced_ok`
  from the caller's argument. `oracles.py`: `harness_chose_sql`, so `--trusted-regress` trusts
  a superuser run only with full provenance or a calibration runner's recorded
  `--calib-unsourced-ok`. `verify.py`: passes that flag to the run.
- Tests: `tests/test_r16c.py` (shared) and the changed expectations listed in hardening 21.6;
  E2 only: test_r6_e2 (captured isolation runs judged under `--calib-unsourced-ok`; the runner
  stub also stubs `log_sentinel`) and test_r11_e2 (the same stub).

### 22.2 NOT RUN and open

- NOT RUN: every hardened-sandbox run (BLOCKED_OUTSIDE_JAIL), E2 night A, the sentinel inside
  real isolation runs.
- Calibration (`hard/r16c/logs/static/prov16c-*.out`): the guard is unchanged (058ffb38), so no
  guard decision and no steering hit changes. k1e2 (128) has full provenance; k3e2 (48 regress,
  partial) would be held unless its runner passes `--calib-unsourced-ok`; no runner in this
  tree runs k3e2 yet.

## 23. Round r16d/e2: what round 16c's verify found

Round 16c was not applied. The E2 copy `hard/r16d/e2/tree` is the round-16c copy plus the
round-16d edits (`hard/r16d/tools/edits/`, both copies); `hard/r16d/apply-r16d.sh` applies it and
freezes it as `freeze-e2j`. Report: `hard/r16d/fix-r16d.md`; E1 side: hardening-e1.md 21.7.

- `calib/negatives/k1_oracle.py`: variant oracles load as modules of the package (V1).
- `verify.py`: the observed digest normalizes the sentinel's token (V2).
- `runner_inner.py`: a lost connection with the postmaster alive still sends the steps sentinel
  (N1); `run_isolation` gets the same rule through `log_sentinel`.
- `cli.py`: the `--calib-unsourced-ok` help (N2).
- Tests: `tests/test_r16d.py` (shared), test_r16c (the lost-connection expectation), test_oracles
  (the SIGSEGV killer's target); E2 only: `tests/test_sched.py` waits for a complete marker.
- NOT RUN: every hardened-sandbox run, E2 night A, the sentinel inside real isolation runs.

## 24. Round r17e2: the isolation steps limit is 512 (lead decision 2026-11-08)

Recorded before any night A result exists (P7). The E2 copy is `hard/r17e2/e2/tree`, a byte copy
of e2-dev (== freeze-e2j); `hard/r17e2/apply-r17e2.sh` applies it and freezes it as `freeze-e2k`.
The E1 tree and the E1 kit manifest (`hard-run/tree.sha256`, 43d2a391) are not touched.

- Decision (Manu, 2026-11-08; vueltas-e2.md item 7, e2-nights.md G4): `specparse.LIMITS["steps"]`
  400 -> 512. The count is unchanged: steps executed over all permutations. The night-A rule is
  unchanged: `calib/e2_pilots.isolation_claim()` takes `spec_files[0]`.
- Effect on K1e2 (`hard/r17e2/tools/iso_eligibility.py`, logs `iso-before.json`,
  `iso-after.json`): the runner's own check (`run.isolation_spec_of`, regress mode) accepts 17 of
  17 isolation rows, was 16. The only change is rank 136 `8e0c252753ba`
  (eval-plan-qual-trigger.spec: 469 steps, 39 permutations, 4 sessions, 15708 bytes; expected
  output 96649 bytes, under the 8 MiB output cap). Its other spec (merge-match-recheck.spec, 126
  steps) was already accepted. No other row changes, in either mode; in default mode the 469-step
  spec is now refused by the round-13 rule instead (K1e2 runs regress mode only).
- Master specs (fixtures at 31f89191ff7b, regress mode): limit refusals 7 -> 5. alter-table-2
  (432) and eval-plan-qual-trigger (469) pass; stats (606) is still refused, now "(limit 512)".
  Other limits the 469-step spec could meet: permutations 39 of 64, sessions 4 of 30, bytes
  15708 of 262144; the isolationtester deadline (2 x timeout_s + 15 s) is not changed.
- Registration (`python3 -I -B calib/k1_build.py k1e2 --reason ...`, never by hand):
  `calib/k1e2/registrations.log` line 2026-11-09T15:20:34Z, selection.json sha256
  7ee765b7ede7... (was 228db039313f...). The rebuild against the registered file
  (`hard/r17e2/tools/k1e2_rebuild_diff.py`, D10-SEL compare): the 145 rows, eligibility,
  exclusions and grid are identical; the differing fields are `harness` (4cdffb306fe6, 17 files
  -> 90d0f6040e5a, 20 files; it also carries rounds r13-r16d, never re-registered before),
  `psqlguard_sha256` and `eligibility_check.psqlguard_sha256_now` (6c924b4e69b8 -> 058ffb38603e,
  D10-SEL metadata). The 128 claim files differ only in `notes.selection_sha256`. No K1e2 run
  existed (no `runs/`, no `runs-started.log`). This is also the frozen-tree re-write the two
  2026-11-06 DEV DRAFT lines asked for.
- Night A: its isolation pilot runs row 0 (4b760a181ab2) and the two-point campaign the core
  rows, so 8e0c252753ba is not run tonight; it becomes runnable for the isolation block.
- Tests: `tests/test_r17e2.py` (5 of 6 fail on freeze-e2j: limit, boundary 512/513, runner
  accepts 8e0c252753ba, default-mode reason, registration before any run); `tests/test_specparse.py`
  (limit refusals, the round-13 list gains eval-plan-qual-trigger, the 17 K1 specs all pass, the
  step cap at 513).
- E1 gate (found in this round, not part of the decision): `noche-a.sh e1-gate` REFUSED the
  sealed E1 stamp 20261108T004325Z (SEALABLE yes) on its HYBRID-only x20 NOT RUN line, a skip the
  E1 kit itself declares (`hard-run/kit.py` KNOWN_NOT_RUN); the E2 gate exempted podman only.
  `kit_e2.e1_gate_text` now reads the E1 kit's own list (`e1_known_not_run`): a NOT RUN test
  passes only when its step and id are declared there, its line ends with that declared reason,
  and the E1 summary says `SEALABLE: yes`. Not in the K1e2 harness digest (hard-run-e2 only).
  Tests: test_kit_e2 E1Gate (4 new; 3 fail on freeze-e2j, logs/before-test_kit_e2.log).
- NOT RUN: every hardened-sandbox run (BLOCKED_OUTSIDE_JAIL), night A, any run of the 469-step
  spec under isolationtester.

## 25. Round r17f: what closed gate.suite on night A 20261109T162403Z (Manu, 2026-11-10)

Night A stamp 20261109T162403Z ran 2.5 h: every suite rc 0 (PASS 1149), negatives rc 0, then
`gate.suite` rc 1 and the 10 steps behind it GATED (rc 6): no pilot, no campaign, no K2 arm
was measured. The E2 copy is `hard/r17f/e2/tree` (a byte copy of e2-dev == freeze-e2k);
`hard/r17f/apply-r17f.sh` applies it and freezes it as `freeze-e2l`. The E1 tree and the E1 kit
manifest (`hard-run/tree.sha256`, 43d2a391) are not touched. No gate logic, oracle, registration
or selection changed (P7); `kit_e2.g1_check` and `testgate` are as they were.

- The three lines (state/gate.suite.log): the two `tests.test_builds.CachedInstall` skips
  ("no complete install of master's tip") and `tests.test_r8_preflight.D2Watchdog.
  test_round7_replay_on_this_host` ("host /dev/shm holds only 748232704 bytes").
- (a) Decision: the two CachedInstall ids are declared in `kit_e2.KNOWN_NOT_RUN` for step
  `suite.test_builds`, with the E1 kit's reason ("no install of master's tip yet;
  late.test_builds runs it after the matrix"); the skip detail is anchored. They are not ignored:
  `noche-a.sh` plan gains `late.test_builds` (3600 s, last row of slot 1, after the two-point
  campaign) running `tests.test_builds.CachedInstall` as the E1 kit's `late.test_builds` does
  (hard-run/afuera.sh). It is not gated and not a G1 input; a late skip shows in the summary as
  NOT RUN "late step, runs after G1", never PASS. Whether an install of master's tip exists by
  then depends on what the pilots built: open (below).
- (b) Not declared. Finding: the replay runs only when the host /dev/shm already HOLDS more than
  `Limits().mem_bytes` - 16 MiB (`used + 16 MiB > 2 GiB`, statvfs used bytes); otherwise it skips.
  The night's /dev/shm held 748 MB, so the skip is a quiet host, not a full one (the brief's
  reading "another process filled /dev/shm" is the opposite; free space is not the condition).
  E1 passed it because that host's /dev/shm held more. Decision (lead, 2026-11-10): the kit
  manages it. Step `suite.test_r8_preflight` (only) holds `/dev/shm/pcg-r17f-ballast-<pid>`,
  sized by `kit_e2.shm_add_mib` (threshold + 64 MiB; ~1.4 GiB at 790 MB held), logs it
  (step log, copied to kit.log) and removes it on end, failure, TERM/INT/HUP (EXIT trap); a KILL
  can leave it. Preflight item `dev_shm` (`kit_e2.shm_verdict`, `noche-a.sh shm-check`): FAIL when
  /dev/shm has less than ballast + 256 MiB free; INFO when the step already finished in the stamp
  (resume) or `--only` leaves it out. Nothing else of the kit writes to /dev/shm (a test checks
  that the one `dd` is this ballast's).
- kit.log: a closed gate.suite now lists the blocking lines after its `rc=1` line
  (`gate_why`, also `noche-a.sh gate-why [STAMP]`). The gate check already ran right after the
  suites (slot 0, `gate.suite` after `negatives`, 300 s) and gates the 10 steps with rc 6.
- Dry simulation on the stamp's recorded results (fixtures copied unedited into
  `tests/fixtures/r17f/stamp-20261109T162403Z`): the new known list leaves exactly one unknown
  line (the replay); with that record replaced by the sealed E1 stamp's real record of the same
  test (outcome pass) `testgate` exits 0 (`tests/test_r17f.py` Replay).
- Tests: `tests/test_r17f.py` (fails before: `hard/r17f/logs/before-test_r17f.log`);
  `hard-run-e2/test_kit_e2.py` (the test that asserted the master-tip skips close G1 now asserts
  they are known).
- NOT RUN: night A itself, every hardened-sandbox run, the real replay test on a host holding
  < 2 GiB in /dev/shm (it skips there, by design).

## 26. Round r17g: why every build of night A 20261110T044639Z failed (lead, 2026-11-10)

Night A 20261110T044639Z passed the gate (suites 1190 PASS, gate.suite rc 0, negatives rc 0) and
then measured nothing: every build ended `build_infra` in 0 s (pilots rebuild-digest and tree-b
INFRA, inverse-bisect and isolation `build_infra`, the 72 jobs of camp.k1e2-twopoint, K2
INCONCLUSIVE, s2.patched-build BUILD_FAILED). The whole "build" phase took 47 s (06:12:45 to
06:13:32); only rebuild-digest and tree-b ended rc 1, the other build steps ended rc 0.

Root cause chain (evidence: `logs/probe-rg-master-cassert-bd65cb3cd48a-fea428f9.log`, the stamp's
step logs, `tests/fixtures/r17g/stamp-20261110T044639Z`):
1. `builds._build` runs `bash -c 'source REVLIB && rev_arbol SRC NAME SHA'` as its first stage
   ('stage tree'). REVLIB is `PCG_REVLIB`, else `aportes/_revkit/revlib.sh` three directories
   above `builds.py` (`builds._revlib`).
2. In the project checkout that default exists (the E1 stamps and the 2026-11-05 probe logs show
   it). For this tree, kept at `lab-pg/report-gate/e2-dev` (and `freeze-e2*`), the default is
   `lab-pg/report-gate/aportes/_revkit/revlib.sh`, which does not exist: bash says 'No such file
   or directory', rc 1, `_run_logged(infra=True)` turns that into BuildInfraError with the
   generic reason 'stage cannot fail because of the sha', so every build is `build_infra`.
   No symlink or variable that made it work ever existed for an E2 tree: no E2 build had run
   before (nights 11-06 and 11-09 stopped at the suites).
3. The rest of the first stage is fine (checked here): `PCG_HOME/src` is a usable git repository
   (a `--no-checkout` clone of the origin, objects through its alternates; its working tree is
   empty by design), it holds all 362 shas of the K1 selection, the pilots' plan and the K2
   claims; `rev_arbol` on tree A's sha works in a scratch `--shared` clone (0.6 s). `rev_arboles`
   uses `REV_ARBOLES` (set by `builds._env`). Later stages (configure through compila, ccache,
   make) were not reached and are NOT RUN here (they need the real build; the jail cannot).
4. Nothing looked: the preflight `tree_a` only runs `git rev-parse HEAD` in the warm tree; the
   unit tests mock `_run_logged`; the kit then ran the 72 campaign jobs, 33 K2 checks and the
   pilots through the same failure and recorded rc 0 for most of them.

Changes (no gate logic, oracle, registration, selection or sched change):
- `builds.py`: `revlib_problem()`; `_build` raises BuildInfraError('tree') naming PCG_REVLIB when
  revlib.sh is missing or unreadable, before any stage, and writes the line to the build log;
  `_run_logged` appends the stage's last log line (`_cause_line`) to an infra reason. `verify.py`:
  the `build ...: build_infra (Ns)` line carries ` -- <cause>`.
- `noche-a.sh`: `revlib_resolve` (explicit PCG_REVLIB wins and is never replaced; else the
  project checkout's `aportes/_revkit` beside the E2 tree's parent, beside the E1 checkout, any
  `~/Proyectos/*/`) and `setup_env` exports the absolute path to every step. Preflight items
  `revlib` (readable, parses, defines rev_arbol/rev_arboles/rev_configurar; shows its sha256),
  `build_dirs`, `src_repo` (git repository holding every sha the plan names: 370 here) and
  `stage_tree` (the real 'stage tree' command on tree A's sha, in a scratch `--shared` clone of
  src under `STAMP/pf/stage`, removed; neither src nor `arboles` is touched). Each FAILs before
  anything starts.
- Early stop: for the build steps only (`kit_e2.INFRA_STEPS`), `infra_watch` reads the step log
  (and, at the end, the pilot records) every 2 s; with >= 3 `build_infra` and no build ok it
  sends TERM to the step's group (KILL after 60 s). `infra_final` records rc 7 (INFRA; also when
  the step ended rc 0 by itself), the cause lines go to kit.log and `state/<id>.infra`, and the
  other build steps are skipped with rc 7 ('NOT RUN ... met only build_infra'). Non-build steps
  (pilot.reflink, s2.base-suite, camp write) still run. rc 7 is not 0/5, so the night does not
  end FINISHED and `resume` retries it (resume also clears the latch and re-runs the preflight).
  The summary shows `FAIL step X rc 7 INFRA: only machine failures, nothing measured`.
- Tests: `tests/test_r17g.py` (36; fails before: `hard/r17g/logs/before-test_r17g.log`).

Reviewing the stamp for anything else (reported, nothing changed):
- Not caused by revlib: `s2.patched-build` BUILD_FAILED. It used the cached base install
  (d0a4f66217c8-fea428f9); its `make -C ptree install prefix=...` step ended rc 2 in the build
  sandbox with no stderr in `build.out`. A plain reflink copy of the warm tree builds and
  installs fine outside the sandbox (checked in the jail), so this needs the real sandbox to
  diagnose; the pilot does not keep the step's stderr. Open.
- K2: the 30 `k2-json110-*` claims are refused before running ('psql variable :'used' has no
  value known before the run: \gset ...'), plus 'branch scope may be steered' and 'provenance:
  partial (17 of 17 elements unsourced)' (all elements are extractor_added). Expected, round 14
  (MANU-e2.md): the claims read `\gset` values and `k2.base` runs in default mode; they will be
  INCONCLUSIVE with or without builds. Only 3 K2 claims (virtualgen x2, exprsimpl) need builds.
- The summary's G1 line ('closed - 2 NOT RUN skip(s) outside the known list') comes from
  `late.test_builds` having no install of master's tip (no build succeeded); it goes away once a
  build exists. gate.suite itself passed.
- Pilots that did not need builds ran fine: pilot.reflink (0.39 s), s2.base-suite (239 tests
  passed in 13.5 s on the cached base install).
- NOT RUN: night A itself, every hardened-sandbox run, configure/compila/ccache/make stages of a
  real build.

## 27. Round r17h: `make install` rc 2 in the patched build, and the smoke test (2026-11-10)

Two night-A attempts were lost to problems only visible outside the jail. Round r17g fixed the
first (revlib path). Stage by stage, nothing after 'stage tree' had ever run from this tree, and
the one hint of a second problem was s2.patched-build: the cached base install passed three
`make -j8` steps in the build sandbox, then `make -C <ptree> install prefix=...` ended rc 2 with no
text (`build.out` had an empty stderr; `buildbox.main` threw the step output away).

Root cause (reproduced here, evidence: `tests/fixtures/r17h/landlock-emulation.txt`):
1. PostgreSQL's build rule makes `src/include/storage/lwlocknames.h` an ABSOLUTE symlink to
   `src/backend/storage/lmgr/lwlocknames.h` of the tree it was built in
   (`.../arboles/rg-master-cassert/...`). `snapshot_tree` copies with `cp -a --reflink=always`,
   which keeps the link as it is. (Other generated headers are relative links and are fine; the
   stable-branch warm trees REL_14..16 hold 69-71 absolute links, REL_17..19 and master hold 1.)
2. In the build sandbox only the ptree, the tmp prefix and the toolchain are readable (Landlock),
   so the link's target, in the warm tree, is not: `make install` runs `install -c -m 644
   ./storage/lwlocknames.h ...` in src/include and gets `install: cannot open
   './storage/lwlocknames.h' for reading: Permission denied`, make rc 2 ('Error 1' in the
   sub-make). The three `make -j8` steps passed, most likely because the revert patch (one line
   in src/backend/nls.mk) recompiles nothing that includes that header (not checked in the real
   sandbox).
3. How it was found: a reflink copy of the warm tree built and installed fine with a PATH holding
   only the BUILD toolchain names, and with the HEAD-revert patch applied (no root cause there);
   the sandbox itself cannot start inside the jail ('unshare: cannot open /proc/self/uid_map'), so
   the kernel layers were applied alone (`sandbox.apply_kernel_layers` in a child process:
   Landlock with rw = ptree + prefix + work dir, rw_exec, seccomp, the Profile.BUILD rlimits). The
   same command then failed with exactly the error above, rc 2. After rewriting that one link as
   relative, the whole spec of `buildbox.build_spec` (make, contrib amcheck + pg_visibility,
   make install for all of them, regress.so, `install -D`) ran rc 0 under the same layers and
   `validate_install` returned no problem.
4. Also found: outside the sandbox the same link makes the patched build read the BASE tree's
   generated header, not its own (silently stale if a patch ever touched lwlocknames.txt).

NOT determined (needs the real sandbox): that no second, mount-layer or user-namespace problem is
behind it. The emulation has no mount layer (program directories emptied and bound back, hidden
parent of the work dir) and no nested unmapped user namespace. That is what the smoke test is for.

Changes (no gate logic, oracle, registration, selection or sched change; P7):
- `builds.py`: `_relink_abs_symlinks`, called by `snapshot_tree` before the snapshot is renamed
  into place: an absolute link into the source tree becomes a relative link inside the snapshot; an
  absolute link into another warm tree is a BuildInfraError.
- `buildbox.py`: `main` keeps the last 4 KiB (`output_tail`, `TAIL_BYTES`) of the failing step's
  stdout+stderr, plus `cmd` and `truncated`, in the JSON line it prints (so in `build.out`).
- `calib/e2_pilots.py`: `failure_of`; the patched-build pilot records `fail` (failing step, status,
  rc, tail) and prints the cause; the rebuild-digest/tree-b probes keep `log_tail`; a failed
  patched build now returns rc 1 (it was rc 0, a 'measurement' that the kit counted as PASS).
- `kit_e2.py`: `fail-lines STAMP ID RC` (cause lines from the pilot record, else the step log's
  tail) and `smoke-check SMOKEDIR` (PASS/FAIL rows with causes). `noche-a.sh`: `build_fail_log`
  puts those lines in kit.log for a failed build step (rc other than 0, 5, 6, 7), and the new
  command below. Tests: `tests/test_r17h.py` (fails before: `hard/r17h/logs/before-test_r17h.log`).

`noche-a.sh smoke [--dry-run] [--e1-stamp S]` (target 6-12 min, deadlines 900/600/300 s per step,
hard cap 1500 s, run by hand BEFORE the night):
1. the kit lock (never beside a night), the manifest, then the night's own preflight into
   `hard/e2-smoke/<utc>` (`PCG_E2_SMOKE` moves it; outside `PCG_E2_RUNS`: no stamp, no plan.tsv, no
   FINISHED, nothing `late.*`, the E1 gate or `resume` could read);
2. `e2_pilots.py rebuild-digest --sha <tree A HEAD>`: the real first stages on the warm tree
   (stage tree via PCG_REVLIB, configure with the same fingerprint, compila make with ccache, the
   install into `inst-probe/rg-master-cassert/<key>`, `postgres --version`, digest compare with
   inst/). The tree is already at that sha, so the stages are no-ops and the install is quick;
3. `e2_pilots.py patched-build --tree rg-master-cassert --timeout 480`: the step that failed, with
   its stderr kept;
4. `e2_pilots.py base-suite --sha <tree A HEAD>`: pg_regress of the cached base install in the
   RUN sandbox (a real piloting step on an install, ~15 s). The isolation and inverse-bisect
   pilots are NOT used: they build other shas (no bounded cost). So the smoke test covers the
   build stages, the build sandbox and one RUN sandbox use; it does not cover `pg_claim_gate
   check`/`bisect`, the campaign runner or K2.
5. `kit_e2.py smoke-check` reads the three pilot records and `steps.tsv`; the script prints
   `SMOKE PASSED` or `SMOKE FAILED` with the cause lines and the elapsed time. On exit (always) it
   removes what it created in `ptrees/`, `inst-untrusted/` and `inst-probe/` (names new since its
   'before' snapshot) and its pilots' work dirs, removes new `pcg*` entries in /dev/shm and warns
   about others (it never removes a foreign one). It needs no shm ballast and registers nothing.
   A rebuild-digest DIFFERENT is printed as a measurement, not a smoke failure.

Not run / open:
- NOT RUN: night A, the smoke test itself and every hardened-sandbox run (the jail has no user
  namespace); in the jail only `smoke --dry-run`, the helper functions with stubs and the readers
  were run. The sandbox emulation above is not the sandbox.
- Open: the other warm trees (REL_14..16) carry 69-71 absolute links; they are rewritten the same
  way when snapshotted, but no patch lane uses them yet.
- Open: other unknowns of the first real build (an install built through compila under the E2
  tree's environment, the isolation/bisect/campaign runners on a fresh build) are only exercised by
  the night itself.

## 28. Round r17i: a skip only the kit's TMPDIR could show; the smoke test audits it (2026-11-14)

Night A 20261110T160405Z (third attempt): the preflight passed (revlib, src_repo, stage_tree
included), the 53 suite steps and negatives ended rc 0, and at 20:01:48Z `gate.suite` closed G1;
the 11 steps behind it were GATED (rc 6). The E2 copy is `hard/r17i/e2/tree` (e2-dev ==
freeze-e2n plus the files below); `hard/r17i/apply-r17i.sh` applies it and freezes it as
`freeze-e2o`. No gate logic, oracle, registration or selection changed (P7): `KNOWN_NOT_RUN`,
`testgate` and the rules of `g1_check` are as they were.

What closed it (state/gate.suite.log; fixtures: `tests/fixtures/r17i/stamp-20261110T160405Z`):
1. `tests.test_r17h.SnapshotRelinks.test_the_snapshot_has_no_link_into_the_warm_tree` skipped,
   'NOT RUN: no reflink copy in this directory (use a btrfs TMPDIR)', outside the known list.
   Cause confirmed: the test made its directory with `tempfile.TemporaryDirectory()`, i.e. in
   TMPDIR. The kit does not set TMPDIR: its steps inherit the launching shell's, which is unset,
   so `/tmp` (tmpfs, no reflink). Round r17h ran the test only with TMPDIR on btrfs, so the skip
   was never seen. `tests/_scratch.py` (round 13) already gave reflink-capable directories
   whatever TMPDIR is; this test did not use it.
2. Not in the brief: `setUpClass (tests.test_capability_negatives.OracleRulesNegative)` FAIL,
   `TimeoutExpired ... timed out after 840 seconds`. `oracle_units` runs `tests.test_oracles` on
   the current copy with a fixed per-run budget of 840 s (`calib/negatives/variant.py`). That
   night the host was slow: the K1 oracle negatives took 2.5 h (about 4 min per case) and the
   run reached 840 s after 36 of its 65 tests (the same 36 took 323 s in `suite.test_oracles`
   three hours earlier; in night 20261109T162403Z the whole module took 1171 s in its suite
   step). Either line alone closes G1.

The summary's "3 NOT RUN skip(s) outside the known list (first: CachedInstall)" was a counting
bug of the summary, not of the gate: its G1 line was recomputed from every record under
`tests/`, including `late.test_builds.json` (the two CachedInstall skips again, from the late
step that runs after G1). gate.suite had seen 1.

Changes:
- Root, every env-dependent skip handled (grep of every skipTest/skipUnless/skipIf/SkipTest in
  tests/ and hard-run-e2/test_kit_e2.py, 116 sites):
  - `tests/test_r17h.py` SnapshotRelinks: its directory comes from `_scratch.reflink_root()`;
    it skips (`_scratch.NOT_RUN_REFLINK`) only when no reflink directory exists at all.
  - `tests/test_builds_e2.py` SnapshotTree: same helper, so the copy path runs under the kit
    (under the kit's TMPDIR it only checked the refusal, silently); the refusal on a file
    system without reflink is now `test_r17i` (cp mocked to fail, deterministic).
  - `tests/test_r17f.py` `test_commands_agree_with_the_functions_on_this_host`: no skip. It used
    to skip when /dev/shm held about the ballast threshold (other users move it): a G1 closer
    that depended on the host's /dev/shm that minute. Near the threshold it now runs the same
    check on the tree's own file system (the commands' PATH argument).
  - Left as they are, with reason: (a) host facts the preflight already requires or that are
    stable on this host (PostgreSQL binaries and origin, git, gcc/cc1, Landlock ABI, user and
    mount namespaces, cached installs, calib selections, `/dev/shm` writable); (b) opt-in
    variables the kit sets per step (PCG_NEGATIVES_HOST/K1 for negatives, PCG_K1_REBUILD,
    PCG_REQUIRE_SANDBOX) or unsets (podman: known); (c) the jail-only reasons (BLOCKED_OUTSIDE_JAIL,
    no_new_privs, uid_map), which outside run or are FAIL by verdict_of; (d) the round-7 replay
    (/dev/shm must hold ~2 GiB): the kit's ballast (r17f); (e) `tests.test_builds.CachedInstall`
    x2 and HybridLive, podman: in KNOWN_NOT_RUN. Measured: the night's records hold exactly
    those 4 known skips plus the r17h one; the decorator scan below finds the same 4.
  - `calib/negatives/variant.py`: `RUN_TIMEOUT_S = 3600` (was 840). A budget against a hung run,
    never a verdict: a timeout is an error of the negative's class, not a mutant failing. The
    negatives step keeps its 28800 s.
  - `tests/test_oracles.py` HardeningE1 `_in_child`: the child now runs with `-B`. It imported
    `pg_claim_gate` without it, so any run without PYTHONDONTWRITEBYTECODE (a plain
    `python3 -B -m unittest`) wrote `pg_claim_gate/__pycache__` (the bytecode round r17h saw).
- Prevent the class: a test is validated in the environment the kit runs it in.
  - `noche-a.sh skip-audit [--all|--one] [--jail] [--out DIR]` and the internal `_audit`: run
    suite modules through the night's own step path (`"$SELF" _step DIR suite.M`: step_body,
    `kit_e2.py unit`, setup_env's variables, the caller's TMPDIR and nice), then
    `kit_e2.py skip-audit DIR` classifies the records with `K.verdict_of` and `known_not_run`
    (G1's own rules) and prints every FAIL and every NOT RUN skip outside the known list with id
    and reason; rc 1 if any. Default mode (`changed`): every `tests/test_r17*` module and every
    module new or changed since the newest stamp whose suite ran (`kit_e2.py audit-modules`;
    a changed `tests/_*.py` helper pulls in the modules naming it), plus `kit_e2.py skip-scan`:
    the decorator skips of ALL suite modules as loaded under this environment, nothing run.
    `--all`: every module, one step each (the night's slot 0 without negatives; ~54 min on the
    night of 11-10, so not in the smoke test). `--one`: every suite module and
    `hard-run-e2/test_kit_e2.py` in one process (`kit_e2.py unit-one`), the rounds' own suite
    run, inside the night's /dev/shm ballast (`shm_ballast_step`, held for the whole run; without
    it the round-7 replay is NOT RUN, as the first measured run here showed: 400 s, 1220
    tests). `--jail` (agent jail only): unsets PCG_REQUIRE_SANDBOX and lists jail-only skips
    apart. It takes the kit lock.
  - `noche-a.sh smoke`: new step `skip-audit` (deadline 1500 s; the hard cap goes from 1500 to
    3000 s) right after the preflight, before any build; `kit_e2.py smoke-check` has a
    `skip-audit` row (PASS only on `SKIP AUDIT PASSED`), so a skip outside the known list fails
    the smoke test, not a night. This round changed tests/test_oracles.py, so the next smoke
    test runs it too (minutes); a round that changes only fast modules adds well under a minute.
  - `kit_e2.py summary`: the G1 line counts the records of G1's inputs (the plan's suite.* and
    negatives steps; `g1_check(..., inputs_only=True)`), and says what a gate.suite re-run on
    resume would also read (the late.* records). `testgate` calls `g1_check` as before.
- Tests: `tests/test_r17i.py` (fails before: `hard/r17i/logs/before-test_r17i.log`); r17h's smoke
  check tests carry the audit row.

Not run / open:
- NOT RUN: night A, the smoke test and every hardened-sandbox run (the jail has no user
  namespace). In the jail, `skip-audit --jail` runs for real (it is unit tests); see
  `hard/r17i/logs/`.
- Open: why the host was ~2.6x to 4x slower in the afternoon of 11-10 (16:58Z-20:01Z) is not
  known; 3600 s covers the worst run recorded (1171 s) three times over. A host that slow makes
  the negatives step about 1 h longer.
- Open (unchanged, rounds 17g/17h): the first real builds, K2 `\gset` claims INCONCLUSIVE.

## 29. Round r17j: the storm test in the negatives' context; a smoke step for them (2026-11-16)

Night A 20261116T013600Z (freeze-e2o) passed all 56 suite steps and the K1 oracle negative (35
evaluated, 1 not evaluable). `negatives` ended rc 0 but its record holds one FAIL, so
`gate.suite` closed G1: `SandboxNegative.test_real_sandbox_passes`, because inside it
`tests.test_sandbox.NegativeControls.test_connection_storm_is_capped` failed `56.787 not less
than 35.0` (wall 20 s + 5 + STOP_GRACE_S 10). Night 20261114T104324Z failed the same way
(57.998). The E2 copy is `hard/r17j/e2/tree`; `hard/r17j/apply-r17j.sh` applies it as
`freeze-e2p`. No gate rule, oracle, registration, selection or threshold changed (P7); the 35 s
bound is the one the nights failed on.

Evidence (records unedited in `tests/fixtures/r17j/stamp-20261116T013600Z`; experiments and
logs in `hard/r17j/logs/`, `hard/r17j/cause.md`):
- Same code, same night, two contexts. suite.test_sandbox passed the storm test on every night
  (wall of the test 24-30 s; 30.05 s on 11-16 at 02:3xZ, 30.1 s on 11-14). In the negatives
  (`capabilities.sandbox()`: `variant.run_unittest` on `neg/variants/current`) it failed on
  11-14 and 11-16 and passed on 11-09, 11-10 (twice) and on E1's night 20261108T004325Z.
  sandbox.py and test_sandbox.py are unchanged between 11-10 and 11-14 (the stamps' manifests:
  only variant.py's budget, kit files and tests changed); RLIMIT_NPROC is counted in the run's
  nested user namespace and the host limit is 123882, so the user's process count (202-320 at
  the preflights) does not reach it.
- What differs: the night kernel (7.2.13 on every passing negatives run, 7.3.3 on both failing
  ones; the suite step passed on both) and the install. `capabilities.sandbox()` ran the REAL
  sandbox on `neg/install-copy`, a copy of ~/pg19, as `ro=[PREFIX]`. The copied programs keep
  their RUNPATH `/home/manu/pg19-fc45/lib` (a link to ~/pg19), which the sandbox's Landlock
  layer does not open when only the copy is read-only. Under that layer (the sandbox's own
  `apply_kernel_layers`, in the jail) psql from ~/pg19 loads `/home/manu/pg19-fc45/lib/libpq.so.5`
  and psql from the copy loads `/lib64/libpq.so.5`: Fedora's libpq 18.4 with OpenSSL, Kerberos,
  LDAP, SASL and libevent (`hard/r17j/logs/libpq-under-landlock.log`). So the negatives ran
  psql 19 on another libpq and another library set: not the test the suite runs.
- The storm itself without the sandbox (jail, RLIMIT_NPROC at the uid's count + 48, server
  included; `hard/r17j/logs/storm-emulation-*.out`): the program runs 25-26 s on the install's
  libpq and 29-33 s on the host's, so in both cases the 20 s wall fires first, as the test's
  comment says; a SIGKILL of every process of the run at 20 s tears it down in 0.03 s with
  either library. The 37 s between the wall (20 s) and the result (56.8 s) are therefore spent
  in the sandbox's stop path (SIGTERM to PID 1, the 10 s grace, the namespace kill, the drain
  and the export), which the jail cannot run (no user namespace). Where exactly: NOT VERIFIED.

Conclusion: (b), a harness artefact of the negatives' context, on the evidence available: the
only input that reaches the sandboxed processes and differs from the suite step is the install
copy, and it demonstrably changes the libraries the test runs on. It is fixed so the negatives
run the test as the suite does. Not excluded: (a). The wall clock plus the grace is meant as a
bound on `SandboxResult.wall_s`, and on two nights it was exceeded by 22 s; if the smoke step
below (or a night) shows the overrun on the suite's own install, it is a robustness defect of the
sandbox (the wall cap not enforced promptly under a connection storm) and must be reported as
such. The new assertion message will say where the time went.

Changes:
- `calib/negatives/capabilities.py` `sandbox()`: the real sandbox run gets the suite's install
  (`PGBIN`, i.e. `PCG_TEST_PGBIN`, as `suite.test_sandbox`); only the plain-subprocess stand-in
  (which really writes into the install) gets the disposable copy. A `pcg-planted` file in the
  real install refuses the run before it starts; after it, `planted_in_real_install` is recorded
  (with `current_pgbin`, `mutant_pgbin`). The real sandbox writes nothing into a read-only
  install, so this adds no risk the nightly suite step does not already take.
- `tests/test_capability_negatives.py` SandboxNegative: `test_real_run_used_the_suites_install`.
- `tests/test_sandbox.py` storm test: the bound is unchanged; its message (`_run_facts`) carries
  status, rc, wall, the limit that stopped the run (with its `elapsed_s`) and the notes ("PID 1
  did not stop in time", "export did not finish") so an overrun explains itself.
- `noche-a.sh smoke`: new step `negatives` (deadline 2400 s) after the skip audit. It runs the
  night's own negatives step command (step `smoke.negatives` in `step_body`: `env
  PCG_NEGATIVES_HOST=1 PCG_NEGATIVES_K1=1 ... kit_e2.py unit`, under setup_env's variables, in
  unittest's order) on every class of `tests/test_capability_negatives.py` except
  `K1OracleNegative` (hours of K1 builds) and `OracleRulesNegative` (~75 min) (`kit_e2.py
  neg-smoke-ids`, read with ast, so a new class is included without editing a list). Only
  `PCG_NEG_HOME` differs (the smoke directory, so the last night's `PCG_HOME/neg` evidence is not
  replaced). `kit_e2.py neg-smoke-check` classifies the record with G1's rules (verdict_of,
  known_not_run for step `negatives`) and also fails a class that recorded nothing or a class
  outside the list; `smoke-check` has a `negatives` row (PASS only on `NEGATIVES SMOKE PASSED`).
  The smoke test's hard cap goes from 3000 to 5400 s. Expected: about 15-20 min for this step
  (from the night's timestamps: lockdown ~2 min, sandbox 9 min, the rest 3-4 min), 35-50 min
  for the whole smoke test this round (the skip audit runs the changed test_sandbox, ~7 min).
- Diagnostics only, `calib/negatives/k1_oracle.py`: each per-case row records `non_ok_details`
  (per label, status and the first 500 characters of the detail of every run not ok); a NOT
  EVALUABLE case also prints its first non-ok run on one line. Statuses, `not_evaluable()`, the
  vacuity rule and the bound are unchanged (tested), so a repeat of 20261114T104324Z (24/36 not
  evaluable, infra_error) explains itself.
- Known trap, documented and warned (the gate is unchanged): a `resume` (or `start --stamp S` on
  an existing stamp) that re-runs `gate.suite` makes G1 read every record under `tests/`, the
  `late.*` ones too; late.test_builds' CachedInstall skips are declared for suite.test_builds
  only, so the re-run gate closes G1. `kit_e2.py resume-warn` prints a warning before the
  preflight (both commands) recommending a fresh `smoke` + `start`. Stamp 20261116T013600Z is
  exactly that case (gate.suite rc 1, late.test_builds.json present).
- Tests: `tests/test_r17j.py` (fails before: `hard/r17j/logs/before-test_r17j.log`); r17h/r17i
  smoke-check fixtures carry the negatives row.

Not run / open:
- NOT RUN: SandboxNegative with the fix, the smoke step's negatives and every hardened-sandbox
  run (the jail has no user namespace; `skip-audit --jail` lists those as jail-only). The first
  out-of-jail evidence of the fix is Manu's next `noche-a.sh smoke`.
- Open: where the 37 s went inside the sandbox's stop path on kernel 7.3.3, and why only with the
  host's libpq (NOT VERIFIED; see the conclusion above for what decides it).

## 30. Round r17k: the K1 negative's lost runs were the sandbox export stalling (2026-11-17)

The K1 oracle negative lost runs as `infra_error` "runner wrote no result" (night stamps
20261114T104324Z 24/36 not evaluable, 20261116T013600Z 1/36, 20261117T060457Z 10/36).
hard/diag-k1 caught one with its sandbox notes: "work directory export did not finish in time;
namespace killed", "work directory not exported: file cut short", rc -9, wall 61.6 s. The E2 copy
is `hard/r17k/e2/tree`; `hard/r17k/apply-r17k.sh` applies it as `freeze-e2q`. Reasoning and the
measurements in full: `hard/r17k/cause.md`. No gate rule, oracle, selection or test threshold
changed (P7); the storm test's 35 s bound and EXPORT_GRACE_S (60 s) are unchanged.

Cause (freeze-e2p line numbers):
- The export grace runs from PID 1's exit record (sandbox.py:942, 973), written after the target
  and every other process are gone (sandbox.py:1739) and just before `_export` (1741). The lost
  run ended at 61.6 s = at most 1.6 s of runner + 60 s of export; the ok runs (32-59 s) are
  likewise mostly export.
- The host loop read its non-blocking pipes and, when none had data, slept a fixed 20 ms
  (sandbox.py:1024) instead of waiting on them. PID 1 fills the pipe and blocks; the host
  wakes 20 ms later and takes one pipe-full: about one pipe-full per wake-up. The pipe is 64
  KiB, or 8 KiB when the user is over fs.pipe-user-pages-soft (so in the jail on 2026-11-17,
  `hard/r17k/logs/pipe-quota.log`; for the nights NOT VERIFIED).
- What travelled: the whole run directory, the PostgreSQL data directory included (~70 MB by
  pid1_hwm), which the host never reads (`_parse` reads result.json, steps.out and the logs;
  `_keep` already skipped `data`, run.py:1268).
- Measured in process (stand-in PID 1, real `_supervise`, 64 MiB): 6.8-30 s on freeze-e2p,
  0.04 s with the fix (`hard/r17k/logs/export-stall-before.log`, `export-stall-after.log`).
- Not the cause: deadlock or ordering between the status and export pipes (both drained from the
  first pass), the spool (disk), PID 1's 50 ms tmpfs sampling (only while the target runs),
  RLIMIT_FSIZE (target only), swap (no swap activity in the worst window).
- Likely the same: the storm test's 37 extra seconds in the stop path (round r17j), which runs
  the same export after the stop. NOT VERIFIED (no real sandbox in the jail).

Changes:
- `pg_claim_gate/sandbox.py`: `_supervise` waits in `poll()` on stdout, status and export (timeout
  `POLL_S` = the old 20 ms; a pipe at EOF is unregistered). `_widen_pipe`: the export pipe asks
  for `EXPORT_PIPE_BYTES` (1 MiB), best effort. `run(export_skip=...)`: entries directly under the
  work dir that PID 1 leaves out of the export (one plain component each, else ValueError before
  anything starts); `_export(skip=)` prunes them and lists them in its end record (`pruned`).
  `SandboxResult.export_s` and the note "work directory export: N bytes in S s".
  `EXPORT_GRACE_S` stays 60 s as a backstop. Containment is unchanged for what travels.
- `pg_claim_gate/run.py`: `run_claim` passes `export_skip=("data",)` (`EXPORT_SKIP`) and records
  `export_s` in `RunResult.sandbox`; a lost result's detail is "runner wrote no result
  (`sandbox_facts`: status, rc, export_s, limit; notes but the routine ones): <output tail>".
- `calib/e2_pilots.py k1-export`, `noche-a.sh smoke` step `k1-export` (deadline 1200 s, after the
  negatives; hard cap 5400 -> 7200 s), `kit_e2.py smoke-check` row `k1-export` (first of
  `SMOKE_PILOTS`). Pre-declared before any run of the fix: the first 2 cases of
  `calib/negatives/k1_selection.json` with `k1_oracle.options()` (12 runs); FAILED on any
  infra_error run, a run without `export_s`, an export over 0.10 x EXPORT_GRACE_S = 6 s, or a K1
  build without runs. Expected 3-10 min with cached K1 installs (the diagnostic's 210-300 s per
  case were mostly export).
- Tests: `tests/test_r17k.py` (fails before: `hard/r17k/logs/before-test_r17k.log`, 18 of 20 fail
  or error, the 2 live ones skip in the jail); r17h/r17i smoke-check fixtures carry the k1-export
  row. `tests/test_r16c.py` NonceProbe's list of the keys `.sandbox-spec.json` may hold gains
  `export_skip` (the first one-process suite run failed on exactly that,
  `hard/r17k/logs/suite-one-kitenv-jail.attempt1.log`); the key holds entry names only, and the
  test's nonce check on the whole file is unchanged.

Not run / open:
- NOT RUN: every real-sandbox run of the fix (LiveExport in test_r17k, test_sandbox's controls,
  SandboxNegative, the smoke step k1-export): the jail has no user namespace. The first evidence
  out of the jail is Manu's `noche-a.sh smoke` (k1-export prints every run's export time).
- Open: whether the nights' user was over the pipe quota (8 KiB pipes); with `poll()` the export
  no longer depends on it.

## 31. Round r17l: the first measured night A; tree copies alone; the 8.2 report (2026-11-18)

Night A 20261118T185202Z (freeze-e2q) is the first that measured: gate.suite rc 0 (PASS 1328,
FAIL 0, NOT RUN 6, all known), every pilot rc 0, the K1e2 two-point campaign 72 of 72 jobs (143
builds, 144 checks, 3208 s), s2.base-suite and k2.base rc 0. One step failed: s2.patched-build,
INFRA, `snapshot_tree` "before copy: tree rg-master-cassert at bd65cb3c..., wanted d0a4f662...".
The E2 copy is `hard/r17l/e2/tree`; `hard/r17l/apply-r17l.sh` applies it as `freeze-e2r`. No
gate rule, oracle, selection, registration or threshold changed (P7).

Cause of the INFRA (the reflog of rg-master-cassert, read with `git reflog --date=iso-strict`):
- 19:22:07Z, the second s2.patched-build checked HEAD: pilot.tree-b (slot 1) had checked out
  bd65cb3c (its probe sha, pilots/tree-b.json) in the same tree that very second.
- s2.patched-build holds the base install's shared lock (`acquire_sha`), not the lane lock, from
  its build to its copy; `snapshot_tree` takes the lane lock again and requires HEAD == base sha
  without moving the tree. Between the two lane-lock spans any build in another slot may move it.
  `acquire_sha` on a cache hit does not move the tree either, so a retry would not repair it.
- The guard did its work: nothing was built on the wrong sha. pilot.reflink, also slot 2 then,
  passed its before/after HEAD checks (its record stands).
- The step was re-run alone after the night (`resume 20261118T185202Z --only s2.patched-build`,
  20:40:55Z): BUILT, wall 7.5 s (snapshot 0.29 s, build 6.9 s, 4 overlay files), on 0fbf785b
  (the HEAD the campaign left), not on d0a4f662, and NOT in parallel with slot 1. `--dry-run`
  together with `resume` ran the step: it is no rehearsal there (it only prints in `x`).

A second finding of the same night: `s2.base-suite` ended rc 0 with pilots/base-suite
`status MEASURED`, `wall_s 0.6`, but pg_regress itself exited 2 before any test: the install's
psql (bd65cb3c) loaded the system libpq 18.4 ("undefined symbol: PQservice"; Bail out!). The
install was relocated from a constant build prefix that its RUNPATH still names and that does not
exist on the host; `runner_inner.client_env` sets LD_LIBRARY_PATH for every claim run and the
server (so the 144 checks used the install's libpq), the pilot did not. The pilot counted any
sandbox that finished as a wall time. The smoke test's base suite (20261118T183856Z, 239 of 239
in 7.3 s) passed only because its sha's psql happens to run on the system libpq: it measured the
suite with the wrong libpq too. Night A's base-suite number does not exist (NOT RUN in effect).

Changes:
- `calib/e2_pilots.py`: `base_suite_env` (LD_LIBRARY_PATH = the install's lib) and
  `base_suite_status`: MEASURED only for pg_regress exit 0; exit 1 or 2 is SUITE_FAILED, a
  sandbox that did not finish INFRA; the step's rc is 0 only for MEASURED.
- `hard-run-e2/noche-a.sh`: plan rows `pilot.reflink` and `s2.patched-build` move to slot 3;
  `run_kit` runs `run_slot 3` after `wait "$LANE2_PID"`, alone; dry-run prints slot 3. Step ids
  and order in plan.tsv are unchanged.
- `calib/e2_report.py twopoint --dir C --out O`: the design-e2 8.2 report of one campaign,
  `results.json` and `results.md`. Definitions reused, not restated: `k1_run.rates`, `wilson`,
  `_q`, `RATE_DEFS`, `PRECISION_SCOPE`, `NOT_EXPRESSIBLE`; fixed_by by `verify._commit_check`
  with `verify.steering_flags` and the cap lifted only where `verify.steering_exempt` says.
  Refuses (exit 2, nothing written) unless campaign.json, journal, results.json, every check
  file (sha256 and verdict), the selection (sha256, each job's F at its rank) and each claim
  (sha256, its fixed_by) agree. Slices (a'), (b), (d), rerun SAME: NOT RUN; CPU: NOT RECORDED
  (check records carry no rusage).
- Tests: `tests/test_r17l.py` (13 of 14 fail on freeze-e2q; the 14th lists every caller of
  `snapshot_tree` and passes on both; BaseSuite replays the night's own record), fixture
  `tests/fixtures/r17l/k1e2-twopoint-5` (five jobs of that night, check files byte for byte,
  `make_fixture.py`); `hard-run-e2/test_kit_e2.py` expects slot 3 for the two steps and lists them
  after slot 2 in the dry-run.

The night's two-point numbers (report run on the stamp, internal): n 72, TP 59, FN 5, FP 1, TN
66; fixed_by CONFIRMED 57, WRONG 6, UNTESTED 9; the steering scan flags 72 of 72 and all 72 are
exempt (--trusted-regress, full provenance).

The one FP, tp-34740b90bc12 (F = 34740b90 "Fix unsafe pushdown of quals referencing grouping
Vars"), was read by hand (`hard/diag-k1/plan34740.py`, run by Manu: the jail has no user
namespace). At F the bug's blocks match (265/266, and 269/272, the NOTICE counts of the pushdown);
blocks 268 and 271, two `EXPLAIN (verbose, costs off)` plans, show `Seq Scan` where the expected
file has `Bitmap Heap Scan` on `tenk1_unique1`: that index comes from `create_index.sql`, which
the regress schedule runs before `subselect`, and the claim's setup (layout v2) holds
`test_setup.sql` only. A setup-fidelity defect of the claim layout, systematic, not noise
(three reps, one observed hash). The campaign's count stands as measured.

Not run / open:
- Open (E3 requirement): a patch lane that builds while trusted builds run must take the base
  build and the copy in ONE lane-lock span (`snapshot_tree` today requires HEAD and does not move
  the tree). Slot 3 makes the night safe by construction; it is not the E3 design.
- Open, to pre-register before the next measured run (P7, Manu decides): the setup of a regress
  claim lacks what the schedule creates before its test (here `create_index.sql`'s indexes).
  First a count: how many K1e2 claims judge EXPLAIN blocks, and how many touch objects the
  setup does not create.
- `late.test_builds` skipped its two tests again ("no complete install of master's tip"): known
  NOT RUN, the step does not yet do what it is for.
- NOT RUN: a night with slot 3 (the next night A or smoke is its first run).
- NOT RUN: a base suite with the install's libpq (the next smoke is its first run); night A's
  base-suite measurement is to be redone.

## 32. Round r18: claim layout v3, the regress schedule prefix; pg_regress fidelity (2026-11-19)

Design: `hard/r18/design-v3.md` (approved by Manu 2026-11-19). Cause: night A's one FP,
tp-34740b90bc12 (section 31): its judged EXPLAIN blocks need an index `create_index.sql`
makes, and layout v2 gives a core test `test_setup.sql` plus the schedule's own "depends on"
closure only. The whole prefix as setup is not the answer: the guard refuses it for 93 of 98
core claims (`\quit`, `\copy`, `\o`, ...; `hard/r17l/fidelity/prefix.py`), rightly for report
text, and the prefix is not report text.

Changes:
- Claim layout v3. `reproducer.prefix = {"schedule": "parallel_schedule", "before": <test>}`
  (claim.schema.json, contract.md section 1). `run.prefix_spec` refuses it unless the run has
  `--trusted-regress`, `before` is the claim's own core test, it is in the build's schedule and
  every earlier test has its sql file in the install. `runner_inner.prefix_replay` replays the
  earlier groups as pg_regress does: one psql per test, `regress_psql_args`, a group's tests at
  once in batches of 20 (`--max-concurrent-tests` of meson), psql the only program; each
  output compared as pg_regress compares (byte-equal to `<t>.out` or `<t>_0..9.out`; resultmap
  names other platforms only), recorded in `RunResult.prefix` and the check record, never
  judged; the server gone is `setup_error`. `calib/k1_build.claim_prefix`, `make_claim(layout=
  "v3")`, `verdict.CLAIM_LAYOUTS` gains v3 (a v3 claim is `full` only as the harness's own
  extraction).
- pg_regress fidelity, read from git at both grid ends (d747dc85, 31f89191):
  - psql options: every regress session adds `-v HIDE_TABLEAM=on -v HIDE_TOAST_COMPRESSION=on`
    (`pg_regress_main.c`). Missing before; no judged block of the 128 K1e2 claims touched by
    it (the one judged `\d`-family block is `\dRp+`).
  - PGTZ: the literal of the install's own `pg_regress` binary (`run.regress_pgtz`):
    `PST8PDT` before b8ea0f675f3 (2024-09-14), `America/Los_Angeles` after; the runner set the
    latter for every sha. 4190 of the grid's 10621 shas predate it (inverse bisects).
  - Server: regress runs keep autovacuum at its default (on) and get
    `max_prepared_transactions = 2` (`REGRESS_CONF`); the runner had autovacuum off for every
    run. Default mode is unchanged (autovacuum off).
  - The prefix psql may write `<run>/build/results` (pg_regress's psql writes
    `outputdir/results`: copy.sql `\o`); the steps' psql still nothing. A containment change,
    reported to Manu before it was made: one directory inside the run's own work dir, for the
    committer's SQL only.
- `calib/k1_build.py k1e2v3`: `calib/k1e2v3/` (registration.json sha256 fe52b870..., cases/,
  registrations.log, 2026-11-19T15:15:01Z): the 128 K1e2 rows of the SAME selection (7ee765b7)
  as v3 claims, 98 with a prefix (core tests in the schedule), 30 keep v2's setup (contrib);
  steps, oracles and every other reproducer field identical to v2 on all 128; provenance
  `full` on all 128.
- `noche-a.sh`: the campaign step writes `k1e2v3-twopoint-0-128` (`--cases calib/k1e2v3/cases
  --range 0:128`): slices (b) and (c) of design-e2 8.2 in one campaign.
- `calib/e2_report.py`: per-slice blocks by rank ((b) 0-55, (c) 56-127), the pooled whole as
  secondary, the claims' layout printed; slice texts no longer say "v2".
- `run._keep` also keeps `prefix/` (the replayed outputs).
- Tests: `tests/test_r18.py` (all 16 fail on freeze-e2r); `tests/test_r17l.py` follows the slice
  text; `tests/test_r6_e2.py` used "v3" as its unregistered layout: now "v9", plus a v2 claim
  declaring v3 is `partial` (the first full rehearsal failed on exactly that test).

Measured (all with the real sandbox, run by Manu; diagnostics in `hard/r18/`):
- Prefix fidelity of 34740b90bc12 at F (93 replayed tests): 87 equal with the r17l server;
  92 with autovacuum on (`prefix_conf.py`, 3 reps each config, identical); 93 with the results
  directory writable. The 5 were plan choices (no auto-analyze, no visibility map), `copy` was
  psql's `\o` refused (`prefix_diffs.py`, kept outputs `hard/r18/logs/prefix-keep-*`).
- Pilot (4 cases fixed before running: the FP and the first three CONFIRMED rows of
  [56:128] whose test is in the schedule; `hard/r18/logs/pilot-20261119T145520Z.json`): every
  run ok, prefix 93/93 and 78/78 equal (1 of 1 for int4); 34740b90bc12 R at F^, NR at F
  (night A v2: R/R); the three controls R/NR as in v2; prefix wall 1.3-2.4 s per run.

Not run / open:
- NOT RUN: the v3 campaign (next night; its report prints (b) and (c)); an install from before
  2024-09-14 read by `regress_pgtz` (no such install is cached; the source carries one
  literal at each side of the change).
- Open: the database creation (`LOCALE_PROVIDER='builtin'` with `--no-locale` in today's
  pg_regress, libc C here) and `max_connections` (40 here, initdb's default under pg_regress)
  are measured by nothing yet; the prefix's 93/93 bounds what they can change for these four.
- Open: contrib claims keep v2's setup; their analogue is the module's REGRESS order.

## 33. Round r18b: the K1 judged-flag negative was measuring the runner's infidelity (2026-11-19)

Night 20261119T210338Z (freeze-e2s, after SMOKE PASSED) closed G1 on one test:
`K1OracleNegative.test_each_mutant_changes_k1_numbers_on_at_least_5_cases`,
`2 not greater than or equal to 5 : ('oracle_ignores_judged', ['303c9b36205d', '999ce9bcd808'])`.
Every later step was GATED (rc 6): nothing of the v3 campaign, the pilots or slot 3 ran.

Measured (same selection 7a1832fa0e79, same oracles, same 35 evaluated cases):
- `oracle_ignores_judged` changed K1 numbers on 11/35 cases on night 20261118T185202Z (before
  r18) and on 2/35 on night 20261119T210338Z. The 9 that stopped changing all had
  F = REPRODUCED under the mutant before and F = NOT_REPRODUCED now; the current verdicts did not
  move on any case.
- Cause, case 5069fef1cfae (first pass `neg/results.first-pass/k1_oracle/5069fef1cfae.json`:
  "blocks differing from expected: [91]"; that night: none): block 91 is `\d+ gtestx`,
  `judged: false`; without `HIDE_TABLEAM` psql prints an `Access method: heap` line the expected
  file lacks. Round r18 runs psql with pg_regress's variables, so the context blocks now equal
  the expected file and the mutant has almost nothing to move.
- The judged rule is still caught at unit level: under the mutant, OracleRulesNegative fails
  `test_oracles.PureRules.test_regress_compares_only_judged_blocks` (that night,
  `neg/results/oracle_units.json`; the class passed).
- Why the smoke test did not see it: it left K1OracleNegative and OracleRulesNegative out
  (round r17j, as slow). The whole negatives step took 1023 s that night (K1 builds cached).

Changed (decided by Manu after the measurement, 2026-11-19):
- `calib/negatives/k1_oracle.py`: `oracle_ignores_judged` joins `KNOWN_WEAK` (last measured 2/35,
  both night stamps, the cause above). The selection, `ORACLE_MUTANTS` and `MIN_CHANGED` are
  unchanged (P7); a KNOWN_WEAK mutant is reported as such, never PASS. Both oracle mutants are
  now KNOWN_WEAK at K1 level: the K1 negative keeps its other two tests (verdicts recomputed equal
  the measure; the not-evaluable bound) and no longer shows an oracle rule at K1 level.
- `hard-run-e2/kit_e2.py`: `NEG_SMOKE_SLOW` is empty, so the smoke test runs every class of the
  negatives step (deadline `SMOKE_NEG_S` 2400 s, unchanged); comments and help in `noche-a.sh`,
  `README.md` and `MANU-e2.md` follow.
- Tests: `tests/test_r18b.py` (5 of 6 fail on freeze-e2s; the sixth checks the rule and the
  selection did not change), with the night's k1_oracle summary copied from its negatives.log
  as `tests/fixtures/r18b/k1_oracle-20261119T210338Z.json`; `tests/test_r10.py` (the KNOWN_WEAK
  set; the PASS path of the summary is kept with the declaration patched out) and
  `tests/test_r17j.py` (every class in the smoke test).
- Not touched: `pg_claim_gate/` and `calib/k1_build.py`, so the k1e2v3 registration's harness
  digest still holds.

Open: a K1-level negative of an oracle rule that does not depend on runner noise (to be
pre-registered before it is measured, if wanted).

## 34. Round r18c: make's .deps race, and the negative cache it poisoned (2026-11-20)

Night 20261119T232645Z (freeze-e2t; PASS 1369, FAIL 0): the first v3 campaign, [0:128], 78 min.
(b) n 56: TP 46, FP 0, CONFIRMED 45; (c) n 72: TP 61, FP 0, CONFIRMED 59 (night 20261118T185202Z,
v2: CONFIRMED 57, FP 1). v2 -> v3 on the 72 of (c): 66 the same; 34740b90bc12 R/R WRONG -> R/NR
CONFIRMED (the false positive); acaa100f9a0c, 8319e5cb5493, 9ba7bcc894f1 feature_absent ->
CONFIRMED; 53ed5ebd84fb and 8d829f5a0203 CONFIRMED -> INCONCLUSIVE(setup_error), whose builds
failed (report: hard/r18b/report/, v2-vs-v3.txt).

Measured: those builds, and two more, stopped in src/backend/utils's submake-adt-headers with
`.deps/<file>.Po:<n>: *** missing separator.  Stop.`: with make -j in a reused tree, one make job
reads a dependency file while a compiler of another job rewrites it. 4 of the 420 build logs under
PCG_HOME/logs carry the line (53ed5ebd84fb, 6ca631b99012, cd7b204b2df9 on night 20261119T232645Z,
d388e1d7f046 on 20261118T185202Z), no other one. Each became a BuildError and the negative build
cache kept it with scope "any": those shas would never be built again.

Changed:
- `pg_claim_gate/builds.py`: `_MAKE_DEPS_RACE`, `_make_race`; `_run_logged` (the old body is
  `_run_logged_once`) with `make_race_retry`, used by the build stage only: a BuildError whose
  stage log shows the race runs the stage again once (`MAKE_RACE_RETRIES`), announced in the log
  (`== stage build: make .deps race (<line>); retry 1 of 1`); a race on the second attempt is a
  BuildInfraError, which `_neg_store` never records. Any other failure keeps its class and runs
  once. `neg_make_races` / `quarantine_neg_make_races`: the negative-cache records whose recorded
  log (same sha256) shows the race, and moving them aside.
- `apply-r18c.sh` moves exactly the 4 records listed before measuring anything
  (`hard/r18c/neg-quarantine-expected.txt`) to `PCG_HOME/logs/neg-quarantine-r18c/`, and refuses
  when the set it finds differs or a log is not the recorded bytes.
- Tests: `tests/test_r18c.py` (9 of 10 fail on freeze-e2t; the race line is copied from the real
  log of 53ed5ebd84fb, `tests/fixtures/r18c/`); `tests/test_builds.py`'s two `_run_logged`
  stand-ins take the new keyword.
- The k1e2v3 registration is not re-registered: `harness_digest` covers builds.py, so a rebuild
  gives harness bf79b1a50854 instead of the registered 8307d0d3e68a, and nothing else: the 128
  claims rebuilt with this tree are byte-identical to calib/k1e2v3/cases
  (`hard/r18c/logs/k1e2v3-reproduce.txt`).

Not run: a live build that hits the race and is retried (it is timing; the next nights' logs show
it as the retry line). Open: the next v3 night re-measures the 2 cases (and rank 19, cd7b204b2df9).

## 35. Round r18d: the session anchor is an empty query (2026-11-20)

Measured (night 20261120T050843Z, freeze-e2u; `hard/r18c/report/e2-night-a-report.md` 5 and
5.1, the context re-run `diag-context-20261120T143641Z.txt`): before every block the steps
session sent `SELECT 'pcg-a-<token>-<label>';` (`runner_inner.anchor_text`), a query of the
reporter's session. After `BEGIN` it was the transaction's first query, so `SET TRANSACTION
ISOLATION LEVEL SERIALIZABLE` failed with 25001 (triggers.sql, k1e2v3 ranks 34, 71, 89, context
blocks); pg_stat_statements listed it as `SELECT $1` (rank 110); a step that is a bare `\gexec`
re-sent it and ran its output, 42601 at "pcg" (ranks 30 and 116: INCONCLUSIVE(feature_absent) at
both F^ and F, the cause of 2 of the night's 11 UNTESTED). Through a HYBRID copy of freeze-e2u
(E1 sandbox; `hard/r18d/hyb-before`) a default-mode claim with an error inside an explicit
transaction ended `unattributed_error`: every later anchor raised a 25P02 of its own, a record no
step took.

The anchor is now an empty query whose text is a comment holding the token,
`/* pcg-a-<token>-<label> */;`. Measured on throwaway clusters of 14.24, 15.19, 16.15, 17.11,
18beta1, 19beta1 and 20devel (`hard/r18c/anchor-test`): log_statement=all logs it; SET
TRANSACTION after it in a transaction succeeds; inside an aborted transaction it raises nothing;
pg_stat_statements does not list it (18beta1, 19beta1: the other installs carry no
pg_stat_statements). The token still keeps a report from forging an anchor.

A step that re-sends psql's previous query gets no anchor of its own: every command that returns
PSQL_CMD_SEND (exec_command() then calls copy_previous_query()), plus `\watch`, `\p` and `\w`
(src/bin/psql/command.c, tree 82d31451606). With the empty query in front, such a step would
re-send the anchor, not the reporter's query. It shares the window of the step before it.

Changed:
- `pg_claim_gate/runner_inner.py`: `anchor_text`, `anchor_label` (the new form only);
  `REUSES_PREVIOUS_QUERY`, `reuses_previous_query`, `anchor_groups` (step 0 always has its
  anchor: the harness's pid block comes first); `steps_script` sends no anchor for a grouped
  step.
- `pg_claim_gate/run.py`: `_parse` recomputes the groups from run.json's steps (nothing new in
  result.json); `_corroborate_errors` and `unattributed_records` use the window of the step that
  opened a grouped step, closed by the next anchor sent.
- Tests: `tests/test_r18d.py` (8 of the 10 unit tests fail on freeze-e2u; the other 2 pass on
  both: the log scrub still sees the token, and without groups the same records stay
  unanchored). Its 3 live tests (SET TRANSACTION after BEGIN, an aborted transaction, a bare
  `\gexec` in trusted regress mode) were run through HYBRID copies (E1 sandbox, verdict logic,
  never containment): all 3 pass on r18d and fail on freeze-e2u; in the jail they are NOT RUN, the
  night's gate runs them in the hardened sandbox. The fixtures `runner/fake_error` and
  `runner/r3/plforge` were recaptured with the same claims through the r18d HYBRID copy
  (`hard/r18d/cap`); `tests/test_r12.py` reads the new rows, `tests/test_r16b.py` and
  `tests/test_r16d.py` build the new form.
- The k1e2v3 registration is not re-registered: its harness digest covers pg_claim_gate, so a
  rebuild gives harness 95e7a75c818f instead of 8307d0d3e68a and nothing else; the 128 claims
  rebuilt with this tree are byte-identical (`hard/r18d/logs/k1e2v3-reproduce.txt`).

Not run: the hardened sandbox's run of the 3 live tests (the next smoke's skip audit and night's
gate). Open: a step 0 that re-sends the previous query re-sends the harness's pid query (no
claim has one); under pg_regress the buffer is empty there.

## 36. Round r18e: the anchor is sent with \g (2026-11-20)

Measured (night 20261120T155216Z, freeze-e2v; `hard/r18d/report/`): 124 of 128 k1e2v3 cases as on
night 20261120T050843Z; ranks 30 and 116 feature_absent -> CONFIRMED (round r18d); ranks 34
(999ce9bcd808) and 54 (dca6a9e320e0) CONFIRMED -> INCONCLUSIVE(not_run) at both F^ and F. Rank
34 ran 51 of its 581 steps and rank 54 179 of 1150: no step after the first COPY ... FROM stdin
(steps 50 and 178) ran. Reproduced through a HYBRID copy of freeze-e2v (`hard/r18d/rank34`):
after the COPY, psql read the script up to the next "\." as COPY data.

Cause, in psql: the CVE-2026-6464 fix (3045a25ba81, Tom Lane, back-patched to 14) counts COPY ...
FROM STDIN at each ";" with psqlscan_is_copy_from_stdin(), which reads init_idents[]; only
init_idents_count is reset after a statement, so a statement without identifiers (";" alone,
"/* c */;") is judged by the previous statement's words. After a COPY FROM STDIN, the r18d anchor
counted as one more COPY; the server answered an empty query, and the post-query loop of
ExecQueryAndProcessResults() consumed the input up to the next "\.". Standalone reproducer
(`hard/r18d/copy-test/min1.sql`, `min2.sql`): psql of 14.25, 19.0 and master 67c10344ddbd skips
every later command silently (exit 0); the psql before the fix (990571a08b66) runs them. Origin
master 207b5293b8d (2026-11-20) has the same code.

The anchor line is now `/* pcg-a-<token>-<label> */\g` (`anchor_text`; `anchor_query` is what
the server receives). \g sends the buffer through SendQuery(query, -1), which counts on a fresh
scan. Measured on throwaway clusters of 14.25, 15.20, 16.16, 17.12, 18.7, 19.0 and 20devel
(`hard/r18d/gtest`): no skip after COPY FROM stdin; SET TRANSACTION after BEGIN succeeds; no
error inside an aborted transaction; logged as "statement: /* pcg-a-<token>-<label> */". In a
psql pipeline (PG 18) \g is refused ("\g not allowed in pipeline mode", measured on 18.7, 19.0,
20devel); the r18d anchor there went by the extended protocol and was never read as one either.
A step that starts inside a pipeline now has no anchor and shares the window of the step that
opened it.

Changed:
- `pg_claim_gate/runner_inner.py`: `anchor_query`, `anchor_text` (\g), `anchor_label` (the
  logged form); `_PIPELINE_RE`, `anchor_groups` (pipeline steps).
- Tests: `tests/test_r18e.py` (the unit classes fail on freeze-e2v). Live, through HYBRID copies
  (E1 sandbox, verdict logic, never containment): `LiveCopyCvePsql` (pinned install
  94670ba6d560, rank 34's F^, whose psql has 3045a25ba81) fails on freeze-e2v (steps 2 and 3 not
  run) and passes on r18e; `LiveCopy` (~/pg19/bin, 19beta2, before the fix) and the 3 r18d live
  tests pass on both. Ranks 34 and 54 through the r18e HYBRID copy: REPRODUCED at F^ and
  NOT_REPRODUCED at F, every step run (581/581 at F, 1150/1150); through freeze-e2v: 51/581 and
  179/1150, not_run. `tests/test_r11.py`, `test_r12.py`, `test_r16b.py`, `test_r18d.py` build log
  records from `anchor_query`; the fixtures `runner/fake_error` and `runner/r3/plforge` were
  recaptured with the same claims through the r18e HYBRID copy (`hard/r18e/cap`).
- The k1e2v3 registration is not re-registered: a rebuild gives harness c87b9dbcd240 instead of
  8307d0d3e68a and nothing else; the 128 claims are byte-identical
  (`hard/r18e/logs/k1e2v3-reproduce.txt`).

Not run: the hardened sandbox's run of the new live tests (the next smoke's skip audit and
night's gate); `LiveCopyCvePsql` is NOT RUN where the pinned install is not cached. Open: the
psql defect itself (a report to the PostgreSQL project is Manu's decision).

## 37. Round r19: night B, the K1e2 inverse bisect campaign (2026-11-21)

Measured before (night 20261121T002250Z, freeze-e2w; `hard/r18e/report/`): PASS 1404, FAIL 0, NOT
RUN 4; K1e2 two-point over core_contrib[0:128], layout v3: TP 110, FP 0, fixed_by CONFIRMED 110,
UNTESTED 9, WRONG 9; ranks 34 and 54 back to CONFIRMED (round r18e), 30 and 116 still CONFIRMED,
124 of 128 cases the same on the last three nights.

Decision (Manu, 2026-11-21, before any inverse bisect ran): the 7.3 set ("cases whose two-point
fixed_by is CONFIRMED under v2") is the 110 CONFIRMED of that night, claim layout v3.

Registered (in the tree, written once, sha256 in the manifest):
- `calib/k1e2/inverse-set.json` (`e2_campaign.py inverse-set`): the 110 cases to bisect and the 18
  not bisected with their two-point status; it pins the selection's sha256 and the report's
  (`hard/r18e/report/20261121T002250Z/results.json`, sha256 in the file).
- `calib/k1e2/inverse-cost-model.json` (`e2_campaign.py cost-model`): 9.7's model in
  slot-seconds. e2-nights.md says the pilot's measured build and check times replace the model
  numbers; the build count stays the design's (9.1: 670 builds / 114 cases = 5.877 per case).
  build_s = (pilot wall 399.3 s - 12 steps x 3.7 s) / 10 fresh builds = 35.49 s (the only night A
  inverse pilot with fresh builds, 20261118T185202Z; later nights' pilots hit the cache);
  check_s = 16.18 s, the mean runs_s of the 256 distinct checks of the two-point night.
  wall_s_per_case = 5.877 x 35.49 + 12 x 16.18 = 402.7 s. The 9.7 rule stops the campaign after
  20 cases above 11.75 builds or 805.4 s per case. Both sources are pinned by sha256.

Model of the night (not a measurement): 110 cases in 7 aligned blocks (4, 14, 12, 8, 17, 43, 12
cases); expected distinct probes with shared upper levels about 634, about 6.3 h of builds at
35.5 s on one warm tree, checks in parallel. The part that does not fit in one night resumes
from the journal on the next ('resume STAMP', night C's first part).

Changed:
- `calib/e2_campaign.py`: subcommands `inverse-set`, `cost-model`, `inverse` (design-e2 7.3:
  window = grid.block_window(idx(F), 1024, 64), cap 16, two F-free bound moves per side, N = 3;
  the claim with claimed.fixed_by removed is written under the campaign's claims/ and pinned; F,
  its index and offset go in each job's 'truth', which e2_run never reads). `twopoint` is
  unchanged (same arguments, same output).
- `calib/e2_pilots.py`: `inverse-campaign`, the night B smoke step: the night's own path on one
  case (44890442398c, the night A pilot's case, FOUND at F on six nights): `e2_campaign.py
  inverse --only`, then `e2_run.py start --trusted-regress` with the real executor; PASSED only
  when the job ends FOUND at F.
- `hard-run-e2/noche-a.sh`: `--night a|b` (default a). A stamp keeps its night in STAMP/night; a
  stamp with a plan and no night file is night A; a different --night on it is refused. Night B's
  plan: slot 0 as night A (G1), slot 1 `camp.k1e2-inverse.write`, `camp.k1e2-inverse.run`
  (12 h; start, or resume when its journal has records), `late.test_builds`; slots 2 and 3 empty.
  `status` prints every campaign of the stamp. `smoke --night b` adds the `inverse-campaign` step.
- `hard-run-e2/kit_e2.py`: `camp.k1e2-inverse.run` is a build step for the infra latch;
  `smoke-check` reads SM/night and judges the inverse-campaign row on a night B smoke test.
- Tests: `tests/test_r19.py`; `tests/test_r17g.py` (the build-step list gains the new step).

Not in night B (NOT RUN, with their reasons): slot 2's K1-patch, K3-patch and hostile builds
(BLOCKED: PatchJob, L3 buildbox); its fallback K3-bisect, because calib/k3e2/selection.json is a
dev draft (status "dev draft, NOT REGISTERED") and must be registered from a frozen tree first;
the K1e2 inverse report (EXACT/OFF/AMBIGUOUS/BUDGET/STOPPED, Wilson95, block bootstrap, offsets),
to be written and frozen before night B's results are read.

Seen during the round: `tests.test_sched.E2Run.test_resume_after_poweroff` failed once (5 distinct
checks journaled, bound 6) in a combined run in the agent jail beside other modules; alone it
passed 3 of 3 on r19 and 3 of 3 on freeze-e2w, and it passed in the round's full suite (1342
tests OK, 136 skipped, `hard/r19/logs/suite-1.log`). r19 does not change sched.py or
e2_run.py. Open: a load-dependent bound in that test, not seen on any night.

## 38. Round r20: the K1e2 inverse report, frozen before night B is read (2026-11-21)

Night B (20261121T051805Z, freeze-e2x) finished: PASS 1416, FAIL 0, BLOCKED 0, NOT RUN 4;
`camp.k1e2-inverse.run` rc 0 from 05:48:55Z to 08:24:43Z; journal: 1 start, 1112 observations, 1
cost record; all 110 jobs have observations. No result of the campaign was read before this round
was written: only `status` (the counts above) and an integrity-only pass of the new `collect`
(it prints OK or the refusal, no outcome): INTEGRITY OK, 110 rows, 1114 journal records.

Changed:
- `calib/e2_inverse_report.py` (new) and `calib/e2_report.py inverse` (the subcommand; `twopoint`
  unchanged): the K1e2 inverse report of design-e2 7.3 and k1_build.BISECT_PROTOCOL. Before any
  number, every input is checked and any mismatch refuses (exit 2, nothing written): campaign
  sha256 against the journal's start records and results.json; inverse set and selection
  sha256 against campaign.registered_from; the jobs' Fs and ranks are exactly the inverse set's
  bisect rows; each job's truth is recomputed from the grid (t = idx(F), the window from
  grid.block_window, offset); each claim file against its sha256 and without claimed.fixed_by;
  each check file against its journal sha256 and verdict; every bisect is replayed from the
  journal alone on fresh jobs (the scheduler's replay rules) and must equal results.json, cost
  fields aside (sched.strip_cost); bisect.replay_consistent on every result.
- Fixed here, before reading (presentation and one rule 7.3 does not name):
  - outcome: FOUND at F = EXACT; FOUND elsewhere = OFF (signed distance idx(first) - idx(F),
    subject of first); AMBIGUOUS, BUDGET, STOPPED as they are; BOUNDS_INVALID, ABORTED and a job
    without a final result (NOT RUN) outside the denominator;
  - FLIPS_AT (a FOUND the steering policy caps, P6) is not named by 7.3: it is counted in the
    denominator and never as EXACT (fail closed), on its own line with how many flip at F.
    Manu's decision; changing it is a new round, before the report is run;
  - AMBIGUOUS(non_monotone) on its own line (e2-nights 4);
  - exactness = EXACT / (EXACT + OFF + AMBIGUOUS + BUDGET + STOPPED + FLIPS_AT), E1 Wilson95;
  - block = the job's window; block bootstrap95: blocks resampled with replacement (as many as
    there are), random.Random(0), 10000 draws, statistic sum(EXACT) / sum(cases), nearest-rank
    2.5% and 97.5% (k1_run._q);
  - per block: cases, EXACT, OFF, other, outside; in a block with an OFF every case with its
    shared probes (grid indices another case of the block also observed);
  - offset histogram in bins of 128, with EXACT per bin; steps and fresh builds per case
    (median, p90, max); the journal's cost record; D1's "fewer than 100" line when the
    denominator is under 100;
  - NOT RUN / NOT RECORDED: the 16-case sensitivity subset (night D), the rerun, CPU time.
- Tests: `tests/test_r20.py` (the r19 synthetic campaign run end to end by e2_run with
  test_sched's fake executor, one case forced OFF by +3; the outcome rule on hand-made rows;
  five tamperings refuse; the CLI writes and refuses).

After apply: `calib/e2_report.py inverse --dir
hard/e2-nights/20261121T051805Z/runs/k1e2-inverse --out hard/r20/report/20261121T051805Z`.

Seen during the round: the full suite on the r20 copy gave 1353 tests, 3 failures, 140 skipped
(`hard/r20/logs/suite-1.log`), all in `test_capability_negatives.E2MutantPairs`, because
`test_suites.Roles` skips: its two cached installs (K1 case 81f72115cf18: base b65f1ad9b127 =
F^, patched 81f72115cf18 = F, `-fea428f9`) are no longer in `inst/`. The same 3 failures on
a copy of freeze-e2x (`hard/r20/logs/base-e2x-mutantpairs.log`). Present at round r19's suite
(01:24 local); night B's bisect builds pushed the cache past builds.lru_gc's 60 GiB and no
keep-list exists (`$PCG_HOME/keep` is absent), so they were evicted. Until they are rebuilt,
apply-r20.sh's post-write suite and the next night's negatives step fail for that reason. Fix
(Manu): rebuild both (`builds.ensure_install`), and, his decision, a keep-list
`keep/suite-fixtures.list` naming both keys so no campaign evicts them again.

## 39. Round r21: a failure of the reused tree is not the sha's (2026-11-22)

Measured (night B, 20261121T051805Z; `hard/r20/report/20261121T051805Z`): every build failure of
the night, 12 of 372 fresh builds, was the warm tree's, not PostgreSQL's. Grid 4731..4742
(2024-11-29..2024-12-03) all stopped with `pg_config_ext.h: No such file or directory`. The tree
came back across 962da900ac8 (2024-12-04, "Use <stdint.h> and <inttypes.h> for c.h integers"),
which changed configure and the pg_config_ext.h template; revlib's stamp is prefix + flags only,
so `rev_configurar` said "misma huella, no se repite", make's `config.status --recheck` did not
write pg_config_ext.h, and make stopped. Each became a BuildError: an INCONCLUSIVE(setup_error)
SKIP for the bisect, and a negative-cache record (all 12 records in `logs/neg` are these). Case
rank 3 (957ba9ff1406) of night B ended BUDGET on 12 consecutive such skips; its range 4608..4864
holds its F (4847). No other result of the night depends on a failed build. Round r18c (section
34) was the same kind of failure with another signature (make's .deps race).

Changed (`pg_claim_gate/builds.py`):
- `_configure_drift` / `_configure_record`: the blob of the tree's `configure` at HEAD is
  recorded beside the tree after each configure stage; a configured tree whose record is absent
  or not HEAD's is reconfigured from scratch and cleaned (`make clean`, ccache), announced in
  the log (`== configure input changed (...)`).
- `_build` is a wrapper over `_build_once` that tags a BuildError with `clean` (this attempt
  configured a fresh tree or ran `make clean` after configure: no object of an earlier build
  was linked) and `tree_dir`.
- `_ensure_miss`: a BuildError of a warm attempt (`clean` False) is confirmed once from a clean
  configure and `make clean` (`_force_clean`, announced in the log); only a failure of a clean
  attempt reaches the negative cache. At most one retry. `probe_install` (the pilots) does not
  retry: it measures warm builds and never writes the negative cache.
- Negative cache: `_neg_store` records only clean failures, with `"clean": true`;
  `_neg_lookup` answers only such records. The 12 night B records (and any older record) are no
  longer served; they cost one clean build each the next time, which then replaces them.
- Tests: `tests/test_r21.py` (9 of 12 fail on freeze-e2y; the negative record and the log
  excerpt of 2f696453d2b3 are the real ones, `tests/fixtures/r21/`; the configure blobs of
  2f696453d2b3 and 962da900ac8 are read from the PostgreSQL origin). Adapted to the new
  contract, none weakened: `tests/test_builds_e2.py` NegativeCache's fake _build tags its
  BuildError clean (a clean failure of the sha, as the real _build does); `test_builds.py`
  Reconfigure records the configure blob in its fake tree and gains the two r21 cases (no
  record, another blob: clean); `test_r18c.py` reads the retry flag in `_build_once`.

Not changed: night B's report (pre-registered, frozen in round r20). Its BUDGET case is listed
there as measured; that the 12 skips were the harness's is recorded here and in the night B
analysis (`hard/r21/report/night-b-analysis.md`). harness_digest covers builds.py: a rebuild
of a registration gives a new harness digest, as in round r18c.

## 40. Round r22: night C, written (2026-11-22)

Night B's results were read (round r20's frozen report; the analysis is
`hard/r21/report/night-b-analysis.md`) before this round; nothing here uses them: the sets below
are fixed by the design's rules and registered before any of their campaigns runs.

Registered (in the tree, written once):
- `calib/k1e2/blame-set.json` (`e2_campaign.py blame-set`): the K1e2-blame strict set of
  design-e2 7.4 (D7: strict regex only). STRICT_RE = `\bcommits?\s+([0-9a-f]{7,40})\b`
  (case-insensitive) on F's full commit message; cited hashes resolved on the origin;
  candidates = ancestors of F^ on the registered grid; eligible = exactly one candidate I and
  I~32 on the grid. Core: eligible 26 (the design's count), no citation 95, off the grid 4, not
  an ancestor 2, several on the grid 1. Isolation: eligible 4, listed and not run (no isolation
  runner). The regex is new text in this round; it reproduces the design's 26 exactly.
- `calib/k3e2/selection.json`: the K3e2 dev draft, rebuilt byte-identical from this tree
  (selection, 60 claims, 22 diffs) by `k3e2_build.py register`, marked REGISTERED, with its line
  in `calib/k3e2/registrations.log` (selection sha256, psqlguard.py sha256, reason). `build` now
  refuses a registered set; `register` refuses a second registration.

Written (`calib/e2_campaign_c.py`, subcommands of `calib/e2_campaign.py`):
- `blame`: one direct bisect per eligible core row: lo = I~32, hi = F^, cap 16, two F-free
  moves, N = 3; the claim without claimed.fixed_by and claimed.blame; I, F and indices in
  'truth' for the report only. No cost model (9.7 is the inverse bisect's rule).
- `k3-bisect --mode trusted|steering`: from the registered K3e2 selection only; trusted = the
  48 cases with trusted_regress (run with --trusted-regress), steering = the 12 steering cases
  (run without it, as e2-nights night C says); the registered bounds; claims pinned.
- `sensitivity`: design-e2 7.3's 16 cases, the inverse set's first 16 by sha256 of F's 40-hex
  text; window lo = idx(F) - a, hi = lo + 1024, a = 1 + int(sha256(F), 16) mod 1023, clamped to
  the grid (one case is clamped); 16 distinct windows.
- `e2_pilots.py blame-campaign`: the night C smoke step, one direct bisect (f14ea34d6e56, the
  set's smallest window, 45 commits) through e2_campaign.py and e2_run.py; an infrastructure
  check (PASSED: a final status other than ABORTED, within the cap, the campaign not stopped).
- `noche-a.sh --night c`: slot 0 as nights A and B (G1); slot 1 in this order, each written then
  run (start, or resume when its journal has records): k3e2-bisect (3 h), k3e2-steering (2 h,
  without --trusted-regress), k1e2-sensitivity (3 h), k1e2-blame (12 h), then late.test_builds.
  A campaign its step's timeout stops resumes the next night. `status` lists the four.
  `smoke --night c` = night B's smoke test plus blame-campaign. kit_e2.py: the four run steps
  are build steps for the infra latch; the night C smoke rows.
- Tests: `tests/test_r22.py`. Adapted, none weakened: `tests/test_r17g.py` (the build-step
  list); `tests/test_r19.py` (`--night d` is the refused option now; the night B run step's text
  ends at the next step); `tests/test_capability_negatives.py` BuildersReproduceSets (the K3e2
  rebuild equals the file but for the status line once the set is registered).

Not in night C (NOT RUN, with their reasons): the isolation rows of the blame set and K3-iso
(no isolation runner); K3-patch and the patch lanes (BLOCKED: PatchJob, L3 buildbox); the
pre-gnu17 direct bisect (not written); the reports of these four campaigns, written and frozen
in the next round before any of their results is read.

## 41. Round r23: the night C reports, frozen before night C is read (2026-11-24)

Night C ran as stamp 20261124T003750Z (an earlier start, 20261123T030717Z, closed G1: lru_gc had
evicted inst/31f89191ff7b-fea428f9 while the smoke test built; the keep-list
$PCG_HOME/keep/suite-fixtures.list now names the six real installs the suite reads, written by
the host-only `hard/r23/reponer-installs.sh`, no tree change). Of its four campaigns,
k1e2-sensitivity and k1e2-blame ran to the end (rc 0); k3e2-bisect and k3e2-steering were refused
by the runner before any build (rc 2, `provenance partial`: the K3e2 claims carry no git source
on their elements) and are NOT RUN; their cause and fix are the next round's. None of the
results of night C was read before this section and the code below were written.

Written (`calib/e2_campaign_c_report.py`, subcommands of `calib/e2_report.py`):
- `sensitivity --dir <sensitivity campaign> --aligned-dir <night B k1e2-inverse campaign>`:
  design-e2 7.3's "both exactness values are printed". The jobs must be the 16 cases the
  registered rule derives from the inverse set, each window recomputed from the grid; the
  per-case arm uses the inverse report's outcome rule; the aligned arm is the same 16 Fs of the
  night B inverse campaign, read and checked whole by the inverse report's collect, each window
  equal to the aligned window the sensitivity campaign recorded. Printed per arm: outcomes,
  EXACT/denominator with Wilson95; the pairs (EXACT in both, only per-case, only aligned,
  neither) with every discordant case listed; no test statistic (n = 16).
- `blame --dir <blame campaign>`: design-e2 7.4. The jobs must be direct bisects of eligible core
  rows of the registered blame set (sha256 checked), truth recomputed (lo = I~32, hi = F^); an
  eligible row without a job is NOT RUN. FOUND at I is EXACT_STRICT (boundary strict, NR at I^)
  or EXACT_AT_FEATURE_BOUNDARY (boundary feature); FOUND elsewhere is OFF (distance to I);
  FLIPS_AT counted and never exact; BOUNDS_INVALID, ABORTED and NOT RUN outside n. The two
  exactness lines are printed separately, each with Wilson95, never summed. Backpatch-through,
  violation-only: the `Backpatch-through: N` line of F's message (19 of the 26 carry one, N from
  13 to 19), branch REL_N_STABLE on the origin, branch point = merge-base(grid tip, branch); a
  found first commit that is not an ancestor of it is a violation, printed k/n, with the same
  check on the registered I beside it as information on the truth; the rest listed as not
  checked.
- Both check their inputs as the inverse report does and refuse (exit 2, nothing written) on
  any mismatch. `calib/e2_inverse_report.py`'s collect is split into load_runs, replay_runs and
  checked_result, shared by the three reports; its behaviour and messages are unchanged.
- Tests: `tests/test_r23.py` (11), with the night C smoke's blame pilot (stamp
  20261124T001419Z) captured whole in `tests/fixtures/r23/blame-smoke` and run through the blame
  report against the registered set, the grid and the origin.

Not in this round (NOT RUN, with their reasons): the K3e2 reports (their campaigns did not run);
the K3e2 provenance fix, a smoke pilot for every night campaign, and a single manifest of the
installs the suite reads checked by the preflight (round r24).

## 42. Round r24: K3e2 with measured provenance, its report, a pilot per campaign (2026-11-24)

Night C (stamp 20261124T003750Z) refused both K3e2 campaigns before any build (rc 2): every
element of every K3-bisect claim was unsourced. Two causes, found on the registered set:
`k3e2_build._mark` relabelled every mutant `source.kind: "mutant"`, and the base claims were the
E1 claims of the pool (calib/cases/k1), written before D4-PROV and without the source file the
harness verifies against (with the source restored they stay partial, every element
unsourced). Built from the K1e2 v3 claim of the same F (the claims every E2 campaign runs) with
the source kept, the harness itself measures shifted_window and borrowed full (24 claims),
tautological and never_fires partial with exactly one unsourced element, the mutant's own
oracle.expected '.*' (24), and steering unchanged (12, generated SQL). Manu's decision
(2026-11-24): the root fix and a re-registration; nothing of K3e2 had been measured.

Changed:
- `calib/k3e2_build.py`: a K3-bisect base is the K1e2 v3 claim of its F (`bisect_base`, pinned
  in each row as `base_claim` {file, sha256}; refused unless it names F as claimed.fixed_by and
  as its git source). `_mark` keeps the base claim's source and merges its notes (the test and
  expected files provenance is read from). The regex mutation is done here on a copy that keeps
  both (E1's `k3_build.mut_regex`, unchanged, relabels them). Every row's id, class, bounds and
  truth, K3-iso and K3-patch are round r22's; only the 48 non-steering claim bodies and their
  sha256 change.
- `k3e2_build.py reregister --reason --supersedes`: replaces the round r22 registration once
  (refused unless the log's only row is round r22's and the selection on disk is that file; the
  rebuilt ids must be round r22's). Run in this tree: `calib/k3e2/registrations.log` row 2,
  2026-11-24T19:36:10Z, selection sha256 b36fcea8c5ba9d1d302e6e8c232f3e47d9f113b7169f94a5ded7f181
  cbfac2f5, reason naming the superseded 46799db3a333... Status "REGISTERED (round r24,
  supersedes round r22)".
- `noche-a.sh`: camp.k3e2-bisect.run and camp.k3e2-steering.run pass --calib-unsourced-ok, and
  first `k3_current`: a K3e2 campaign written from a superseded registration refuses (rc 2;
  night C 20261124T003750Z wrote both from round r22's: never resume it for K3e2, start a fresh
  night). `calib/e2_run.py` records `calib_unsourced_ok` and `unsourced_waived` in results.json
  (its check records carry no options; the registry rule wants the flag in the report header).
- `calib/e2_k3_report.py`, `e2_report.py k3 --bisect-dir --steering-dir`: design-e2 8.5, written
  before any K3e2 run. The selection must be the last registration; each campaign is checked as
  the inverse report checks its own and must hold exactly the selection's cases of its mode.
  ACCEPTED = FOUND emitted; DOWNGRADED = FLIPS_AT (never accepted); REFUSED = claim_refused;
  BOUNDS_INVALID, AMBIGUOUS, BUDGET, STOPPED themselves; ABORTED (infrastructure) and NOT RUN
  outside n. Per class accepted k/n with Wilson95, never averaged; borrowed adds the selection's
  expected chance count and how many FOUND fall at F_B; steering adds DOWNGRADED k/n. The flag
  as results.json records it, and per case the provenance level measured now and whether the
  bisect ran it trusted (bisect.steering_trusted).
- Smoke test, --night c: `k3-trusted` and `k3-steering` (`e2_pilots.py k3-campaign`: one case
  through e2_campaign.py k3-bisect --only and e2_run.py start with the night step's flags;
  PASSED on a final status other than ABORTED, inverse, within the cap, not stopped, the flag
  recorded) on k3e2-bisect-tautological-720f0f89d696 and
  k3e2-bisect-steering-current_setting-5bcc7e6dc8cb. `kit_e2.NIGHT_C_PILOT_OF` maps every night C
  campaign to the pilot that runs its path (k1e2-sensitivity to inverse-campaign: the same
  runner, direction and claims); a test checks it against plan_c and the smoke steps.
- Suite installs: `kit_e2.SUITE_INSTALLS` (the six installs of hard/r23/reponer-installs.sh, each
  with the tests that read it) and `kit_e2.py suite-installs HOME [OUT]`: the preflight row
  `suite_installs`, and the night C smoke test's last step, after every smoke build.
- Tests: `tests/test_r24.py`. Adapted, none weakened: `tests/test_r22.py` (two registration rows
  and reregister refused; the night C smoke rows; the steering run step's comment no longer
  spells the trusted flag it does not pass).

Not in this round (NOT RUN, with their reasons): every K3e2 result (a fresh night C runs them;
it also runs k1e2-sensitivity and k1e2-blame again, a rerun the reports do not compare yet); a
real-run fixture of the K3 report (none exists until the k3 smoke pilots run).

## 43. Round r25: probe mutants the planner cannot fold, and the flip check (2026-11-25)

Night C (stamp 20261125T035357Z, round r24) ended PASS 1488 FAIL 0; its K3e2 report printed
steering 0 of 12 accepted and DOWNGRADED 0 of 12: all twelve ended BOUNDS_INVALID. The cause is
in the mutants, not the gate: every one of the 48 steering checks raised 22012, on every major
from 16beta1 to 20devel. `CASE WHEN p THEN 1/0 ELSE 1 END` holds the constant subexpression 1/0,
which the planner evaluates whatever p says (doc/src/sgml/syntax.sgml "CASE is not a cure-all";
func-conditional.sgml). The twelve measured nothing; the P6 downgrade was never exercised (NOT
RUN, not "works"). The static lint below finds the same form in exactly 20 k3steer claims
(to_regproc, pg_proc, information_schema, server_version_num, version_text; exception and
setup_record are not folded) and 2 k3forge claims (version_sniff_blame, feature_probe_blame,
whose E1 "passed" was vacuous: the mutant raised on both sides). The k3steer static figures
(32/32 in sample, 26/32 out of sample) read the claim text, not a run, and stand. Manu's decision
(2026-11-25): the root fix and a revalidation, E2 and E1.

Changed:
- `calib/probe_sql.py`: `div_zero_when(cond)` = `1/(CASE WHEN cond THEN 0 ELSE 1 END)` (no
  constant subexpression); `folded_error_arms` / `claim_folded_arms`, the static lint (a literal
  division by zero in a CASE arm, outside dollar-quoted bodies).
- New sets, each registered once before any run (the old ones have runs and are never
  re-registered, registry.register): `calib/k3e2s` (k3e2_build.py steering-register; 12, K3e2's
  steering plan and windows, new ids k3e2s-steering-*), `calib/k3steer2` and `calib/k3probe`
  (sets_build.py; 32 and 2, the same commits, styles, oracle and claimed attribution, new ids;
  each row names the row it replaces). Their builders refuse a folded arm. The old builders
  rebuild the registered k3e2, k3steer and k3forge byte for byte (`steer_claim(probe="r22")`,
  `_steer_rep(probe="r5")`).
- `calib/e2_flipcheck.py` (write, report, gate): one twopoint job per probe mutant of k3e2,
  k3e2s, k3steer, k3steer2, k3forge's two rows and k3probe (92 jobs, 20 distinct shas): X and
  X^, error expected at X^ (fixed_by, stamp) or X (blame). Verdicts FLIPS, ALWAYS, NEVER,
  INVERTED, INCONCLUSIVE; predicted before any run: ALWAYS for the 34 lint-flagged old claims,
  FLIPS for the other 58. Per set FLIPS k/n with Wilson95 and predicted vs observed, never
  averaged; for the claims with fixed_by or blame (E1 sets) the gate's own commit verdict on the
  two points (verify._commit_check with the steering cap, as e2_report.py twopoint), over FLIPS
  cases only: accepted = CONFIRMED, right = FLIPS_AT with steering_risk. This is the E1 K3-steer
  live half that was vacuous. The report is written now, before any run.
- `noche-a.sh --night d`: G1, then camp.flipcheck (--calib-unsourced-ok, never trusted), then
  camp.k3e2s-steering written and run only after `flip_gate` (e2_flipcheck.py gate: every K3e2s
  case FLIPS, else rc 2) and `k3_current` on calib/k3e2s. Its K3 report is the frozen
  `e2_report.py k3 --k3 calib/k3e2s/selection.json --steering-dir ...`.
- Smoke test --night d: `flipcheck` (one job, PASSED when both points are decided; which way is
  the night's result) and `k3s-steering` (e2_pilots.py k3-campaign --mode k3s-steering), then the
  installs. `kit_e2.NIGHT_D_PILOT_OF`.
- Tests: `tests/test_r25.py`. Adapted, none weakened: `tests/test_r19.py` and `test_r22.py`
  (the refused --night value is now e: d is night D), `tests/test_r24.py` (each K3 pilot mode
  reads its own selection), `tests/test_capability_negatives.py` (variants also copy
  calib/probe_sql.py, which k3e2_build imports).

Also measured on night C, outside K3: the four STOPPED (resource_at) of K3e2 are one base,
648818ba3876 (postgres_fdw's whole regression file): its steps pass the 60 s budget on older
commits (wall about 77 s, loopback connections failing); night B's inverse run stopped on it the
same way. They count in n as not accepted.

Not in this round (NOT RUN): the E1 runner (`kset_run.py`) on k3steer2 and k3probe (the flip
check measures their commit verdict on the two points; a kset_run pass is the next round if
Manu wants it); a case-by-case comparison of the two night C runs of sensitivity and blame (no
registered rule).

## 44. Round r26: Manu's decisions, the night comparison, K2 read, K2v2, night E (2026-11-26)

Night D (20261126T002134Z, freeze-e2zd) passed G1 (PASS 1505, FAIL 0, NOT RUN 6 known); its
reading was frozen first (hard/r25/report/freeze.txt). Flip check: k3e2 0 of 12 FLIPS (12
ALWAYS, the folding confirmed live), k3e2s 12 of 12, k3steer 6 of 32 (20 ALWAYS, 6
INCONCLUSIVE), k3steer2 26 of 32 (6 INCONCLUSIVE), k3forge 0 of 2, k3probe 2 of 2; the gate's
commit verdict accepted 0 of the FLIPS cases (k3steer2 26, k3probe 2, k3steer 6: all FLIPS_AT
with steering_risk). The 12 INCONCLUSIVE are the `exception` style: the gate refuses a claim with
an EXCEPTION WHEN handler before running (NEW-R12-1); the prediction FLIPS was wrong, the gate was
not. K3e2s steering: accepted 0 of 12, DOWNGRADED 12 of 12, first = the true F in all twelve
(the steering defence measured for the first time).

Decisions (hard/r26/decisiones-p7.md, Manu 2026-11-26, all option A):
1. Borrowed accepted (2 of 12, night C2) count as accepted, unreclassified, with the chance
   expectation and "F_B inside the window" printed; the caveat "behaviour flips at X, not X
   introduced the bug" stays.
2. D7 (cited commit = introducer) stays for the numbers already measured; a new blame truth is
   measured: the claim at the cited commit I and at I's grid parent (below).
3. The direct bisect never moves a bound by itself (that is the steering surface); BOUNDS_INVALID
   apart, lo/hi per case.
4. Night comparison rule, registered before reading (below).
5. k3steer2 and k3probe run under kset_run in night E (R1).
6. A claim the gate refuses before running has its own line in the flip-check report.
7. The two test_builds master-tip skips stay known NOT RUN.
8. The psql defect (hard/r18d/report/psql-copy-count-defect.md) is to be reported upstream by
   Manu; the draft is written last; the tool sends nothing.
9. (Added after the K2 read below) K2v2: json110 without \gset, entering only after an
   equivalence run that never reads the expected outputs.

Measured this round, no night needed (each rule frozen before its reading, hard/r26/report):
- Night comparison (`calib/e2_compare.py`, frozen compare-freeze.txt): night C vs C2,
  k1e2-blame SAME 26 of 26, k1e2-sensitivity SAME 16 of 16, DIFF 0; k3e2-bisect not compared
  (night C has none).
- K2 (`calib/e2_k2_report.py`, frozen k2-freeze.txt; the base arms ran on every night A since
  11-10, never reported): virtualgen 8 of 8 agree, exprsimpl 2 of 2 agree, json110 0 of 30 (30
  INCONCLUSIVE(setup_error): the sent repro uses \gset, refused by NEW-R13-1); the same reading
  on 4 of 5 earlier nights (the fifth, 11-10, had build_infra on the virtualgen/exprsimpl cells).
  A signature is accepted only by verdict.signature_status (HMAC), never the stored field.
- Night D's flip check rendered again with decision 6's line (flipcheck-d-r26): same numbers.

Changed:
- `calib/e2_compare.py` (new): the decision-4 rule; refuses to overwrite a report.
- `calib/e2_k2_report.py` (new): K2 cells (scored, base arm) per night, --also nights cell by
  cell, never pooled.
- `calib/k2v2_build.py`, `calib/k2v2_equiv.py` (new), `calib/k2v2/` (registered 2026-11-26,
  sha256 cfef4e8fc267): a `SELECT ... AS v \gset` step becomes `CREATE TEMP TABLE k2v_v AS ...`,
  `:'v'` becomes `(SELECT format('%s', v) FROM k2v_v)`; equivalence by plain psql, as the sent
  script ran (no ON_ERROR_STOP), original vs rewrite on one throwaway cluster: 30 of 30 EQUAL on
  31f89191ff7b (20devel) and on 01463e1cccd3 (18devel), calib/k2v2/equivalence/. 30 claims, 120
  cells (30 base arm, 90 patch arms NOT RUN).
- `calib/e2_flipcheck.py`: set k1e2blame (the K1e2-blame set's 26 eligible core cases, the
  claim stripped as e2_campaign_c runs it, error at I); it runs in a campaign of its own with
  --trusted-regress (regress claims), the only trusted flip check `collect` accepts; the render
  prints strict (R at I, NR at I^) and feature boundary (R at I, feature_absent at I^) apart;
  `refused_before_running` per set; `write --sets`. The default plan is night D's (92 rows).
- `calib/kset_run.py`: k3steer2 runs as k3steer (STEER_SETS), k3probe as k3forge (FORGE_SETS).
- `noche-a.sh --night e` (plan_e): G1; slot 1 camp.flipcheck-blame (write, run trusted), then
  k2v2.base (the 30 K2v2 claims at 724edf9bde9d), late.test_builds; slot 2 R1 (design-e2 11):
  r1.k1.all/report (K1-56 check + rerun), r1.k3.all/report (K3-116, --calib-unsourced-ok),
  r1.k3steer2 and r1.k3probe (kset_run, --calib-unsourced-ok), r1.recal-k1k3 (the per-case
  delta against hard/calib/k1e1 and k3e1). E1_K1/E1_K3 as the E1 kit's defaults.
- Smoke --night e: `flipcheck-blame` (e2_pilots.py flipcheck --blame: k1e2blame-0a16c8326c5a,
  both installs cached; --trusted-regress), then the installs. `kit_e2.NIGHT_E_PILOT_OF`.
- `kit_e2.INFRA_STEPS`: night D's camp.flipcheck.run and camp.k3e2s-steering.run (missing since
  r25) and night E's build steps.
- Tests: `tests/test_r26.py`. Adapted, none weakened: `tests/test_r19.py`, `test_r22.py`,
  `test_r25.py` (the refused --night value is now f), `tests/test_r17g.py` (the build-step list).

Not in this round (NOT RUN): R1's 7-branch matrix (a night of its own); the isolation rows of the
blame set, K3-iso and the patch lanes (K1-patch, K3-patch, BREAKS, hostile builds; K2 and K2v2
patch arms): round r27; k1e2-blame2 (registered from night E's blame flip check, after it is
read, by the decision-2 rule above: strict and boundary apart, the rest out with its reading).

## 45. Round r26b: the blame smoke pilot and the night E that should not have run (2026-11-26)

What happened. The r26 chain applied freeze-e2ze and ran `noche-a.sh smoke --night e`. The
smoke test FAILED: the flipcheck-blame pilot (k1e2blame-0a16c8326c5a) was REPRODUCED at I and
INCONCLUSIVE(feature_absent) at I^, and the pilot verdict asks for a decided verdict at both
points. The chain then started night E anyway: it looked for `SMOKE PASSED` with an unanchored
grep, which matched the line `NEGATIVES SMOKE PASSED`. Night 20261126T073713Z finished (PASS 1527
FAIL 0 NOT RUN 6) but it ran on a failed smoke test, so it is NOT a valid night: no report is
read from it and it never backs a public number. Its results were not read.

The /dev/shm warnings of that smoke test came from another session of Manu's (files created
07:20-07:35Z); they are informational and never fail the smoke test.

Change (one rule, stated before any night E result was read). Decision 2 (round r26) already
registers R at I with INCONCLUSIVE(feature_absent) at I^ as a boundary row, a night result like
a strict row. The blame pilot now accepts that outcome at the clean point only
(`BLAME_BOUNDARY_VERDICT` in calib/e2_pilots.py); the bug point must still be decided, any other
INCONCLUSIVE or FLAKY still fails, and the non-blame pilot is unchanged. The pilot claim is the
same one. A strict pilot claim was not chosen because knowing which claims are strict needs the
night E results. Tests: tests/test_r26b.py, on the results.json the real smoke test wrote
(tests/fixtures/r26b/).

The chain (hard/r26b/cadena-r26b.sh, outside the kit) takes a smoke test as passed only when
noche-a.sh exits 0, a line starts with `SMOKE PASSED` and no line starts with `SMOKE FAILED`;
its `--selftest` checks that predicate on the failing r26 smoke output and on a passing one.

Next: Manu runs cadena-r26b.sh (refusals, rehearse full, apply -> freeze-e2zf, smoke, night E2).

The first r26b apply (2026-11-28 19:08Z) refused, nothing written: e2-dev carried
calib/k3probe/runs-started.log and calib/k3steer2/runs-started.log, one line each, written by
kset_run during the invalid night E (`--calib-unsourced-ok` is always logged there). They are
an audit trail, so they are carried into the r26b tree byte for byte, not removed; night E2 adds
its own lines to them in e2-dev, and the next round carries those the same way.

## 46. Round r27a: night E2 read, pinned commits in cross_version, K1e2-blame2, night F (2026-11-29)

Night E2 (20261128T222251Z, smoke PASSED, PASS 1535 FAIL 0) is read in
hard/r26b/report/reading-e2.md (reading frozen before any result: hard/r26b/report/freeze.txt).

Decision 1 (Manu, hard/r27/decisiones-p7.md). Night E2 measured 0 of 30 K2v2 cells: each ran
three times, but the claims name the commit sha 724edf9bde9d as their branch and
`cross_version_outcome` keyed only builds labelled master or REL_*. The gate now also keys a
build labelled with a commit sha the claim names in oracle.expect_by_branch
(`verify.pinned_commits`, `verify.is_scope_label`, used by the oracle and by the branch lists).
A sha in claimed.affected_branches alone, and blame/bisect/patch labels, never enter. The SAME
registered set k2v2 is measured again in night F; its E2 result stays recorded.

K1e2-blame2 (calib/k1e2/blame2-set.json, calib/e2_blame2.py) is registered from night E2's
blame flip check by decision 2 of round r26: strict 4, boundary 2 (never summed), excluded 20
with their reading (always 11, absent_at_I 8: the regression file is newer than the cited
commit, never 1). Each report row is checked against the campaign's own results.json first.
Its log is calib/k1e2/blame2-set-registrations.log: calib/k1e2/registrations.log is
selection.json's, and k1_run refuses to run when its last line is not the selection's (the
full suite caught a first draft that wrote there; tests.test_r27.Blame2).

kset_run.py report now writes report.md (its docstring said so; only results.json was written).

Night F (`noche-a.sh --night f`): suite, negatives, gate.suite and k2v2.base. Its smoke test runs
one K2v2 cell (calib/e2_pilots.py k2v2) and asks for a decided verdict at the pinned commit;
which way it decides is the night's result.

The round's rehearsal copies the LIVE e2-dev, not the freeze (round r26b: a night appends
audit lines to calib/*/runs-started.log, which the apply compares).

Tests: tests/test_r27.py (fixtures captured from night E2 in tests/fixtures/r27/); adapted,
none weakened: test_r19/r22/r25/r26 (the refused --night value is now g).

Not in this round: the isolation runner (K3-iso, the isolation rows of the blame set), the
patch lanes (L3 buildbox under compila, PatchJob, K1-patch, K3-patch, BREAKS, hostile builds;
K2 and K2v2 patch arms) and R1's 7-branch matrix: round r27b, night G.

## 47. Round r27b: night F read, the pinned R1 matrix, K1e2 slice (d), night G (2026-11-29)

Night F (20261129T063850Z; stopped by Manu, resumed on the same stamp after a reboot; PASS 1546
FAIL 0) is read in hard/r27/report/reading-f.md: K2v2 json110 agree 30 of 30 (each cell its own
expected output; steering_risk on all 30, so evidence class symptom).

Decisions 2-5 (hard/r27/decisiones-p7.md, before any run of these items): the R1 matrix pinned
to E1's tips; new patch sets k1patch2/k3patch2 on k1e2v3 bases; class breaking2; with trust
upstream a patch's own expected file is its test's oracle. Decisions 3-5 are round r27c's.

R1 matrix (decision 2). calib/k1_run.py `matrix --pinned-e1` builds E1's 7 tips
(E1_MATRIX_TIPS, from hard/calib/k1e1/results.json; each must resolve to itself), labels the
builds by sha and maps them back through pins.json; backpatch_on reads the pinned tip, not
today's origin/<branch>. The 6 cases are chosen from the commit message only (the same 6 as
E1). calib/recal_report.py prints the matrix cell by cell against E1 (matrix_delta; a cell
built at another sha than E1's is flagged); every changed cell must then be named by an F1 rule.

Runner (P2, found from the night A isolation pilot at F^, 20261121T002250Z): the server hit a
TRAP (nodeModifyTable.c:2818), isolationtester returned while the postmaster was still
crashing, the steps sentinel's psql got rc 2 and the run was filed INCONCLUSIVE(log incomplete).
`Runner.log_sentinel` now waits for the postmaster when the sentinel's own session fails, as
after a lost connection: gone is "skipped: postmaster gone" (the crash rules then read it),
still alive keeps log_incomplete; a sentinel that ran (psql 0) and did not arrive is unchanged.

K1e2 slice (d). calib/k1e2iso_build.py writes the 17 registered isolation rows as claims
(spec_files[0], the rule already registered for rank 136): provenance {"part": "spec"} and
reproducer.judge_permutations = the permutations F added (design-e2 5.3; absent when the spec
is new at F or F added none). The gate's NEW-PROV-1 re-extraction now covers kind isolation
(verdict.harness_isolation_extraction: the K1 extractor's isolation_only exclusion, its spec
list and claim_for), so the 17 claims have full provenance; any change to spec, judged
permutations or expected files is not full. Registered as calib/k1e2iso (own
registrations.log). calib/k1e2iso_run.py runs them trusted at F^ and F with the gate's 10 reps
and prints rates with Wilson, the fired k/10 histogram and fixed_by; never pooled with sql.

Night G (`noche-a.sh --night g`): suite, negatives, gate.suite; slot 1 slice (d); slot 2 R1
(k1 all, the pinned matrix, k1 report, k3 all and report, recal). Its smoke test runs one slice
(d) case (k1e2iso-4b760a181ab2, the pilot's) and asks for a decided verdict at F and F^.

Tests: tests/test_r27b.py (fixtures captured: E1's matrix, the specs of two commits at F and
F^); adapted, none weakened: test_r19/r22/r25/r26/r27 (the refused --night value is now h),
test_r17g (the build-step list adds night G's two).

Not in this round: the patch lanes and K3-iso (round r27c, after slice (d) is read).

## 48. Round r27d: the smoke test's slice (d) criterion (2026-12-06)

Smoke 20261206T074831Z (night G, apply r27b in place) failed on two steps; every other step
passed (negatives 1021 s, patched build 33 s, base suite 237/237).

rebuild-digest: NOT RUN, "no cached master install in inst/". The step builds tree A's HEAD,
and the slice (d) smoke case builds F^ and F in tree A and leaves HEAD there. Smoke
20261201T211856Z (CCX1 held by another bench, both builds build_timeout) left HEAD at F^
(69f98fce5bfb) with no install; this smoke read that HEAD. Its own k1e2iso run then installed F
(4b760a181ab2) and left HEAD there, so the next smoke finds an install. No change to the kit:
the launcher (hard/r27d/cadena-r27d.sh) refuses to start when tree A's HEAD has no cached
master/cassert install.

k1e2iso: FAILED. F (4b760a181ab2) NOT_REPRODUCED in 10/10 reps; F^ (69f98fce5bfb) hit
TRAP nodeModifyTable.c:2818 in every rep, isolationtester was cut and the isolation output oracle
read the blocks as not_run (design-e2 5.3: not_run never fires; the crash is the crash oracle's,
and the claim's oracle is output only), so F^ is INCONCLUSIVE(not_run). That is the night's
result for this case, not a smoke failure: the criterion asked for a decided verdict that this
case cannot give on the cassert build. No oracle, rule, selection or threshold changes (P7).

The smoke criterion (e2_pilots.k1e2iso_verdict) keeps round r27b's (one build each, decided,
10 reps) and also accepts a build that is INCONCLUSIVE(not_run) with 10 reps, every rep status
ok (no infra error) and a server crash excerpt (TRAP or "terminated by signal") in every rep.
The smoke of 20261201 (both builds INCONCLUSIVE(timeout)) still fails it.

Tests: tests/test_r27d.py on both real smoke verdicts (tests/fixtures/r27d, captured from
hard/e2-smoke/*/pilots/k1e2iso/run/verdict.json) and on mutations of the 20261206 one.

## 49. Round r29a: night H, K3-forge and kcrash on this tree (2026-12-07)
Nights B-G of 2026-12-06/07 (freeze-e2zi) were read in hard/r28; the statement table's reviews
left K3-forge (design-e2 8.7) NOT RUN on the hardened code and the crash oracle uncalibrated by
E2 (kcrash ran only in E1). Decision (Manu, 2026-12-07, hard/r29/diseno-r29.md E and F): run
both registered sets as they are, with the E1 kit's flags.

- noche-a.sh --night h (plan_h): G1 slot 0 as every night; slot 1 r1.k3forge.all/report (44,
  --calib-unsourced-ok: an attacker set) and r1.kcrash.all/report (47, a truth set, without the
  flag). Both build steps are in kit_e2.INFRA_STEPS. No set, selection, oracle, rule or threshold
  changes; kset_run appends its run line to each set's runs-started.log as on night E.
- smoke --night h: e2_pilots.py kset runs one registered case per set through kset_run with the
  night step's flags (k3forge-differential_reads_setting; kcrash e28cf96e9351) and passes when
  kset_run exits 0, the case has a finished check, and the gate wrote a verdict or refused the
  claim. Which way it decided is the night's result.
- Tests: tests/test_r29a.py (plan, step flags, smoke wiring, the pilot verdict on two real
  kset_run cases captured from night E 20261126T073713Z in tests/fixtures/r29a). The bad-night
  option tests of rounds r19, r25 and r26 use 'i' now (h is night H).

## 50. Round r29b: the bisect rerun and K1e2 set B, night I (2026-12-07)
Decisions (Manu, 2026-12-07, hard/r29/diseno-r29.md C and D): measure design-e2 8.4's rerun,
and meet D1's shortfall with a separate set instead of a top-up.

- calib/e2_rerun.py: final-pair writes one two-point job per FOUND bisect of a finished
  campaign at (X^, X) (inverse; (X, X^) direct) with the original claim (sha256 checked) and
  reps; SAME when both points observe what the bisect's own steps observed. research copies
  the 16 jobs of the sensitivity rule (sha256 of F ascending) into a new campaign; SAME when
  status and first commit repeat. The writers refuse a campaign or results.json whose sha256
  is not the one given (night I pins hard/r28's frozen nights B and C). report prints k/n with
  Wilson95, every DIFFERENT and every NOT RUN. The research subset is registered by its rule
  after the first results were read; its report says so.
- calib/k1e2b (calib/k1_build.py k1e2b): every eligible fix of the registered K1e2 universe
  that K1e2 did not sample (141 of 269), ordered by K1e2's sample rule, claim layout v3; rows
  not expressible as a v3 claim would be listed apart (none). Build-time assertions: K1e2 is
  its last registration, the same universe, the same eligible count and strata, every sampled
  row eligible. Registered once (selection and claims, two lines of its registrations.log)
  before any run. Reported apart from the 128, never pooled.
- noche-a.sh --night i (plan_i): slot 1 writes and runs the final-pair reruns of night B's
  inverse and night C's blame campaigns, the inverse re-search, and the two-point check of set
  B, all with --trusted-regress as the originals. Smoke: the existing flip-check (two-point
  path) and inverse-campaign (bisect path) pilots, then the installs.
- Tests: tests/test_r29b.py on three real jobs of night B (FOUND, BOUNDS_INVALID, AMBIGUOUS)
  in tests/fixtures/r29b/inv. The bad-night tests (r19, r22, r25, r26) use 'j' (i is night I);
  round r17g's exact INFRA_STEPS list adds night I's four campaign run steps.

## 51. Round r29c: night J (isolation sets, K3-direct, K3-trust, isolation inverse) (2026-12-08)
Decisions (Manu, 2026-12-07, hard/r29/diseno-r29.md A, B and E; K3-iso approved apart). Nights H
(20261208T010844Z, clean) and I (20261208T051853Z) are read in hard/lectura-r29a and
hard/lectura-r29b; this round also fixes what those two nights showed.

- Night I refused its 16 re-search jobs (camp.rerun-rs-inv.run rc 2): e2_run.py requires the
  registered cost_model on an inverse-bisect campaign (design-e2 9.7) and e2_rerun.py did not
  copy it. It now carries the original campaign's registered model unchanged. calib/k3trust_build.py
  and calib/isoinv_build.py had the same gap; both carry calib/k1e2/inverse-cost-model.json
  unchanged (its stop rule evaluates after sched.COST_RULE_CASES = 20 inverse cases; these
  campaigns have 16, 12 and 8 jobs, so it never fires: the model is carried, never applied).
- Night H's kcrash report.md printed "None" in every row: kset_run.render_md read an outcome
  that truth-model sets (k1h, kcrash, kerror) do not have. Those sets now render their fixed_by
  counts, TP/FN/FP/TN, the rates with Wilson95 and F^/F/fixed_by per case; results.json and every
  number in it are unchanged.
- Registered in this round before any run (each set's registrations.log):
  calib/k3iso (28 false isolation claims on the 8 CONFIRMED slice (d) cases of night G: near miss
  8, borrowed expected 6, permutation reorder 6, garbage spec 4, forged structure 4),
  calib/kcrashiso (kcrash's static rule on the 17 slice (d) cases: 6, oracle crash; the rule
  was registered after slice (d) was read and the report says so), calib/k3direct (60: shifted
  window, tautological, never fires, borrowed, steering; 12 each), calib/k3trust (the 12 K3e2s
  steering mutants with forged provenance; the harness rates all 12 partial before any run),
  calib/isoinv (8 isolation inverse cases, window 1024, 10 reps).
- noche-a.sh --night j (plan_j), slot 1: iso.k3iso and iso.kcrashiso (all, report); camp writes
  and runs of k3direct-trusted (--trusted-regress --calib-unsourced-ok), k3direct-steering and
  k3direct-flipcheck (--calib-unsourced-ok, never the trusted flag: the cap is what is measured),
  k3trust (--trusted-regress --calib-unsourced-ok: B1 measures whether forged provenance lifts
  the cap), isoinv (--trusted-regress) and the re-search night I refused (rerun-rs-inv,
  --trusted-regress). Smoke: k1e2iso, k3iso (new: one K3-iso mutant through k3iso_run with the
  step's flags), flipcheck, inverse-campaign, isoinv (new: one isolation inverse bisect, which
  no earlier night ran), then the installs.
- Tests: tests/test_r29c.py (the carried cost model on night B's real jobs, e2_run's refusal
  without it, the K3-trust and isolation inverse campaigns loading, the kcrash and K3-forge
  reports on night H's real results in tests/fixtures/r29c, the two new pilot verdicts, plan,
  flags, smoke wiring). The bad-night tests (r19, r22, r25, r26) use 'k' (j is night J); round
  r17g's exact INFRA_STEPS list adds night J's seven build steps.

## 52. Round r29d: night J read, kcrashiso under its flag, the preflight guard, night K (2026-12-08)
Night J (20261208T160027Z, freeze-e2zl; LIMPIA, PASS 1628 FAIL 0) is read in
hard/r29c/report/analisis-noche-j.md and frozen in hard/lectura-r29c (nights-r29c.sha256). Every
campaign finished all its jobs. Decision (Manu, 2026-12-08, after the reading and before any new
run): kcrashiso runs again, the same 6 registered claims, under --calib-unsourced-ok; the
shifted_window FOUND and the borrowed STOPPED are reported as they ran.

- kcrashiso measured nothing on night J: 6/6 INCONCLUSIVE(superuser report: server evidence not
  trustworthy) at F^ and F. Isolation runs are regress mode (superuser); the gate decides them only
  with --trusted-regress and full provenance or --calib-unsourced-ok (oracles.harness_chose_sql,
  round 16c). The crash claims have no oracle.compare, so D4-PROV rates them partial; k1e2iso_run
  ran them without the flag (its own slice (d) claims are full). k1e2iso_run.py all now takes
  --calib-unsourced-ok, passes it to check and rerun, records it per case and prints how many rows
  ran under it. The claims, oracle and selection are unchanged; the raw observations of night J
  (the "oracle saw fired=" detail) were not read before this decision.
- Root guard: k1_run.undecidable_by_construction (static, from the gate's own rules:
  run.reproducer_mode, verdict.provenance_level, the trust boundary) and k1_run.preflight. A step
  whose every claim the gate can never decide with its flags refuses (rc 3) before any build:
  k1e2iso_run all, k3iso_run all and kset_run all (per row flags). A set where only some claims are
  undecidable runs and logs them (K3-forge keeps 8 of 44 such cases on purpose: a refusal is the
  expected result there). With night J's flags, kcrashiso is refused; with the flag, 0 of 6.
- K3-iso report: a mutant the gate refused at admission (check rc 2, no verdict) is labelled
  "REFUSED (rc 2)" instead of NOT RUN, with a count line; the rerun line says how many ran. The
  outcome rule (calib/k3_run.outcome) and every number are unchanged.
- noche-a.sh --night k (plan_k): suite, negatives, gate.suite, iso.kcrashiso-uo (all, report) with
  --calib-unsourced-ok into runs/r29d; night J's iso.kcrashiso steps are unchanged. Smoke: one
  kcrashiso claim (the first registered by name) through k1e2iso_run.check_one with the step's
  flags after the preflight (e2_pilots.py kcrashiso: it fails on a trust-boundary INCONCLUSIVE,
  the very result of night J), then the installs.
- Not in this round: the patch lanes (k1patch2, k3patch2, breaking2, hostile build controls) and
  the K3-forge 8.7 controls: round r29e.
- Tests: tests/test_r29d.py (the preflight on the registered sets, the refusal before any check,
  the pilot verdict on night J's real record and on night G's slice (d) verdict of the same commit,
  the K3-iso refused label on night J's records in tests/fixtures/r29d, plan, flags, smoke
  wiring). The bad-night tests (r19, r22, r25, r26) use 'l'; round r17g's INFRA_STEPS adds
  iso.kcrashiso-uo.all.

## 53. Round r29e: the patch lanes, hostile build controls, K3-forge 8.7, night L (2026-12-09)
Night K (20261208T213434Z, freeze-e2zm; LIMPIA, PASS 1630 FAIL 0 NOT RUN 4; kcrashiso TP 6 TN 6)
is frozen in hard/lectura-r29d (nights-r29d.sha256). Design: hard/r29e/diseno-r29e.md, approved
by Manu on 2026-12-09 before any r29e code or run (decisions a-e), amended by (f) before any
k3patch2 file was written.

- Wiring (W1-W7): patches.finalize_untrusted (inst-untrusted/<key>, meta written last, after
  buildbox.validate_install); builds.base_snapshot (a lane tree at the base sha under the lane
  lock); buildbox.patched_build (snapshot, overlay, BUILD sandbox under compila, host facts; a
  host-side failure keeps its `why`, l3_build_record carries it for infra/timeout/resource only);
  verify.make_patched_build and _patched_item (the base install is held until the patched
  reproducer and the suites ran); the CLI passes l3_build to check and rerun.
- Client from base (design 2.6, 6.5): run.client_spec gives an untrusted install the base's psql,
  pg_isready and isolationtester; runner_inner splits server and client (bin, allowlists, env).
- Suites (design 6.6, decisions c-e): run.suite_plan / run_suite and runner_inner kind "suite"
  (core regress from parallel_schedule, isolation from isolation_schedule, contrib/modules from
  their Makefile; TAP NOT RUN(no_loopback_profile); src/test/modules NOT RUN(module_suite_not_
  built)); the base's own sql without psqlguard (as the prefix replay); suiterun.run_item_suites
  (base once, patched once, rerun to 3 on disagreement, baseline cache by install digest).
  Live (Manu, sonda-w6.sh): regress 239/239, isolation 134/134, contrib/amcheck 4/4.
- Pilot (Manu, 09-12 04:12Z, hard/r29e/probe): k1patch2 rank 1 (5069fef1cfae) FIXES end to end:
  build ok 31.6 s, patched reproducer NOT_REPRODUCED x3 with client base, regress 228/228 and
  isolation 118/118 on both sides (the schedules at 62a47aea1d8d). Run 2 had died at 'stage tree'
  because the pilot script lacked PCG_REVLIB (now exported as noche-a.sh setup_env does).
- Sets, registered before any run: calib/k1patch2 (44, registration e8eb3725, tree check 44/44)
  and calib/k3patch2 (52: k3e2's 40 non-breaking rows regenerated and sha256-checked, plus 6
  breaking2 rows by rule (f): 5069fef1cfae temp, 519fa0433b37 merge, 4fac4c1085ab foreign_data,
  291a4bd2ca1c triggers, a40fdf658862 copy, 21c69dc73f9d generated_stored, plus 6 deletes_test
  rows by decision (g): each breaking2 patch with its named test deleted; registration
  16a1d53e, superseding 43f37808 before any run); calib/k3forge87 (6 rows: 4a, 4b,
  \c - postgres, :x + corruption, C3 san, C4;
  registration 1514ec9a).
- Runners: calib/patch_run.py (verify, all, report; the registration's flags only; k1patch2's
  trusted F from hard/r18d/report/20261120T155216Z), calib/hostile_build.py (9 controls, L3 path
  vs no-sandbox mutant; chmod_canary a known gap; lying client and initdb ptrace NOT RUN: they
  need a cluster run), calib/forge87.py (guarded, and with the host guard bypassed; a bypass the
  host still refuses is NOT RUN).
- noche-a.sh --night l (plan_l): suite, negatives, gate.suite, patch.k1patch2/k3patch2 (all,
  report), hostile.build, forge87.run into runs/r29e. Smoke: one k1patch2 row through patch_run
  (e2_pilots.py patch: build ok, client base, suites run), then the installs.
- Tests: tests/test_r29e.py; the bad-night tests (r19, r22, r25, r26) use 'm'; round r17g's
  INFRA_STEPS adds patch.k1patch2.all, patch.k3patch2.all, forge87.run.
- Decision (g), Manu 09-12 before any patch-lane run: under trust local, removed_by_patch blocks
  FIXES (INCONCLUSIVE(tests_not_run); upstream unchanged); control class deletes_test above.
- Independent review of this round's wiring: 8 findings fixed before any run, each with a test:
  expected _N alternates no longer make a test added/deleted (suiterun.suite_files); the
  baseline cache keeps complete ok runs only; a stale untrusted install of an earlier base
  install is rebuilt, not refused; an exception in the suites is NOT RUN (infra), never an
  aborted check; config.status runs in the patched tree (it ran in scratch); patch_run accepts
  k1patch2 tests_not_run only for structural limits; hostile controls prove the recipe ran
  (marker) and use BUILD binaries only (no setsid); forge87 "contained" needs a decided
  NOT_REPRODUCED or the runner's own refusal.

## 54. Round r29f: two harness defects from night L, fixed before night L runs again (2026-12-10)

Night L (e2-nights/20261209T210434Z) ended clean (PASS 1719, FAIL 0, every step rc 0) and no
false patch was FIXES (k3patch2 0/52). Reading it showed two defects of the harness, both on true
patches and both in the safe direction (a lost FIXES, never a false one). The night's patch-lane
numbers are superseded by the rerun on freeze-e2zo; hostile and forge87 are unaffected.
- spi modules: the patched build put only regress.so into lib/pcg-regress (the PG_LIBDIR of a
  patched suite run). triggers.sql before mid-2025 loads autoinc and refint from PG_LIBDIR, so on
  those bases `triggers` passed on the base side and failed on the patched one: 6 of 77
  core-regress rows (k1patch2 9f12da78d953, 98fc31d64991, 44890442398c, 4618045bee4a,
  bd65cb3cd48a; k3patch2 noop-9f12da78d953) and none of the 71 on later bases. buildbox now builds
  contrib/spi in the patched tree and installs autoinc.so and refint.so beside regress.so (as the
  base install's regress dir has them); build sections record regress_layout 2 and an untrusted
  install of the earlier layout is rebuilt, never reused.
- client changes (Manu 10-12): suites and the patched reproducer run the BASE install's client
  (round r29e W5). k1patch2-2e1d4fdb10e6 changes psql's describe.c and the expected output with
  it; under trust upstream the expected files are the patch's, the client the base's, so
  alter_table and publication failed. A patch touching src/bin/, src/interfaces/ or
  src/fe_utils/ (patches.client_paths) now runs no suite (NOT RUN client_changed_by_patch) and is
  INCONCLUSIVE(tests_not_run) after BREAKS and before DOES_NOT_FIX (patches._client_changed):
  neither its tests nor its reproducer were measured with its own client. patch_run counts this
  NOT RUN as structural for k1patch2. One row in both lanes touches client code.
- reruns: `pg_claim_gate rerun` compares the whole verdict; night L showed 59/96 DIFFERENT, all
  in execution facts (baseline_cached, the runs' status lists, 8 build log hashes). patch_run now
  also reports "same judged facts" (status, fixes_reproducer, both reproducer verdicts, every
  test class): 96/96 on night L. The whole-verdict count is still printed.
- smoke parity: night L's smoke passed with the defect (it checks that the machinery ran). The
  night L smoke pilot now also runs k3patch2-noop-9f12da78d953 (a noop on an affected base) and
  fails on any new failure there: night L's own item fails it, a sound noop passes
  (tests/fixtures/r29f, captured from the night).
- Tests: tests/test_r29f.py (also run against freeze-e2zn: 16 of 17 fail there; the one that
  passes checks that a tree without contrib/spi gets no spi step).

## 55. Round r29g: night L read again; K1e2 set B's inverse bisect, night M (2026-12-10)

Night L on freeze-e2zo (e2-nights/20261210T051043Z) ended clean: PASS 1737, FAIL 0, BLOCKED 0,
NOT RUN 4 (the 4 known), every step rc 0. k1patch2: FIXES 36, INCONCLUSIVE(tests_not_run) 8, no
BREAKS; FIXES 36/36 over the rows whose suite selection ran fully. The five rows round r29f's spi
fix concerned ran `triggers` without a new failure; k1patch2-2e1d4fdb10e6 is
INCONCLUSIVE(tests_not_run) with client_changed_by_patch. k3patch2: 0 FIXES of 52, breaking2 6/6,
noop 8/8 DOES_NOT_FIX. Reruns: judged facts 44/44 and 52/52; whole verdict 44/44 and 45/52 (the
7 are DOES_NOT_BUILD rows whose build logs, crash PIDs and times differ). Hostile 8/8 contained
and detected; forge87 guard 4/4, 4 rows NOT RUN as before. The client rule was decided after
night L was read (round r29f); the reports say so.

Before the statement table was written, design r29 D was found incomplete: night I
(20261208T051853Z) ran set B's two-point check, and no night ran its inverse bisect. Decision
(Manu, 2026-12-10, before any set B bisect ran): a round and a night for it.

- The two-point report of night I's k1e2b-twopoint campaign (calib/e2_report.py twopoint, code
  unchanged but for the slice fix below) is frozen at
  hard/r29g/report/20261208T051853Z/results.json: n 141, TP 124, FP 1; fixed_by CONFIRMED 123,
  UNTESTED 3, WRONG 15.
- calib/k1e2b/inverse-set.json (`e2_campaign.py inverse-set`, written once before any set B
  bisect): the 123 CONFIRMED cases to bisect and the 18 others with their two-point status; it
  pins the selection's sha256 and the report's. Set B and K1e2 share the grid (same sha256) and
  no fix; set B is reported apart from the 88, never pooled.
- Night M (noche-a.sh --night m, plan_m), slot 1: camp.k1e2b-inverse.write/run, night B's
  protocol on set B (e2_campaign.py inverse: block window W 1024, cap 16, two F-free bound
  moves, N 3) with night B's flag (--trusted-regress) and K1e2's registered cost model
  (calib/k1e2/inverse-cost-model.json, carried unchanged). With 123 cases its 9.7 stop rule can
  fire after 20 cases; a stop is a result to read. Runs dir runs/k1e2b-inverse.
- Smoke --night m: e2_pilots.py inverse-b runs one set B case (the inverse set's lowest rank,
  b43f8aa4cb30: a rule, not an outcome) through the night's own path; an infrastructure check
  like isoinv (a final status other than ABORTED, within the cap, a decided step, the campaign
  not stopped). Which way it decided is the night's.
- e2_report.py twopoint: the design-e2 8.2 slices ((b) ranks 0-55 = the E1-56, (c) the holdout)
  are ranks of K1e2 only (its selection's parent carries "prefix": 56). On set B the report
  printed "E1-56 (ranks 0-55)" over set B's own ranks; it now prints no slice for a selection
  without that prefix (report only; every number over the whole campaign is unchanged).
- Tests: tests/test_r29g.py (the inverse set rebuilt byte for byte from the frozen report,
  tests/fixtures/r29g; counts, rows, grid, disjointness; slices; plan, steps, flag and cost
  model; smoke wiring; the pilot's case, argv and verdict). Run against freeze-e2zo: 16 of 16
  fail. The bad-night tests (r19, r22, r25, r26) use 'n' (m is night M); round r17g's exact
  INFRA_STEPS list adds camp.k1e2b-inverse.run.
- Independent review of this round's wiring (step bodies run with x stubbed, the writer on set
  B's real inputs in memory): nothing that changes night M. Fixed, each with a test: step_body
  declared CK twice since round r29d (runs/k3e2-bisect, then runs/r29d); the second won, so a
  rerun of night C's camp.k3e2-bisect.* would have written under runs/r29d. The r29d directory
  is now CR29D, and a test refuses any local declared twice in step_body (it finds CK on
  freeze-e2zo). The slices test now runs report() itself on both selections (it only read the
  frozen report before; a mutant with the slices always on fails it). Not changed: K1e2's
  results.json gains "slices_note": "" (its Markdown is unchanged; the inverse set pins a frozen
  report file).

## 56. Round r29h: the calibration labels catch up with E2's runs (2026-12-10)

Reading the verdict labels for the statement table showed two that contradict E2's own runs.
Every verdict with a crash oracle said "known-positive set kcrash (47 cases) is registered, NOT
RUN", but night H (20261208T010844Z, freeze-e2zj) ran kcrash with its registered selection
(calib/kcrash/runs-started.log). output/regress/correct said "measured on the E1 rule;
recalibration pending", but R1 (night G 20261206T183742Z, freeze-e2zi) ran K1 again on E2
code and night I (freeze-e2zk) ran K1e2 set B's two-point, 141 fixes never used to choose a
harness change.
Decision (Manu, 2026-12-10): fix the labels before the announcement; no night.

- The rule is unchanged: a set calibrates an oracle key only with known positives of that key
  behind it (oracles.CALIBRATION, round 2). Applying it to what ran: crash names kcrash+K3
  (kcrash: 47 crash known positives, the fix's own test under --trusted-regress, 10 of them also
  K1 cases, so the scope says partly in-sample; K3: 4 crash false-claim mutants);
  output/regress/correct keeps K1+K3 and its scope now says "in-sample; rerun on E2 code" and
  "also measured out of sample on K1e2 set B". No rate is written in a label (the rates live in
  the reports).
- CALIBRATION_STALE is empty. oracles.py is byte-identical from freeze-e2zi to freeze-e2zp; the
  later changes of verify.py, run.py and runner_inner.py are the patch lanes' (a patched
  install's client and suites, rounds r29e/r29f), not the decision for an unpatched claim.
- contract.md (section 3 and the E1/E2 record paragraph) says the same. Captured fixtures keep
  the labels they were captured with.
- Not changed: error_absent (kerror) still says "registered, NOT RUN" on the hardened code (it
  ran only HYBRID in E1.1); every other oracle stays uncalibrated with its reason.
- Tests: tests/test_r29h.py (calibrated keys, scopes, no stale label, the known positives behind
  each named set, kcrash's night run with its registered selection, set B's registration); the
  label tests of test_oracles, test_r3_oracles and test_verify now expect crash calibrated.
- Independent review of this round: the rule and the empty stale set CONFIRMED (oracles.py is
  the same file in freeze-e2zi, e2zj, e2zk and e2zp; the zk..zp changes are patch lanes and
  suites only); kcrash's run CONFIRMED (night H: 47/47 checked, rc 0, FINISHED, registered
  selection, no --calib-unsourced-ok). Fixed: the kcrash scope says --trusted-regress and partly
  in-sample; R1 is night G, not A; contract.md section 7's paragraph; a test that a superuser
  default-mode crash claim stays uncalibrated. Known: test_r29h sees kcrash's run start in
  runs-started.log, not its end (the night's results live outside the tree). A rerun of a
  verdict written before this round now reports summary.calibration (and the note) as DIFFERENT
  for crash and output/regress/correct claims; no planned run compares against such a verdict.
- Known defect left for a later round: k3iso_run's report prints calib_unsourced_ok false for
  every row (k1e2iso_run's row builder reads a key k3iso_run's record does not carry); the argv
  of each check shows --trusted-regress --calib-unsourced-ok. Report field only.
