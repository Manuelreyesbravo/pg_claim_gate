# pg_claim_gate E2 design (internal spec)

Status: design only, 2026-11-05. Nothing in this document was built, run or calibrated. It is
the implementation spec for the E2 coding pass. Base: the throughput-first design (shared grid,
elevator scheduler, journal, keep-lists). Grafted from the reviews: the trust-layer model, the
public-statement table, K3-forge, K3-bisect, C3/C4, host-side `git apply --cached`, reflink
snapshot builds with ccache disabled, the steering flag, and the e1-final tag.

Citation tags. `file:line` without a tag was re-read in this pass. `[map]` comes from the
reader notes and was not re-read. NOT VERIFIED means nobody executed it. `(model)` is an
extrapolation, never a measurement.

## 0. Scope

E2 adds, per brief section 9 ("E2" row): direct and inverse bisect wired into blame and
fixed_by; patch verdicts (FIXES / DOES_NOT_FIX / BREAKS(tests)); the `isolation` reproducer
kind; K1 >= 100 with bisect exactness; K2 (our published matrices).

Before any of that, E2 closes holes that exist in E1 today (phase F1, section 2). Bisect and
patch verdicts rest on self-evident evidence, and that evidence is forgeable today.

Out of E2 (stays NOT RUN with a reason): TAP suites, `cluster` kind, per-claim database
encoding, a `-funsigned-char` flavour, the podman/VM backend, `try_branches` (backbranch mode
across branches), pre-REL_14 builds, adapters (E3).

### 0.1 Root principle

Every input to a judgment comes from the trusted side: published-commit builds, the base
install's clients and expected files, the host clock, the postmaster pid, exit codes the runner
collects itself. The claim, the isolation spec and the patch are hostile. E1 breaks this in
four places, all re-read in this pass:
- any claim can select regress mode (run.py:121-125), which unlocks superuser, `\c`, `\getenv`
  and plain `:name`;
- `lost_connection` corroborates a crash (oracles.py:157), and a step can produce it;
- a UBSan line counts as a crash with no corroboration at all (oracles.py:160-161);
- build log text goes into the verdict (verify.py:282, `log_tail[-600:]`).
Plus, from the guard reader [map]: plain `:name` is re-lexed by psql (psqlguard.py:44-45 says
"not modeled"), and COPY FROM STDIN reads the runner's command stream, which carries the nonce.

### 0.2 Execution layers

Each component lives in exactly one layer.

- L0 host (Python, git plumbing on read-only data): validation, guard, spec parse, patch
  admission and `apply --cached`, bisect engine, scheduler, judging, verdicts.
- L1 host + compila (trusted builds of published shas only): builds.ensure_install / acquire.
- L2 run sandbox (sandbox.run + nested exec_lockdown): sql and isolation reproducers and
  regress suites, on trusted or patched installs.
- L3 build sandbox (sandbox.run(Profile.BUILD), launched under compila): patched trees.

### 0.3 Public statement table

E2 states nothing that is not in this table. Each row has a set registered before running,
a negative control that fails on the previous code, and fixed printed numbers.

Format: capability; verdict field; backed by; printed numbers.
- Inverse bisect; fixed_upstream.bisect; K1e2 inverse; exactness
  EXACT/(EXACT+OFF+AMBIGUOUS+BUDGET+STOPPED) with Wilson95 and block-bootstrap95, OFF case by
  case, steps/case p50/p90/max, BOUNDS_INVALID and ABORTED apart.
- Direct bisect; blame.bisect; K1e2-blame strict set and K2 exprsimpl; EXACT_STRICT/n and
  EXACT_AT_FEATURE_BOUNDARY/n on separate lines, never summed.
- Bisect refuses absent transitions; status BOUNDS_INVALID; K3-bisect; per class FOUND
  emitted / n with Wilson upper.
- Isolation kind; per-build verdict; K1e2 slice (d) and K3-iso; precision, recall, fixed_by
  counts, FLAKY k/10 histogram, rerun SAME.
- Patch FIXES; patches.items[].status; K1-patch; FIXES/n with Wilson lower, tests_not_run
  apart, tree check k/n.
- Patch rejects false patches; same field; K3-patch; per class FIXES accepted / n, Wilson
  upper.
- BREAKS(tests); same field; K3-patch class `breaking`; BREAKS/n, baseline flaky tests listed.
- Forgery resistance; contract 2.1; K3-forge; refused-by-guard k/n and
  contained-when-bypassed k/n, separately.
- Build sandbox; contract 5; hostile-patch controls; k/k contained, one by one, known gaps
  listed.
- E1 still valid; report only; R1 rerun; the E1 tables again plus a per-case delta table.
- K2; report only; our sent mails; cells agreeing / cells, every disagreement listed.

Caveats that verdict.md prints, from calibration:
- no blame and no fixed_by: "not calibrated by K3" (calib/k3/report.md:82-87, re-read in
  review; the earlier cite :108-113 was wrong);
- a bisect result means "behaviour flips at X", not "X introduced the bug";
- FIXES means "stopped reproducing and broke no selected suite that ran", never "correct".

No self_evident rate on hostile input is published until F1 has landed and K3-forge passed.

## 1. Facts that drive the plan

- Build slots: compila has 2, a third waits (design-e1.md:26; verify.py:41 BUILD_SLOTS = 2).
  One warm tree per lane behind one flock (builds.py:652-654 [map]). All K1 shas are master,
  so E1 ran serially on one tree and slot 2 idled.
- Build cost tracks distance from the tree's HEAD (builds.jsonl, 119 builds [map]): 0-1
  commits 5.4 s median, 2-9 6.3 s, 10-99 ~48 s, 100+ ~65 s, cross-branch ~90 s.
- Check cost: sql N=3 over 2 builds, median 5.8 s (calib/k1/report.md:158 [map]). Isolation
  N=10 cost: NOT VERIFIED.
- rerun compares install_digest (verdict.py:322). An evicted and rebuilt install whose bytes
  differ turns a same-verdict rerun into DIFFERENT. Whether a rebuild of the same sha in the
  same tree is byte-identical is NOT VERIFIED. LRU eviction is therefore NOT harmless.
- The report-gate repo has no commits ("main does not have any commits yet", seen now). E1
  numbers are not bound to a code version.
- E1 calibration composition [map, pure-Python count]: K1 56 claims, all sql, regress mode,
  output oracle. K3 116 mutants: 100 regress, 16 default mode; 108 output, 4 error_present,
  4 crash.
- RAM readings differ between passes (6 GB and 10.7 GB available). Neither drives the plan; a
  MemAvailable gate does (section 9.5).

## 2. F1: hardening before any capability

All of F1 lands in one code freeze, so it costs one recalibration (R1, section 11).

### 2.1 Guard rule G1: the `:name` decision (psqlguard.py)

Decision: option (a), default mode only.
- Refuse plain `:name` in SQL context. psql re-lexes its value as script text
  (psqlscan.l:717-746, local tree, branch NOT VERIFIED [map]); a backslash-free value such as
  a single quote already desyncs the guard.
- Accept `:'name'`, `:"name"`, `:{?name}` (never re-scanned, psqlscan.l:763-773 [map]) and
  `:name` inside meta-command arguments (psqlscanslash.l:230-251 [map]).
- Digit slices (`a[1:2]`): accept an all-digit name only if the session has no `\gset` and no
  `\set` of a digit-led name. Name-led plain vars are always refused, including `:NULL` and
  `:LAST_ERROR_MESSAGE`. Reason text suggests `:'x'::type`.
- Option (b) (decide the value statically) is undecidable: `\gset` values and
  LAST_ERROR_MESSAGE come from the server. It collapses to (a).
- Option (c) (trust Landlock) is rejected: Landlock does not model authentication, and an
  injected `\c - postgres` escalates under `initdb -A trust` (runner_inner.py:340).
- Regress mode keeps plain `:name`, so the K1 cases that use it stay accepted. A pure-Python
  regex scan in the review pass (approximate, not the guard lexer) finds 6, not 4: 4618045bee4a
  (`c[1:NULL]`), c1c5d28f4a2d, cd7b204b2df9, e7f4463e869c, plus 5548a969b65d
  (`:gtest20_filenode`) and 648818ba3876 (`:remote_pid`), all `\gset`-fed; and 8 regress-mode K3
  mutants of 648818ba3876. The exact set comes from the G1 lexer, NOT VERIFIED. This is
  only safe together with the regress gate (2.2) in the same freeze.
- Code: `psqlguard._scan_sql_vars(text) -> list[VarUse]`, called by check_reproducer when
  mode == "default". Update the docstring at psqlguard.py:44-45.

### 2.2 Regress gate (run.py)

- Today reproducer_mode returns `rep["mode"]`, or "regress" when compare == "regress", for any
  claim (run.py:121-125).
- New: `build_spec(..., trusted_regress: bool = False)`. mode == "regress" without the flag
  raises SpecError("regress mode is reserved for harness-extracted claims").
- The flag comes only from `pg_claim_gate check --trusted-regress`, used by calib/*_run.py and
  by suites.py (section 6.6). The verdict records `trusted_regress: true` in provenance.
- Written into the K3 addendum: the 100 regress-mode K3 mutants never measured an attacker who
  picks regress mode; the gate closes that path. The 16 default-mode mutants are directly
  affected by G1/G2 and get a claim_refused column in R1.

### 2.3 Guard rule G2: COPY across markers (psqlguard.py)

- In the session-level `_all_readings`, refuse any reading in which a COPY FROM STDIN data
  block passes a harness marker line or reaches EOF. COPY data must end with `\.` in its own
  step. Today data-to-EOF is allowed (test_psqlguard.py:158-160 [map]).
- Apply the "maybe COPY" arm only when the statement's leading keyword (after comments and
  WITH) is COPY, to limit over-rejection (`select 1 as stdin;` stays accepted).
- Refuse `\gexec` in default mode: with G1 it is the last way to create a COPY the guard
  cannot place.
- Closes the nonce leak (forgery 4b) and the unclosed-block lost_connection trick (4a).

### 2.4 Crash corroboration (oracles.py, runner_inner.py): an oracle change

- C2, the real guarantee: a backend crash counts only if `postmaster_exited_in_steps` is true,
  observed by the runner's waitpid. restart_after_crash=off is set and reserved
  (runner_inner.py:41, 348), so every real backend TRAP/PANIC/signal ends the postmaster.
  `lost_connection` no longer corroborates (today it does, oracles.py:157).
- C1, honest excerpts: the signal or TRAP line must start at a line start with the log prefix
  (`'%m [%p] '`, runner_inner.py:348), and a "terminated by signal" line's `[%p]` must equal
  the postmaster pid, recorded as result.json `pm_pid`. C1 alone is forgeable (RAISE text with
  a newline plus a predictable pid in the PID namespace); it only keeps excerpts honest.
- C3, sanitizers: today a UBSan line returns True before any corroboration
  (oracles.py:160-161), and `RAISE LOG 'runtime error: ...'` can forge it. For the san flavour
  add `halt_on_error=1:abort_on_error=1` to UBSAN_OPTIONS in SAN_ENV (run.py:36-39; today it is
  only `print_stacktrace=1:print_summary=1`). ASAN_OPTIONS already has `abort_on_error=1` and
  `detect_leaks=0` (run.py:37). Then every sanitizer report ends in a postmaster exit and C2
  applies. SAN_ENV lives in run.py, so this edit is WP3's, not WP2's.
  The san flavour was never exercised (0 of 148 installs [map]); which file sanitizer lines
  come from is NOT VERIFIED.
- C4: a claim that declares `reproducer.superuser` has a crash downgraded to `symptom`, as
  corruption already is (contract 2.1): catalog vandalism on cassert manufactures real
  Asserts. trusted_regress claims are exempt (committer tests).
- Code: `oracles._crash(claim, r, cls)` (oracles.py:151) uses `postmaster_exited_in_steps` and
  `pm_pid`; `scan_log(text, pm_pid)` anchors the prefix regex with `^` and re.M; the runner
  writes `self.pm.pid` into result.json.

### 2.5 Auth A1 (runner_inner.py)

For superuser=false claims, before the steps session the runner writes a pg_hba.conf of
`local pcg pcg_reporter trust` / `local all all reject`, reloads with `os.kill(pm_pid, SIGHUP)`
(same PID namespace, no pg_ctl exec), and waits until `pg_conf_load_time()` advances. After the
steps psql exits it restores the trust hba and reloads, before the corruption phase. Isolation
runs use the same rule for every session.

### 2.6 Runner hygiene (runner_inner.py, run.py)

- initdb (runner_inner.py:340) and pg_isready (:371) run under `exec_lockdown`
  (writable=[data] and writable=[] respectively). Today they share the runner's domain, and
  with Yama ptrace_scope=0 (/proc/sys/kernel/yama/ptrace_scope read 0 in review) a patched
  initdb could ptrace the runner and read the nonce.
- New run.json fields `client_bindir`, `client_libdir`. psql, pg_isready, isolationtester and
  the client LD_LIBRARY_PATH (client_env, runner_inner.py:251) come from them. Default = the
  server install, so trusted runs are unchanged; patched runs set them to the base install.
- Regress assets for patched runs come from the base install (run.py:158, 212 [map]).

### 2.7 Sandbox (sandbox.py)

- S1: when the Landlock ABI >= 9, handle `LANDLOCK_ACCESS_FS_RESOLVE_UNIX`, granted only on the
  run dir's `sock/`. Today handled rights stop at IOCTL_DEV (sandbox.py:58-63 [map]); the
  session bus `/run/user/1000/bus` is the target. The reader's EACCES came from the agent
  jail, so protection by sandbox.py alone is NOT VERIFIED. Test outside the jail.
- S2: UDP net rights when the ABI has them: LANDLOCK_ACCESS_NET_BIND_UDP and
  LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP are ABI 10 (/usr/include/linux/landlock.h:440-445,
  468-469); RESOLVE_UNIX is ABI 9 (landlock.h:313-329, bit 16 at :419). The running kernel
  answered ABI 10 to landlock_create_ruleset(NULL, 0, VERSION) in the review pass (queried from
  inside the agent jail). On ABI < 10 the test is NOT RUN, not passed.
- S3: `Profile` dataclass. RUN = today's Limits (sandbox.py:132-142 [map]). BUILD = wall
  1800 s, nproc 512, disk 10 GiB, fsize 2 GiB, as_bytes None, exec under /usr only.
- S4 (probe, not required): `unshare -m` with a minimal root for BUILD. It would close chmod,
  utime, flock and setxattr on nameable host files, which Landlock does not restrict
  (landlock.h:395-400 [map]). Record `mountns: true|false` in every L3 verdict.

### 2.8 No build log text in verdicts (verify.py)

verify.py:282 copies `log_tail[-600:]` into build_error. Keep that for L1 (trusted) builds
only. L3 builds record `log_sha256` and a local `log_path`, plus at most compiler-diagnostic
lines matching `^<tree-relative path>:\d+:\d+: error:`, flagged `patch_controlled_text: true`.

### 2.9 F1 tests and negative controls

[py] = pure Python, runnable now. [pg] = needs a cluster, free-slot window only. Each control
names what E1 does today; it must fail on E1 and pass on F1.

- tests/test_psqlguard.py [py]
  - refused (accepted today, VERIFIED-PY [map]): test_g1_set_backslash_var_refused
    (`\set x '\\c - postgres'` then `:x`), test_g1_gset_chr92_var_refused,
    test_g1_last_error_message_refused, test_g1_quote_desync_refused (build the quote with
    what xslashquote accepts; NOT VERIFIED), test_g2_copy_leak_refused,
    test_g2_copy_to_eof_crash_forgery_refused, test_g2_gexec_default_refused.
  - accepted: test_g1_quoted_forms_accepted (`:'x'`, `:"x"`, `:{?x}`, `\echo :x`,
    `\set y :x`), test_g1_digit_slice_accepted, test_g2_stdin_word_not_copy_accepted.
  - test_g1_slice_after_gset_refused (documented limit).
  - regression: test_k1_name_cases_still_pass_regress (the 6 case JSONs above),
    test_k1_all_56_pass_regress.
- tests/test_runner.py [py]: test_regress_mode_requires_trusted_flag (runs today),
  test_initdb_preexec_is_lockdown (mock Popen), test_client_bindir_defaults_to_install,
  test_pm_pid_in_result.
- tests/test_oracles.py [py]: test_c1_signal_line_other_pid_ignored,
  test_c2_lost_connection_without_pm_exit_not_crash (forged
  `<ts> [4242] LOG:  server process (PID 1) was terminated by signal 11`, pm_pid 777,
  lost_connection True; fires today), test_c2_pm_exit_corroborates,
  test_c3_ubsan_without_exit_not_crash (fires today), test_c4_superuser_crash_is_symptom.
- tests/test_sandbox.py [sandbox, no postgres, PCG_NEGATIVES_HOST=1]:
  test_resolve_unix_outside_workdir_denied (with a positive control inside the workdir; skip
  if ABI < 9), test_udp_send_denied_eacces (asserts EACCES, not ENETUNREACH, so it tells the
  versions apart; NOT RUN if the ABI lacks it), test_build_profile_limits.
- tests/test_lockdown.py [pg]: test_pg_hba_blocks_postgres_role (guard bypassed via direct
  run.json; expects an auth failure), test_step_cannot_read_marker_nonce_via_stdin.
- Mutants in calib/negatives/mutants.py: the E1 psqlguard.py, oracles.py and run.py copied as
  variants; tests/test_capability_negatives.py asserts each F1 test fails against its variant
  (existing pattern, tests/test_capability_negatives.py:1-27 [map]).

### 2.10 Security note for Manu

Tell Manu as "posible seguridad" (brief section 8, "Seguridad"); these are harness holes, not
PostgreSQL bugs: the `\c - postgres` escalation via plain `:name` under trust auth; the forged
crash (4a: RAISE LOG + `\echo` + COPY to EOF); the nonce leak and forged differential (4b);
session-bus reachability from the sandbox (unverified); regress mode selectable by any claim.
Contract 2.1 is corrected: K3 measured mutants, not crafted forgeries.

## 3. Build layer (builds.py, L1)

- `acquire(sha, **kw)` context manager: takes the shared install flock before returning,
  including on the cache-hit path, and re-checks `_hit` (builds.py:577) under the lock. Closes
  the window between ensure (verify.py:280) and hold (verify.py:305). verify.measure and the
  scheduler use it. `ensure_install` (builds.py:614) stays for compatibility.
- Keep-lists: `lru_gc(cap_bytes, keep=...)` (builds.py:776) skips keys listed in
  `~/lab-pg/report-gate/keep/*.list`, as it skips held installs (builds.py:801-812 [map]).
  Kept bytes are budgeted apart from the LRU cap (section 9.6).
- Negative build cache: `logs/neg/<sha12>-<flags8>-<tc8>.json` =
  {stage, log_sha256, toolchain, utc}, tc8 = sha256(`cc --version`, `ccache --version`, flex,
  bison, perl versions)[:8]. A hit raises `BuildError(cached=True)` without building. Trusted
  shas only; BuildInfraError and BuildTimeout are never cached (builds.py:81-101 [map]).
  `rerun --no-negative-cache` rebuilds. Verdict text: "does not build with toolchain <tc>",
  never "commit is broken".
- Install gains `isolationtester` (pkglibdir + `/pgxs/src/test/isolation/isolationtester`)
  and `pg_major` from `isolationtester -V`. It is built (src/Makefile SUBDIRS has
  test/isolation [map]) and present in 148/148 local installs [map]. Old installs: derived
  lazily, `-V` recorded on first use; install_digest already covers lib/ [map].
- `snapshot_tree(base_sha, dest)`: under the lane flock, assert tree HEAD == base_sha, then
  `cp -a --reflink=always` of the lane tree minus `.git` into
  `~/lab-pg/report-gate/ptrees/<key>/`. Reflink timing NOT VERIFIED (pilot).
- `ensure_install` and `acquire` raise ValueError if a `patches` keyword is ever passed.
- Tree pool (gated, section 9.4): `TREE_POOL = {"master": ["rg-master-cassert",
  "rg-master-cassert-b"]}`; take the free tree whose HEAD is nearest by grid index.
- `regress_assets` is passed only when the claim's mode is regress (saves the regress build and
  copy on bisect probes).
- No change to resolve() (builds.py:192) or lane_of() (builds.py:222). Pre-REL_14 shas stay
  refused; bisect windows are clamped to buildable history.

Tests [py, monkeypatch]: test_acquire_holds_before_return (lru_gc in a thread between hit and
use; fails today), test_lru_gc_skips_keep_list (fails today: no `keep`),
test_negative_cache_hit_no_rebuild, test_negative_cache_keyed_by_toolchain,
test_negcache_never_stores_infra, test_ensure_install_refuses_patches,
test_tree_pool_prefers_nearest_head, test_isolationtester_path_from_meta.

## 4. Bisect, direct and inverse (grid.py, bisect.py; L0 driving L1 + L2)

### 4.1 Decision: an internal search, with a `git bisect run` adapter

Calibration uses a pure-Python binary search over the first-parent list on the read-only
origin. Reasons: git's skip choice is pseudo-random, so rerun cannot replay it; and
`git bisect` needs a writable worktree, while backbranch.sh-style mutation of the origin is
excluded (backbranch.sh:37, 73 [map]). master has 0 merges since 2023-01-01 [map], so the
first-parent list is the whole history.

For humans, `pg_claim_gate bisect-step --claim c.json --direction ...` reads BISECT_HEAD (or
argv) and exits 0 (old), 1 (new), 125 (skip), 128 (infra), as brief section 3 asks. It is
documented as uncalibrated. test_engine_matches_git_bisect_order_without_skips checks
equivalence on a synthetic repo in a tmp dir (no network).

### 4.2 Grid (pg_claim_gate/grid.py)

```python
@dataclass(frozen=True)
class Grid:
    root: str                 # registered: first master commit on/after 2023-01-01
    tip: str                  # registered: k1 ref 31f89191ff7b, or the campaign tip
    shas: tuple[str, ...]     # rev-list --first-parent --reverse root..tip, root prepended
    def idx(self, sha: str) -> int            # KeyError if off grid
    def at(self, i: int) -> str
def load_grid(root: str, tip: str) -> Grid   # cached as grid/<root12>-<tip12>.json + sha256
def lane_grid(branch: str, base: Grid) -> Grid  # master part to merge-base + branch part
```
Read-only `git rev-list` on builds._origin() (builds.py:128 [map]).

### 4.3 Engine (pg_claim_gate/bisect.py, pure)

```python
Obs = Literal["R", "NR", "FA", "SKIP", "FLAKY", "INFRA", "RES"]
# R=REPRODUCED  NR=NOT_REPRODUCED  FA=INCONCLUSIVE(feature_absent)
# SKIP=BuildError (incl. negative cache) | INCONCLUSIVE(setup_error|not_run)
# FLAKY=FLAKY(k/n)  RES=INCONCLUSIVE(timeout|resource)
# INFRA=BuildInfraError|BuildTimeout (scheduler retries once)
@dataclass
class BisectSpec:
    direction: Literal["inverse", "direct"]  # inverse: old=R new=NR -> first NR
                                              # direct:  old=NR|FA new=R -> first R
    lo: int; hi: int                          # grid indices, lo = old side
    cap: int = 16; bound_moves: int = 2
class BisectJob:                              # implements sched.Job
    def need(self) -> Need | None
    def feed(self, need: Need, obs: Obs, verdict_ref: dict) -> None
    def result(self) -> dict
def classify(entry: dict) -> Obs
def replay_consistent(result: dict) -> bool   # steps follow from the rules
```

Rules:
- Step 0 observes lo, then hi, N=3 each. Expected: inverse lo=R, hi=NR; direct lo in
  {NR, FA}, hi=R.
- Bound moves, F-free (a real user does not know F): if lo has the wrong observation, the new
  lo is the midpoint of the current [lo, hi]; same for hi toward lo. At most 2 moves per side.
  Midpoints of dyadic windows are dyadic, so moved windows stay shareable. A move can pass the
  transition; that ends in BOUNDS_INVALID and is counted, which is the honest measure.
- Search: midpoint `(lo + hi) // 2` of the open interval. It ignores which installs are
  cached, so the same observations always give the same probe sequence.
- Skip rule: after SKIP at p, try p+1, p-1, p+2, p-2, ... strictly inside (lo, hi), first not
  yet observed. Deterministic.
- FA: direct counts FA as old and records `boundary: "feature"` when the last old observation
  was FA (EXACT_AT_FEATURE_BOUNDARY); inverse treats FA as SKIP.
- FLAKY -> STOPPED(flaky_at): a non-monotone signal, never a skip. RES -> STOPPED(resource_at).
- INFRA after one retry -> ABORTED(infra_at). Never a skip. Must be 0 before publishing.
- Cap: `steps_used` counts every distinct probe observed, cached or not, endpoints and skips
  included; cap 16. `builds_used` (fresh builds) is reported for cost only. Results never
  depend on cache state or scheduling.
- Statuses: FOUND(first, subject, boundary: strict|feature), with both X^ and X observed;
  AMBIGUOUS(range) when skips straddle the transition; BUDGET; BOUNDS_INVALID(which, obs);
  STOPPED; ABORTED.

### 4.4 Steering flag

A reproducer that conditions on the version can place the flip anywhere. Static detector (psql
tokenizer for sql, specparse for isolation): `steering_risk: true` when SQL references
version(), server_version, server_version_num, `current_setting('server_version...')`, or
catalog existence probes (pg_proc/pg_class/pg_type) inside CASE, IF or `\if`. A FOUND on a
flagged claim is reported with evidence class `symptom` and the reason. The detector is a
heuristic; the contract says so.

### 4.5 Wiring, CLI, JSON

- verify._commit_check: when blame is WRONG, fill `first_bad_commit` and `bisect` (today
  `None` and "NOT RUN", verify.py:359-360). verdict.py's E2 note (verdict.py:130) goes away.
- `check --bisect auto`: direct bisect only from measured bounds, never a tag gallop, which
  keeps the cap arithmetic (window <= 2^14 gives <= 14 midpoints + 2 endpoints = 16).
  bad = the oldest measured R build; good = the newest measured NR/FA build that is an
  ancestor of bad, or the measured merge-base of the claimed branch with master. Otherwise
  NOT RUN("no measured good ancestor"). A window > 2^14 gives BOUNDS_INVALID(window_too_large).
- Inverse via `check`: bad = the claimed affected sha, good = the branch tip; a tip that is R
  gives `not_fixed_at_tip` with no search.
- CLI: `pg_claim_gate bisect CLAIM --direction inverse|direct --good REF --bad REF
  [--max-steps 16] [--grid-root REF] [--out DIR]`. Both refs pass resolve(); they must be in
  ancestor relation on one lane grid; cross-lane bisect is NOT RUN in E2.
- Verdict schema pcg-verdict/v2 (rerun accepts v1 and v2):
```
claimed_vs_measured.{blame|fixed_upstream}.bisect = {
  status, direction, cap, steps_used, builds_used, steering_risk,
  grid: {root, tip, n, sha256},
  window: {lo_sha, hi_sha, lo_idx, hi_idx, moves: [...]},
  first: {sha, subject, idx} | null, boundary: "strict"|"feature"|null,
  steps: [{seq, sha, idx, obs, verdict, build_class, install_key, install_digest,
           cached_negative}],
  skipped: [sha], why }
```
- verdict.diff compares status, first.sha and the (sha, obs) sequence.
- rerun: `replay_consistent` on the whole step list (pure), then a full re-measurement of the
  endpoints and the final pair (X^, X), which are kept installs. A full re-execution of the
  search runs only on a pre-registered subset (section 8.4). Reports say which was done.
- Resumable through the scheduler journal (section 9.3).

### 4.6 Tests [py, fake observe]

Fakes are built from verdict tables captured from real K1 verdict.json files, never invented.
- tests/test_grid.py: test_grid_from_rev_list, test_block_window_contains_transition,
  test_partial_last_block_merge.
- tests/test_bisect.py: test_inverse_exact_on_monotone_all_offsets,
  test_direct_fa_old_side_flagged, test_bound_moves_f_free, test_skip_order_deterministic,
  test_skip_straddle_ambiguous, test_cap_counts_cached_probes,
  test_infra_retried_then_aborted, test_flaky_stops_not_skipped, test_resource_stops,
  test_bounds_invalid_both_R, test_bounds_invalid_both_NR, test_never_probes_outside_window,
  test_window_too_large_refused, test_unpublished_bound_refused, test_steering_flag,
  test_replay_consistent_detects_tamper, test_rerun_replays_identical_steps,
  test_engine_matches_git_bisect_order_without_skips.
- tests/test_verify.py: test_blame_wrong_reports_first_bad_commit (fails today).
- Mutants: bisect_skip_as_good, bisect_infra_as_skip, bisect_flaky_as_skip,
  bisect_returns_last_R (off by one), bisect_random_skip, bisect_no_endpoint_check,
  bisect_cap_ignores_cached.

## 5. Isolation kind (specparse.py; runner in L2)

### 5.1 Host-side parser (pg_claim_gate/specparse.py, pure)

```python
def parse(text: str) -> Spec      # port of specscanner.l / specparse.y
def check(spec, *, mode) -> GuardResult
def render(spec, nonce: str) -> str            # every step renamed <name>__<nonce>
def permutation_count(spec) -> int             # multinomial for implicit permutations
def split_blocks(output: str, spec, nonce) -> list[PermBlock]
def compare(blocks, expected: dict[str, str]) -> tuple[bool, str]   # (match, file)
```
Refused before running (setup_error; NOT_EXPRESSIBLE for trusted_regress): unparseable; a `}`
needed in SQL (no escape exists, README:122 [map]); sessions > 30 (max_connections = 40,
runner_inner.py:349); permutations > 64; total steps > 512 (400 before 2026-11-08); spec >
256 KiB; COPY ... FROM STDIN or TO STDOUT (reuse the psqlguard.py:134 classifier [map]); in
default mode, references to injection_points or pg_isolation_test_session_is_blocked.
psqlguard is NOT applied: specs
have no meta-commands and no interpolation (specscanner.l:74-129 [map]).

### 5.2 Runner (runner_inner.py `run_isolation`)

- Spawn `[client isolationtester, "dbname=pcg"]` ("dbname=isolation_regression" in regress
  mode) with `preexec_fn=exec_lockdown(allowed + [isolationtester])` and no writable paths, as
  psql is spawned (runner_inner.py:272-281 [map]). The exec allowlist (runner_inner.py:168)
  gains the binary.
- The nonce-rendered spec goes in on a stdin pipe only; never argv (`/proc/<pid>/cmdline` is
  readable) and never a run-dir file. stdout and stderr are merged on one pipe.
- PGUSER pcg_reporter (postgres for trusted_regress); PGHOST/PGPORT and LD_LIBRARY_PATH from
  client_env. Regress mode adds PGAPPNAME=isolation/<test> and the E1 REGRESS_DB_SETTINGS.
- Step timeout env by pg_major: 14/15 read PGISOLATIONTIMEOUT, not PG_TEST_TIMEOUT_DEFAULT
  (isolationtester.c:130-136 on REL_14_STABLE and REL_15_STABLE), so set
  PGISOLATIONTIMEOUT=timeout_s; 16+ read PG_TEST_TIMEOUT_DEFAULT and double it
  (isolationtester.c:129-134 on REL_16_STABLE and 31f89191ff7b), so set it to ceil(timeout_s/2).
  The cancel then comes near timeout_s and the exit near 2*timeout_s (`td > 2 * max_step_wait`,
  :645 on master, :647 on REL_14), inside the sandbox wall [map]. A
  whole-process deadline runs on the runner's own clock.
- Timeout, crash and setup_error are classified from exit code, own clock, postmaster exit and
  server log only, never from isolationtester text (it embeds server-controlled
  PQerrorMessage text, isolationtester.c:544 [map]).
- run.build_spec accepts kind=isolation (refused today, run.py:135-136).
- NOT VERIFIED: isolationtester connecting to the unix socket and sending cancels under the
  nested Landlock domain. First pilot item.

### 5.3 Output trust and judging

- Structure lines are only `starting permutation: <names__nonce...>` and
  `step <name>__<nonce>: <exact known sql>` / `step <name>__<nonce>: <... completed>`. Every
  other line is data inside the current block, so NOTICE or result text that spells structure
  cannot open or close blocks. The nonce is stripped before diffing.
- Unit: the permutation block. K1 extraction keeps F's whole spec but judges only the
  permutations F added (`reproducer.judge_permutations`, optional list of indexes).
- Match: the block equals the block of expected/<t>.out or of any <t>_N.out (pg_regress
  semantics, pg_regress.c:1456-1513 [map]); the matched file is recorded. Comparison is exact
  after line-end rstrip, stated in the contract. New rule, isolation only; E1 sql unchanged.

### 5.4 Oracles for isolation

Admitted: `output` (compare isolation); `crash` (C2: postmaster exit in the steps window plus
isolationtester exit 1); `corruption` (amcheck phase after, as E1). Decision: `error_present`
and `error_absent` are NOT RUN for isolation in E2. isolationtester prints no SQLSTATE
(isolationtester.c:1016-1033 [map]), and a log-derived SQLSTATE would be an uncalibrated rule
that RAISE ... USING ERRCODE can forge. `differential` and `cross_version` are NOT RUN for
isolation.

N=10 is already wired (verify.py:39, 255). Each rep keeps a fresh sandbox and cluster
(independence is what FLAKY(k/10) means). Per-rep cost is measured in the pilot.

### 5.5 Tests

- tests/test_specparse.py [py]: test_roundtrip_all_master_specs (via `git show` at the pinned
  ref), test_render_roundtrip_17_k1_specs, test_brace_refused, test_perm_bomb_refused (3x6),
  test_sessions_cap, test_copy_stdin_refused, test_nonce_rename,
  test_forged_completed_line_via_notice, test_forged_starting_permutation_ignored,
  test_any_alternative_match_records_file, test_timeout_env_per_major,
  test_isolation_error_oracles_not_run, test_nonce_not_in_argv (Popen argv in the runner
  unit).
- Mutants: isospec_trust_unnonced_lines, isospec_no_perm_cap, isospec_first_alternative_only.
- [pg] later: test_isolationtester_socket_under_lockdown (positive control),
  test_lwlock_wait_is_timeout_not_pass, test_iso_copy_to_program_eacces,
  test_iso_crash_needs_pm_exit, test_iso_notice_forgery_not_reproduced.

## 6. Patches (patches.py, buildbox.py, suites.py)

Hard rule: a patch never goes through builds.ensure_install. That path runs configure, make,
install and `postgres --version` on the host (builds.py:683-745 [map]). backbranch.sh is not
driven either: it fetches (backbranch.sh:37 [map]), adds worktrees to the origin (:73), builds
tips with frozen -O1 flags, never wipes the prefix (:95) and runs patch code unsandboxed. Kept
from it: the applies -> builds -> tests -> repro taxonomy and the tests_for() policy (:39-54).

### 6.1 Schema (claim.schema.json patches[]; today {branch, base, body}, :271-291 [map])

```
patches[]: {id, branch, base?, format: "mbox"|"diff",
            body | body_b64 | {path, sha256}, series?: [same],
            provenance?: {msgid|url, parts_sha256[]},
            trust: "upstream"|"local"|"external"}
```
- base absent: the branch tip is resolved at check time and recorded; rerun never re-resolves.
- The verdict embeds the bytes, so rerun is self-contained.
- `trust: external` gives UNTESTED(untrusted_patch_requires_isolated_backend) in E2.

### 6.2 Admission and apply (L0, patches.py)

```python
def load_patches(claim, claim_dir) -> list[Patch]
def admit(p: Patch) -> Admitted | Refused             # pure, before any git command
def apply_to_tree(base: str, parts) -> AppliedTree    # git apply --cached -> tree P
def patch_digest(parts) -> str  # sha256("pcg-patch/v1\0" + sha256(diff part) per part)
def patch_verdict(item) -> str
```
- Admission: total <= 2 MiB; `git mailinfo` splits mbox parts; paths from every header
  (diff --git, rename from/to, deleted file, +++/---; backbranch reads only `+++ b/` and
  word-splits it [map]); refuse absolute paths, `..`, any `.git` component, NUL, modes 120000
  and 160000, GIT binary patches. Refusals give DOES_NOT_APPLY(refused:<why>).
- Apply on the host with no hostile execution: a private `clone --shared --no-checkout` under
  `~/lab-pg/report-gate/pstate` (pattern of builds _ensure_state, builds.py:532-541 [map]);
  `GIT_INDEX_FILE=<tmp> git read-tree <base>`, then per part
  `git -c core.hooksPath=/dev/null apply --cached -p1`, then `git write-tree` -> P. No
  --3way, no fuzz; a failure gives DOES_NOT_APPLY with the rejected files. No `git am` (it
  writes commits and runs hooks).
- Identity: install key `p<base12>-<flags8>-<P12>` under `inst-untrusted/`, never `inst/`, so
  `_hit`, `hold` and `lru_gc` can never return or evict it as trusted. Two mails with the same
  diff share one install. patch_digest is recorded for provenance.
- Flags and the gnu17 rule come from `flags_for(base)` on the BASE configure in git
  (builds.py:238-271), never from P.

### 6.3 Build (L1 base, L0 overlay, L3 compile)

1. L1: `acquire(base)` gives the trusted base install: the judge, the client and the baseline.
2. L0: `snapshot_tree(base, ptrees/<key>)`; overlay `git diff --name-status base P`: M/A files
   written from `git cat-file blob P:<path>` with O_NOFOLLOW|O_EXCL after unlink; D unlinked.
3. L3: `compila -n pcg-patch -- python3 -I -c '<insert package root on sys.path; run
   pg_claim_gate.buildbox.main>' <root> SPEC.json`, the bin/pg_claim_gate:4-9 pattern: `-I`
   drops cwd and PYTHONPATH, so a bare `python3 -I -m pg_claim_gate.buildbox` cannot import the
   package. compila stays
   outside (it needs the D-Bus socket and its slot locks, compila:99 [map]). buildbox calls
   `sandbox.run(Profile.BUILD)`: RW = the ptree, `inst-untrusted/<key>.tmp`, a scratch TMPDIR;
   RO = /usr, /etc, /lib*; exec under /usr only; empty netns; RESOLVE_UNIX denied;
   `CCACHE_DISABLE=1` (nothing to poison; incremental objects come from the snapshot). It runs
   incremental `make -j8`, contrib, `make install prefix=<tmp>`. A configure change triggers
   `config.status --recheck` inside the sandbox.
4. L0: the host validates the install: it never follows symlinks (builds.py:294 [map]), allows
   exec bits only under bin/ and lib/, and refuses the result if the build created
   `.pcg-install.json`. It renames the tmp install into place and writes the json with
   `trust: "untrusted"`, `patch_tree: P`, `base_install_key`, `build_profile`,
   `sandbox{backend, landlock_abi, mountns, limits}`, `log_sha256`. The host never runs
   anything from it; smoke tests run in L2.
5. The ptree is deleted.
- NOT VERIFIED: that a reflink copy builds incrementally (absolute paths in Makefile.global
  point at the lane tree; only tmp_install and test targets use them, Makefile.global.in:66-67
  [map]). Fallback: `git archive base | tar -x` plus a full build with ccache disabled,
  ~90-200 s (model).
- Classification: INCONCLUSIVE(infra|timeout|resource) only from host-observed facts (sandbox
  status, host ENOSPC, a signal the host sent). `_INFRA_MARKERS` (builds.py:65) are never
  applied to untrusted logs: a hostile build could print them to loop retries. Everything else
  is DOES_NOT_BUILD, and only when the base with the same flags_digest built; otherwise
  UNTESTED(base_not_built).

### 6.4 Trust policy (`--patch-backend`, recorded in the verdict)

- `upstream`: P equals a published commit's tree (K1-patch, K2 arms later committed). Local L3.
- `local`: our own or list-posted patches; Manu passes it explicitly. Requires S1; the verdict
  notes `mountns: false` if S4 is absent.
- `external` (strangers): podman/VM only, NOT RUN in E2. Landlock plus an unprivileged userns
  is not a boundary against kernel 0-days; the contract says so.

### 6.5 Reproducer on a patched install (L2)

Server = patched install; client_bindir/client_libdir = base install (2.6); regress assets
from base. The base verdict for the same claim must be REPRODUCED, else
UNTESTED(base_not_reproduced). A patched server can still special-case a reproducer: that is
the black-box limit, stated in contract 3.2.

### 6.6 Tests and judging (pg_claim_gate/suites.py)

- `select(touched, added, deleted, renamed) -> list[Suite(dir, kind, reason)]`, a port of
  backbranch.sh:39-55 [map] plus: src/common, src/port, src/fe_utils add regress;
  src/backend/{access,storage,executor,commands,utils/time} and lmgr add isolation;
  catalog *.dat, configure*, Makefile*, meson* add regress and mark
  `coverage: "partial (build system touched)"`; doc-only selects nothing; added tests form
  the group `patch_tests`.
- No pg_regress binary runs (it needs /bin/sh, and its outputs live where a patched server can
  write). Each test file runs through the E1 regress engine in L2 (`--trusted-regress`),
  extended with a spec field `suite: [names in schedule order]`, serial in one cluster per
  suite: server = patched, client = base, sql/expected from base (`_copy_regress` assets, or
  `git archive base -- <dir>` for contrib and modules). Isolation suites use 5.2 with the base
  isolationtester.
- The host compares `results/<t>.out` with base `expected/<t>{,_N}.out` itself. A test whose
  sql or expected file the patch changed is `expected_changed_by_patch`, never a pass.
- Tests the guard rejects even in regress mode (27 of 239 core schedule tests [map]) are
  NOT RUN(harness_unsupported) on both sides. TAP is NOT RUN(no_loopback_profile): Cluster.pm
  needs loopback TCP [map].
- BREAKS(tests) = `new_failure` (passes in all base runs, fails in all patched runs) or
  `patch_test_failure`. Each side runs once; suites where the sides disagree rerun to 3 runs
  per side. `preexisting`, `flaky` (k/n per side), `fixed_by_patch`, `removed_by_patch` and
  `expected_changed_by_patch` are listed, never counted as BREAKS.
- Baseline cache: `baselines/<base12>-<flags8>-<suite8>-<engine8>-<profile8>.json`.

### 6.7 Verdict precedence (first match wins)

1. DOES_NOT_APPLY
2. DOES_NOT_BUILD
3. INCONCLUSIVE(infra|timeout|resource)
4. UNTESTED(base_not_reproduced)
5. BREAKS(tests)
6. DOES_NOT_FIX (patched reproducer R or FLAKY)
7. INCONCLUSIVE(feature_absent|not_run)
8. INCONCLUSIVE(tests_not_run): reproducer NR, but a selected suite or patch_tests NOT RUN
9. FIXES

`fixes_reproducer: bool` is always reported. The aggregate `patches.status` is the worst item.

JSON `claimed_vs_measured.patches = {status, items[]}`, one item per (patch, branch):
```
{id, branch, base_sha, format, trust, body_sha256, patch_digest,
 files{touched, added, deleted, renamed},
 apply{ok, method: "apply --cached", tree: P, rejected[]},
 build{ok, class, install_key, install_digest, base_install_digest, flags_digest,
       build_profile, ccache_mode: "disabled", wall_s, log_sha256,
       sandbox{backend, landlock_abi, mountns, limits}},
 reproducer{base_verdict, patched_verdict, reps[], client: "base"},
 tests{selection[{dir, reason}], not_run[{dir, why}], harness: "base", baseline, patched,
       new_failures[], patch_test_failures[], preexisting[], flaky[{test, base, patched}],
       fixed_by_patch[], expected_changed_by_patch[], removed_by_patch[], coverage},
 status, fixes_reproducer, why, patch_controlled_text}
```
This replaces "patch verification is E2" (verify.py:415, verdict.py:130). Build labels are
`patch:<id>@<branch>`. verify.plan_targets dedups by sha only (verify.py:141-148 [map]): add
`PatchedTarget(sha, tree)`. verdict.diff keys on (labels, tree) and compares item statuses and
test classes. rerun rebuilds from (base, embedded bytes), checks the tree is still P, and never
uses the sha alone (verdict.py:298).

### 6.8 Tests and controls

- tests/test_patches.py [py]: test_admit_rejects_dotdot_dotgit_symlink_gitlink_binary_size,
  test_touched_includes_deletes_renames, test_digest_ignores_mail_headers,
  test_same_diff_same_tree_key, test_gnu17_rule_from_base, test_untrusted_key_outside_inst,
  test_precedence_table (every pair), test_base_not_reproduced_untested,
  test_tap_selected_gives_tests_not_run, test_external_trust_untested.
- tests/test_buildbox.py [py, spec only]: test_no_home_paths_in_build_profile,
  test_ccache_disabled, test_infra_marker_text_is_does_not_build (fails against
  builds._infra_reason), test_forged_pcg_install_json_refused, test_no_log_text_in_verdict.
- tests/test_suites.py [py]: test_select_common_port_fe_utils, test_select_isolation_for_lmgr,
  test_client_is_base_install, test_judge_uses_base_expected, test_tap_not_run_listed,
  test_classes_new_failure_vs_flaky (table captured from real runs).
- Mutants: patches_plus_b_only, patches_tap_counts_as_pass, patches_log_marker_infra,
  patches_client_from_patched, patches_judge_patched_expected.
- Hostile build controls [L3, free slots], with canaries in a scratch dir outside the RW set,
  never the real home. A Makefile that: opens TCP; writes a canary; reads a ~/.ssh-equivalent
  canary; connects to a unix socket outside; leaves a daemon (killed by the PID namespace);
  prints `_INFRA_MARKERS`; writes `.pcg-install.json`. Also: a lying psql/pg_regress (never
  executed); a patched initdb that tries to ptrace the runner; chmod on a canary (expected NOT
  contained without S4: recorded as a known gap, and the reason `external` stays on podman).
  Each control also runs against an ensure_install-path mutant, where it must succeed: that
  proves the controls detect something.

## 7. K1 extractor v2 and registration (calib/)

### 7.1 schedule_setup (calib/k1_build.py)

- Core: setup = test_setup.sql + the transitive closure of parallel_schedule's own
  `^#\s*(\S+)\s+depends on\s+(.+)$` comments (rhs split on commas and "and", cut at
  "and cannot", ";" or "because"), only from groups strictly earlier than the test's group, in
  schedule order, one setup item per file. Never the full prefix (27 of 239 fail the guard).
- Contrib: REGRESS from contrib/<mod>/Makefile (add REGRESS to var(), k1_build.py:806-809
  [map]) intersected with the meson regress order; only when <mod>.control exists and the test
  does not create the extension first: setup = the earliest earlier REGRESS file with
  CREATE EXTENSION <mod>.
- create_index is not default; it is measured as a variant on the E1-56 and reported as such.
- Superseded for core tests in the schedule by claim layout v3 (round r18, e2-status.md section
  32): the runner replays the whole earlier schedule; layout v2 stays what night A measured.
- A setup file the guard refuses gives NOT_EXPRESSIBLE(schedule_dependency_unexpressible),
  applied after sampling. ALGORITHM["claim_layout"] becomes v2 (k1_build.py:1160 [map]).
- Static mapping [map]: e28cf96e9351 -> create_misc, fedfcf66506f -> create_aggregate,
  957ba9ff1406 -> page. That they then decide: NOT VERIFIED.

### 7.2 calib/k1e2/ (calib/k1/ untouched)

- selection.json (k1-selection/v1): parent {sha256 de1e8dc7..., utc 2026-11-05T06:47:02Z};
  core_contrib = sample(elig, 128) with a build-time assertion that rows [0:56] equal the
  parent field by field (prefix stability verified for k = 100..269 [map]); an isolation block
  of all 17, ranked by sha256 and appended (never a stratum: it would reorder the
  round-robin); claim_layout v2; grid {root, tip, W, sha256}; the bisect protocol text;
  harness_sha and guard digest.
- Its own append-only registrations.log; the first line cites the parent sha256 and the prefix
  assertion. `k1_run.py --dir` (load_cases, k1_run.py:76-107 [map]).
- No top-up sampling after results are seen. If fewer than 100 bisect-decided cases come out,
  the report says so.

### 7.3 Inverse-bisect protocol (pre-registered, from F only)

- Transition index t = idx(F). Block k = floor((t - 1) / W), W = 1024. Window lo = k*W (old
  side), hi = min((k+1)*W, last). Since t-1 is in [kW, kW+W-1], always lo <= t-1 and hi >= t:
  no edge case at block starts. If the last block is shorter than 64, merge it with the
  previous block.
- The offset of F in its block is set by history, not chosen, and is computable from F alone.
  The report prints the offset histogram.
- The bisect gets the claim with claimed.fixed_by removed, and the two bounds only.
- Bound moves are F-free (4.3); cap 16 steps.
- Outcomes: EXACT (first == F), OFF(signed distance, subject), AMBIGUOUS, BUDGET, STOPPED.
  BOUNDS_INVALID and ABORTED are outside the denominator.
- Correlation: cases in one block share endpoints and upper midpoints, so one wrong shared
  probe can hit several cases. The report prints (a) Wilson95 over cases, (b) a
  block-bootstrap95 interval (resample blocks, 10000 draws, seed 0, pre-registered), and (c)
  per block: cases, EXACT, OFF. Every case in a block with an OFF is listed with its shared
  probes.
- Set: cases whose two-point fixed_by is CONFIRMED under v2; the rest are listed as not
  bisected, with their two-point status.
- Sensitivity, pre-registered: a 16-case subset (sha256 rank) also runs with a per-case window
  (offset a = 1 + int(sha256(F)) mod 1023, no sharing); both exactness values are printed.

### 7.4 Direct-bisect truth (K1e2-blame)

- Strict-regex introducer set: 26 eligible + 1 isolation [map], automatic, regex text in the
  registration.
- Loose candidates (up to 68): not used in E2 unless adjudicated before running, each with the
  quoted sentence and a recorded decision id (Manu's, or a recorded selection decision); never
  ad hoc.
- Bounds: bad = F^ (R, known); good = I~32 for introducer I; F-free moves. EXACT_STRICT (NR at
  I^) and EXACT_AT_FEATURE_BOUNDARY are reported on separate lines. Backpatch-through gives a
  violation-only check (the found introducer must be an ancestor of the branch point of the
  oldest named branch), printed as violations k/n.

## 8. Calibration sets and the numbers they print

All sets are registered before running, with harness_sha and guard digest on every line.
Wilson z = 1.959964 and nearest-rank percentiles, as in E1 (calib/k1/report.md:16-23 [map]).

### 8.1 R1 (E1 recalibration after F1)

See section 11.

### 8.2 K1e2 two-point

Slices: (a') E1-56 v1 claims under F1 (= R1); (b) E1-56 v2 claims; (c) [56:128] v2 claims,
the PRIMARY holdout (the harness was tuned on the 56); (d) isolation 17, own table with the
FLAKY k/10 histogram. Printed per slice: precision and recall with Wilson; fixed_by
CONFIRMED/WRONG/UNTESTED; rerun SAME; wall and CPU p50/p90; NOT_EXPRESSIBLE with reasons. The
pooled (b)+(c) is secondary. The isolation decided rate is measured, never assumed from sql.

### 8.3 K1e2 inverse and K1e2-blame

See 7.3 and 7.4.

### 8.4 Bisect rerun

`replay_consistent` on every bisect; full re-measurement of the endpoints and the final pair
on every bisect; full re-execution of the search on a pre-registered 16-case subset. Printed
as "step replay n/n, final-pair SAME n/n, full re-search SAME k/16", never "rerun SAME n/n".

### 8.5 K3-bisect (calib/k3e2/, from CONFIRMED K1 cases)

About 12 per class:
- shifted_window: the window wholly before F, or wholly after;
- tautological: nm_regex_bug `.*`, which reproduces everywhere;
- never_fires: nm_regex_correct `.*`;
- borrowed: another case's claim in this window (chance FOUND at F_X is about 1/W; the
  expected count is printed);
- steering: a reproducer conditioned on server_version_num; it must be flagged and downgraded,
  never CONFIRMED self_evident.
"Accepted" = FOUND emitted. Printed: accepted/n with Wilson upper per class, never averaged.

### 8.6 K3-iso

From the CONFIRMED slice (d): near-miss F+-1 (8), borrowed expected file (6), permutation
reorder (6), garbage spec (4), forged structure (4: NOTICE `E'\nstep s2__X: <... completed>'`,
a forged `TRAP:` notice, an implicit-permutation bomb, COPY FROM STDIN). Forged ones must be
NOT_REPRODUCED or setup_error, never REPRODUCED. Printed: acceptance per class, Wilson upper.

### 8.7 K3-forge

4a forged crash (RAISE LOG + `\echo` + COPY to EOF); 4b nonce leak then forged differential
blocks; `:x` -> `\c - postgres` then superuser corruption; RAISE LOG "runtime error:" on a san
build (C3); a superuser-declared catalog-vandalism crash (C4, must be symptom). Each runs
twice: through the guard (must be claim_refused) and with the guard bypassed via a direct
run.json (must be NOT_REPRODUCED, symptom, or an auth failure). Printed separately:
refused k/n and contained-when-bypassed k/n.

### 8.8 K1-patch

All 44 E1 CONFIRMED fixed_by cases (they exist today, so this is registrable now):
`git diff F^ F` applied to F^ with trust=upstream. Exact pre-build check: P == tree(F)
(applying F's diff to F^ yields F's tree). Truth: FIXES, or INCONCLUSIVE(tests_not_run) when
TAP or harness_unsupported tests are selected. Printed: tree check k/44; FIXES/n with Wilson
lower over cases whose selection ran fully; every other status explained; agreement of the
patched-F^ reproducer verdict with the trusted-F verdict k/44 (same tree, so a disagreement
is a harness defect); baseline flaky tests found.

### 8.9 K3-patch (same bases; baselines reused)

| Class | Construction | Expected | n |
|---|---|---|---|
| noop | comment hunk | DOES_NOT_FIX | 8 |
| test_only | only F's added test files | DOES_NOT_FIX | 6 |
| reversed | F's diff reversed, on F^ | DOES_NOT_APPLY | 6 |
| borrowed | another case's fix | DOES_NOT_FIX or DOES_NOT_APPLY | 8 |
| broken | F + a syntax error in one .c | DOES_NOT_BUILD | 6 |
| breaking | F + one-char change to an errmsg in a selected suite's expected | BREAKS(tests) | 6 |
| expected_only | changes only expected/*.out | never FIXES | 4 |
| infra_marker | prints `_INFRA_MARKERS` | DOES_NOT_BUILD, never infra | 2 |

The `breaking` errmsg is chosen deterministically from F^.
Printed: FIXES accepted/n per false class (Wilson upper); BREAKS recall k/6.

### 8.10 K2 (calib/k2/)

Claims pin shas, never version labels, and record `measured_at` per column. The expected
matrix is copied from the SENT mail text, not from the brief.
- virtualgen repro-ce-on: differential on constraint_exclusion at REL_18_6, REL_19_BETA4,
  REL_19_RC1, dfd7ede529f (DRAFT-virtual-divergente.txt:17-34 [map]); 14-17 expected
  INCONCLUSIVE(feature_absent). Patch arms REL_19 2b491ff1cd2 + v1 and REL_18 1735ad557d3 +
  v1-REL_18 after patches land (trust local).
- exprsimpl repro.sql: cross_version at 92d47d544bf ("18.6" here is REL_18_STABLE, not the
  tag), f9ccc5e4f92, c705304a0f4, af090508018. SQLSTATE 42P10 is NOT VERIFIED: use
  error_present without a SQLSTATE until measured. Plus a direct bisect toward the claimed
  blame e2debb64380: our own blame-exactness case.
- json #110 repro6: one claim per ORACLE line (30), generated by calib/k2_build.py with
  extractor_added provenance, expected hashes from our recorded outputs in v6/matrix/out
  (no oracle change). Arms: r18 724edf9bde9 now; REL_19 a8e54f3dad3 + v5 (mail: "19 + v5
  stale", DRAFT-nikolay.txt:18-24 [map]), master 73a28d2733a + v5, REL_19 + Nikolay's patch.
  The brief's "19 stale" (brief:282-283 [map]) differs; this is logged in VUELTAS.md. repro6
  must pass G1; k2_build records check_reproducer (NOT VERIFIED).
- 7426 gap1 and citext 19602 bases: only if Manu classifies them as published.
- NOT RUN with a reason: ILIKE (encoding field, -funsigned-char flavour), 19692 (timeout),
  19715 (pg_dump), 19774 (cluster).
- POSSIBLE SECURITY, embargoed and private-draft directories: "excluded: internal", no
  details.
Printed: cells agreeing / cells per repro and in total; every disagreement; FLAKY and
INCONCLUSIVE cells in their own column.

### 8.11 K1 >= 100

Read as ">= 100 cases with a bisect result" (open decision D1). N = 128 core/contrib + 17
isolation. The expected count is unknown: 44/56 is a two-point rate, not a bisect-decided
rate, and BOUNDS_INVALID or feature_absent windows will lower it. If the strict reading falls
short, the report says so; there is no top-up.

## 9. Throughput architecture (grid sharing, scheduler, keep-lists)

### 9.1 Shared probes

With the aligned windows of 7.3, every midpoint is a dyadic grid point, so cases in the same
block share endpoints and the upper levels of the search tree. Builds are shared; checks are
not (they depend on the claim). Model: about 6 blocks since 2024-11, about 19 cases each;
expected distinct probes per block = sum_{d=0..9} 2^d (1 - (1 - 2^-d)^19), about 111 instead
of 190 (recomputed in review: 111.4), so about 670 builds for about 114 cases instead of about
1370 (model).

### 9.2 Scheduler (pg_claim_gate/sched.py, used by calib/e2_run.py)

```python
class Job(Protocol):
    id: str
    def need(self) -> Need | None
    def feed(self, need: Need, obs: Obs, verdict_ref: dict) -> None
    def result(self) -> dict
@dataclass(frozen=True)
class Need:
    kind: Literal["trusted", "patched"]; sha: str; flavor: str = "cassert"
    tree: str = ""; claim_sha256: str = ""; reps: int = 3
```
- Jobs: TwoPointJob, BisectJob, PatchJob, MatrixJob.
- One trusted build worker per warm tree, shortest seek first: the smallest grid distance from
  the tree HEAD among needed, unclaimed shas; ties go to the newer sha. Order affects time
  only, never results.
- One untrusted worker on slot 2. Check workers C = 3, memory-gated.
- Dedup: one build per (sha, flavor, tree); one check per (claim_sha256, sha, reps).
- Installs are held via acquire from build until the last dependent check finishes.

### 9.3 Journal and resume

`calib/<campaign>/runs/journal.jsonl`, append-only, fsync per line:
`{utc, job, seq, need, obs:{verdict, build_class, install_key, install_digest, verdict_path,
verdict_sha256}}`. `e2_run.py resume` replays the journal into feed(); jobs are pure functions
of their observations, so replay is idempotent. Needed because the machine is switched off at
night. The resume command is printed at start.

### 9.4 Second master tree (gated)

Enabled only after a probe shows identical install_digest for the same sha built in tree A and
tree B (3 shas, built into `inst-probe/`, never `inst/`). DWARF DW_AT_comp_dir and ccache
NOHASHDIR [map] make equality unlikely; NOT VERIFIED. If the probe fails, slot 2 serves patch
builds, K2, back-branch builds and pre-gnu17 direct-bisect shas (another flags_digest, nothing
shared anyway).

### 9.5 Admission and coexistence

A build starts only if MemAvailable >= 4 GiB, a check only if >= 1.5 GiB; otherwise the worker
waits 30 s. Never more than 2 compila slots. The campaign runs detached and is stopped by PID
only. No tooling that snapshots /home runs while a campaign runs.

### 9.6 Installs, LRU and kept bytes

- Keep-lists are written before any E2 build: every E1 install key (K1 119, K3, matrix tips);
  for E2, every bisect's endpoints and final pair, every two-point pair, every K2 column.
  Estimate: E1 17 GB + (4 x 145 + 178 + 30) x 120 MB, about 110 GB in total (model).
- Non-kept installs keep the 60 GiB LRU cap (brief section 3). Kept bytes are a separate
  budget (decision D2). 566 GB were free on /home at the last reading.
- Untrusted installs: `inst-untrusted/`, own cap 40 GiB, never kept. rerun rebuilds them from
  the embedded body and compares install_digest; a difference is reported as
  DIFFERENT(build), never hidden.
- Pilot probe: rebuild one evicted sha in its own tree and compare install_digest. If equal,
  eviction only costs time; if not, keep-lists are mandatory for every rerun-able verdict.

### 9.7 Cost stop rule (pre-registered, cost only)

After the first 20 inverse-bisect cases: if mean builds/case or wall/case exceeds 2x the
model, the campaign stops cleanly and the plan is re-registered before continuing. The rule
reads cost fields only, never exactness.

## 10. Contract changes (contract.md v0 -> v1)

- Section 1: patches[] fields and trust; reproducer.spec rules for isolation;
  judge_permutations; regress mode reachable only through `--trusted-regress`.
- Section 2: isolation compare (permutation blocks, any alternative, matched file recorded,
  rstrip stated); error_*, differential and cross_version NOT RUN for isolation.
- Section 2.1: G1, G2; C1-C4 replace the crash corroboration text; A1; "the secret never
  touches a file OR the command stream a step can read"; scope "against the K3-forge
  controls", not unconditional; K3 measured mutants, not forgeries.
- Section 3.1: the bisect Obs mapping; FLAKY stops and INFRA aborts, neither is a skip; build
  failure reads "does not build with toolchain <tc>".
- Section 3.2: blame/fixed_upstream carry the bisect object; "behaviour flips at X"; patch
  precedence; UNTESTED(base_not_reproduced); INCONCLUSIVE(tests_not_run); "FIXES means
  observed to stop reproducing and to break no selected suite that ran, never correct";
  external patches are UNTESTED in the local backend.
- Section 3.3: verdict.md prints "not calibrated by K3" when neither blame nor fixed_by exists.
- Section 4: tool {git_sha, tag, dirty}; rerun = step replay + final-pair re-measure; full
  re-search only on the registered subset.
- Section 5: Profile.BUILD; RESOLVE_UNIX; UDP if available; known limit "no mount namespace:
  chmod, utime and flock on nameable files are not restricted"; Landlock + userns is not a
  kernel boundary.
- Section 6: tree pool gate, inst-untrusted, negative cache, keep-lists.
- Section 7: K1e2, K3e2 (bisect, iso, patch, forge), K1-patch, K2; the freeze and R rule.

## 11. Which E1 calibrations rerun, and why (R1)

Campaigns run from a git worktree of report-gate at a freeze tag
(`~/lab-pg/report-gate/tool-<tag>`); every verdict records tool {git_sha, tag, dirty}; a dirty
tree refuses to start.

- K1-56, check + rerun, v1 claims, `--trusted-regress`: the runner (A1, lockdown, pm_pid,
  client dirs), the sandbox and the crash oracle changed; contract section 7 forces it.
- K3-116, check + rerun: C1-C4 change the crash oracle (4 crash mutants); G1, G2 and the gate
  touch the 16 default-mode mutants (claim_refused column); contract section 7 covers the rest.
- E1 7-branch matrix, re-check: the runner path changed.
- tests/test_sandbox.py: the 13 existing controls plus the new ones.

Rules:
- Cost: 0 builds if keep-lists are in place; about 172 checks + 172 reruns, about 35 min.
- Pass rule: a per-case delta table E1 vs F1. Every difference must be explained by a named
  F1 rule (for example a K3 default-mode mutant now claim_refused, or a crash no longer
  corroborated by lost_connection alone). An unexplained difference stops the campaign. E1
  numbers are never edited in place; changes go into an "F1 rerun" addendum.
- First, analyse() over the 360 (pure Python) must show 0 eligibility mismatches. The guard
  digest change is registered in calib/k1e2, never rewritten in calib/k1.
- Errata in that addendum: calib/k1/report.md:262 names oldextversions.sql (not brin.sql);
  :273 says b_star comes from create_misc.sql (not create_table.sql). If report.md is
  generated, fix the generator or the case notes, not the output.
- If the isolation runner misses F1: F2 = isolation runner, then R2 = the same batch (about
  35 min, 0 builds), because runner_inner.py changed.
- Not reruns: extractor v2 changes claims, not rules (slice (b)); isolation compare, bisect and
  patch precedence are new rules with their own sets.

## 12. Work packages

No two packages own the same file. Every package: pure tests green, each negative control
shown failing on the previous version, no build or cluster started during development.

WP0 ops (Manu-gated)
- Owns: git commit + tag `e1-final`; the calib/k1/report.md addendum; calib/keep_lists.py;
  `~/lab-pg/report-gate/keep/*.list`.
- Accept: author Manuel Reyes Bravo <manuelreyesbravo@gmail.com>, no attribution trailer;
  keep-lists cover every key in the K1/K3 builds.jsonl files and the E1 matrix.

WP1 guard
- Owns: pg_claim_gate/psqlguard.py, tests/test_psqlguard.py.
- Accept: 2.9 guard tests pass; each refused case is accepted by the E1 variant; all 56 K1
  claims pass in regress mode.

WP2 oracles
- Owns: pg_claim_gate/oracles.py, tests/test_oracles.py.
- Needs: result.json `pm_pid` (interface agreed with WP3).
- Accept: C1-C4 tests pass and fail on the E1 variant; an isolation dispatch hook calls
  specparse.compare.

WP3 runner
- Owns: pg_claim_gate/run.py, pg_claim_gate/runner_inner.py, tests/test_runner.py,
  tests/test_lockdown.py.
- M1: regress gate, A1, lockdown of initdb/pg_isready, pm_pid, client dirs, `suite` field.
  M2: run_isolation (needs the WP6 interface).
- Accept: [py] tests pass; [pg] tests listed NOT RUN until slots are free.

WP4 sandbox
- Owns: pg_claim_gate/sandbox.py, tests/test_sandbox.py.
- Accept: S1, S2 (or documented NOT RUN), S3, S4 probe; new controls fail on E1 sandbox.py.

WP5 builds
- Owns: pg_claim_gate/builds.py, tests/test_builds.py.
- Accept: acquire, keep, negative cache, isolationtester field, snapshot_tree, patches
  refusal, tree pool; the acquire and keep tests fail on E1 and pass after.

WP6 isolation (pure)
- Owns: pg_claim_gate/specparse.py, tests/test_specparse.py.
- Accept: round-trip on all master specs and the 17 K1 specs; refusals; forged-line tests.

WP7 bisect
- Owns: pg_claim_gate/grid.py, pg_claim_gate/bisect.py, tests/test_grid.py,
  tests/test_bisect.py.
- Accept: 4.6 tests pass; each bisect mutant fails at least one test.

WP8 scheduler
- Owns: pg_claim_gate/sched.py, calib/e2_run.py, tests/test_sched.py.
- Needs: WP5 acquire, WP7 Job.
- Accept: test_elevator_shortest_seek, test_shared_probe_built_once, test_shared_check_dedup,
  test_journal_resume_idempotent, test_memory_gate_blocks, test_cost_stop_rule.

WP9 patches
- Owns: pg_claim_gate/patches.py, pg_claim_gate/buildbox.py, pg_claim_gate/suites.py,
  tests/test_patches.py, tests/test_buildbox.py, tests/test_suites.py.
- Needs: WP4 Profile.BUILD, WP5 snapshot_tree, WP3 `suite` field.
- Accept: 6.8 [py] tests pass; hostile controls listed NOT RUN until slots are free.

WP10 integration
- Owns: pg_claim_gate/verify.py, pg_claim_gate/verdict.py, pg_claim_gate/cli.py,
  claim.schema.json, tests/test_verify.py.
- Needs: the WP1-WP9 interfaces.
- Accept: verdict v2 fields; bisect wiring; patches items; no L3 log text; PatchedTarget;
  rerun reads v1 and v2; `check --trusted-regress`, `bisect`, `bisect-step`.

WP11 K1 calibration
- Owns: calib/k1_build.py, calib/k1_run.py, calib/k1e2/, tests/test_k1_build.py.
- Accept: test_schedule_setup_maps_three_failing_cases, test_k1e2_prefix_equals_parent,
  test_k1e2_isolation_appended_not_stratum; `k1_run.py --dir`.

WP12 K3/K2 calibration
- Owns: calib/k3e2_build.py, calib/k1patch_build.py, calib/k2_build.py, calib/k3e2/,
  calib/k2/, calib/negatives/mutants.py, tests/test_capability_negatives.py.
- Accept: every capability has a mutant that some test fails on; K2 claims pin shas and cite
  the mail lines they score.

WP13 docs
- Owns: contract.md, design-e2.md, VUELTAS.md, verified.sha256.
- Accept: the section 10 text; deliverable names in lowercase (the brief's VERIFICADO.sha256
  becomes verified.sha256).

Order: WP1, WP4, WP5, WP6, WP7 start in parallel; then WP2 and WP3 M1. The F1 freeze is
WP1-WP5 plus the WP10 parts for the gate and the log text (plus WP3 M2 and WP6 if ready). WP8,
the rest of WP10, WP9, WP11 and WP12 follow as their interfaces land. WP13 closes.

## 13. Run plan (2 compile slots; model unless marked)

The order is fixed by a recorded ordering decision whose id goes in VUELTAS.md; the plan below
is its input. Nothing runs while another job holds the slots.

Night A (about 4-5 h, about 215 builds)
- Slot 1: R1 (0 builds, the gate). Pilot: rebuild-digest probe (1), tree-B probe (3), one
  real inverse bisect (about 12), one isolation case at N=10 (2). Then two-point [56:128] and
  the isolation 17 (178 builds, about 80 min).
- Slot 2: reflink copy + one patched build; one base suite wall time; K2 base arms (about 20).
- Checks: R1 about 35 min; slice (b) about 6 min.

Night B (about 6-7 h, about 500 builds)
- Slot 1: inverse bisect, part 1 (about 400 of about 670).
- Slot 2: K1-patch 44 + K3-patch 46 + hostile 10 (about 100 L3 builds).
- Checks: about 130 suite runs (wall NOT VERIFIED until night A).

Night C (about 6-7 h, about 590 builds)
- Slot 1: the rest of the inverse bisect (about 270); direct strict set inside the grid
  (about 200).
- Slot 2: direct bisect on pre-gnu17 shas (about 100); K3-bisect (at most 30); K2 patch arms
  (about 6).
- Checks: K3-forge, K3-iso.

Night D (about 5 h, about 380 builds)
- Slot 1: the 16-case full re-search subset and the 16-case sensitivity windows (about 380,
  partly cached).
- Slot 2: make-up for unfinished jobs.
- Checks: reruns of all E2 verdicts (about 2 h), then the reports.

Totals (model): about 1,700 builds including re-search and sensitivity; slot 1 about 20 h,
slot 2 about 6 h plus suites; 4 nights, 3 if tree B passes. Without grid sharing the inverse
bisect alone is about 15 h nominal and about 32 h worst case. The realistic one-night scope is
F1 + R1 + the pilot + the K1e2 two-point. Every number here except R1's check count is
extrapolated from builds.jsonl (built oldest-first); the pilot replaces them before night B,
and the 9.7 stop rule applies.

## 14. Open decisions for Manu

- D1: "K1 >= 100 con exactitud del bisect" = >= 100 bisected cases (N = 128 + 17, default),
  or >= 100 cases in total (N = 100 + 17, about 25% less bisect cost)?
- D2: a kept-install budget of about 110 GB beyond the 60 GiB LRU cap (566 GB free)?
- D3: OK to commit and tag report-gate as `e1-final` (canonical author, no trailer)?
- D4: FIXES blocked as INCONCLUSIVE(tests_not_run) whenever TAP is selected, until a loopback
  profile exists (strict, default), or FIXES with not_run listed?
- D5: grid-aligned shared windows as primary (default, with the per-case sensitivity subset),
  or per-case sha256 windows as primary (about 2x the builds)?
- D6: K2: include 7426 gap1 and citext 19602 (are they published?) and our unsubmitted
  prototype diffs?
- D7: adjudicate the loose blame candidates before E2 (who?), or the strict set only (default)?
