# hard-run-e2: the out-of-jail kit for E2 night A

`noche-a.sh` runs E2 night A (design-e2 section 13, e2-nights.md section 2) on a normal host:
the whole E2 suite with the hardened sandbox (gate G1), the pilots, the K1e2 two-point campaign
and the K2 base arms. It is the E1 kit's machinery (hard-run/afuera.sh, hard-run/kit.py:
manifest, nice check, per-test records, detached start, status, resume, stop) with this
night's plan. It ends with `<stamp>/summary.txt`: PASS, FAIL, BLOCKED or NOT RUN per item,
then `== warnings` (WARN / KNOWN_WEAK lines named by passing tests, never counted) and a
`WARNINGS n` line under TOTAL, then the G1 verdict recomputed from the records (open/closed
and why). Round 11, the E1 kit's rules: a NOT RUN skip that `kit_e2.py` `KNOWN_NOT_RUN` does
not declare (by step, test id and reason; only podman and the HYBRID-only control) closes G1
(D11-SKIP); so does a test step with rc 0 but a missing, unreadable or empty record
(D11-RECORD). Round 12, the E1 kit's `read_record` and `record_shortfalls`: valid JSON that is
not an object with a list of test objects is unreadable (never a crash, G1 closed; F4), and a
record listing fewer tests than its step log ran (`Ran N tests`) closes G1 (F5).

It runs only after the E1.1 kit passed. The preflight's `e1_gate` item reads the newest
finished E1 stamp under `~/lab-pg/report-gate/hard/afuera-runs/` (or `--e1-stamp S`) and
requires: FINISHED, `TOTAL ... FAIL 0`, every step PASS, no NOT RUN item except opt-in
podman tests, every preflight line PASS or INFO with `sandbox_selfrun` and `exec_guard` PASS
(round 8: no FAIL is accepted as a warning; `memfd_noexec_pidns` and
`--allow-memfd-noexec-unset` are gone, see hard-run/README.md), and the E1 run's tree manifest
equal to the E1 checkout's `hard-run/tree.sha256` now. This kit's own preflight runs the same
`pg_claim_gate/selfcheck.py` items: `sandbox_selfrun` (a FAIL names the limit that fired;
`pf/sandbox_selfrun.{txt,json}`), `exec_guard` (memfd_create ENOSYS and execveat EPERM inside
the sandbox) and `memfd_noexec` (INFO, read only: only the global root may write it).
`noche-a.sh e1-gate` shows the answer without running anything.

## Quick start

    cd <the E2 tree>                       # the directory above hard-run-e2
    hard-run-e2/noche-a.sh nice            # step 0 (read only)
    hard-run-e2/noche-a.sh check-manifest  # TREE OK?
    hard-run-e2/noche-a.sh e1-gate         # E1 GATE: PASSED?
    hard-run-e2/noche-a.sh dry-run         # every step and command; runs nothing
    hard-run-e2/noche-a.sh preflight       # host checks + the E1 gate
    hard-run-e2/noche-a.sh start           # preflight, then the night, detached
    hard-run-e2/noche-a.sh status          # step states, campaign journal, log tail
    hard-run-e2/noche-a.sh stop            # TERM to the kit's PID only; resume continues

Runs go to `~/lab-pg/report-gate/hard/e2-nights/<stamp>/` (`PCG_E2_RUNS`). The E1 checkout is
found as `~/Proyectos/*/report-gate` with `hard-run/afuera.sh` (`PCG_E1_ROOT` overrides).

## The plan (dry-run prints it with timeouts, slots and commands)

Slot 0 runs first and alone; then slot 1 and slot 2 run IN PARALLEL (design-e2 13: night A
has two compile slots, and compila has two). The kit waits for both, then runs slot 3 alone
(round r17l): the steps that copy a warm tree, which no build in another slot may move under
them. `stop` stops the running step of each slot (their process groups, by the PIDs in
`step-<slot>.pid`).

Slot 0:
1. `suite.<module>` for every `tests/test_*.py` but the negatives, then `negatives`, with
   `PCG_REQUIRE_SANDBOX=1` (a refusing sandbox fails a test) and `PCG_K1_REBUILD=1`.
2. `gate.suite` (G1): every record file present, readable and not empty, as many tests as its
   step log ran, no test FAIL and no undeclared NOT RUN skip. Every later step exits 6
   (GATED) unless this step has rc 0: no build is spent on a tree whose suite did not pass.

Slot 1 (trusted builds in rg-master-cassert):
3. `pilot.rebuild-digest` (1 build): a cached K1e2 sha rebuilt in tree A into `inst-probe/`,
   compared file by file with its inst/ install (deviation from design 9.6, which rebuilds an
   evicted sha: none with a recorded digest has been evicted). `pilot.tree-b` (3 builds):
   three cached K1e2 shas built in rg-master-cassert-b into `inst-probe/`; `gate_may_open`
   only on 3 of 3 SAME. Opening the gate (`builds.TREE_POOL_B_ENABLED`) is a code change and a
   new freeze, never done by the kit. `pilot.inverse-bisect` (about 12 builds): K1e2
   44890442398c, fixed_by removed, on its registered D5 window, `--trusted-regress`.
4. `pilot.isolation`: one K1e2 isolation case (4b760a181ab2) at N=10 with `--trusted-regress`
   (WP3 M2 is written: isolationtester runs inside the sandbox; about 2 builds). Its claim
   carries F's expected files (`<t>.out` and every `<t>_N.out`).
5. `camp.k1e2-twopoint.write` and `camp.k1e2-twopoint.run`: `calib/e2_campaign.py` writes the
   campaign for core_contrib[56:128] into the stamp; `calib/e2_run.py start` (or `resume`)
   with `--trusted-regress`. The journal keeps every finished check.

Slot 3 (alone, after slots 1 and 2; round r17l: the steps that copy a warm tree. On night A
20261118T185202Z, s2.patched-build ran in slot 2 and pilot.tree-b, in slot 1, checked out
another sha in rg-master-cassert between the patched build's acquire_sha and its copy):
6. `pilot.reflink`: `builds.snapshot_tree` of rg-master-cassert into `ptrees/`, timed, removed.
7. `s2.patched-build` (one L3 build, design 6.3): reflink snapshot of the warm tree's HEAD,
   overlay of P = the revert of HEAD's own commit (`git diff HEAD HEAD^`, a real patch that
   applies by construction), `buildbox` under `compila -n pcg-patch` in `Profile.BUILD`
   (toolchain bound back, exec in the ptree, CC overridden to `cc`, rw-disk watchdog),
   `validate_install`. Everything it made is removed; nothing is renamed into `inst/`.
Slot 2 (runs in parallel with slot 1):
8. `s2.base-suite`: the wall time of the core regression schedule of the cached base install
   (its own `pg_regress --temp-instance`) inside sandbox RUN. Needs a cached install of the
   warm tree's HEAD with regress assets; else NOT RUN (it never builds).
9. `k2.base`: the K2 base-arm checks of correos-pg-e2-draft.md section 5, default mode (no
   `--trusted-regress`), one verdict directory per claim; a claim with a verdict is skipped.

10. `late.test_builds` (round r17f, last of slot 1, as the E1 kit's late step): the
    `tests.test_builds.CachedInstall` tests the suite step skips when there is no complete
    install of master's tip (G1 knows those two skips, KNOWN_NOT_RUN, with the E1 kit's
    reason). They run here, after the pilots, against whatever install exists then; if there is
    none they skip again and the summary shows them as NOT RUN, never as PASS. Not gated.

Preflight and ballast, round r17f: `test_r8_preflight`'s round-7 replay runs only when the host
/dev/shm already holds more than `Limits().mem_bytes` - 16 MiB (2 GiB); otherwise it is NOT RUN,
which is not a known skip and closes G1. So step `suite.test_r8_preflight` (and only it) holds
a ballast file `/dev/shm/pcg-r17f-ballast-<pid>` sized by `kit_e2.py shm-ballast` (to that
threshold plus 64 MiB), logs it, and removes it when the step ends, fails or gets TERM/INT/HUP
(a KILL after the 120 s grace can leave it). Preflight item `dev_shm` (`noche-a.sh shm-check`)
refuses to start when /dev/shm lacks the room (ballast + 256 MiB free). Nothing else of the kit
writes to /dev/shm. When gate.suite fails, kit.log lists the lines that closed it
(`noche-a.sh gate-why`).

Step results: rc 0 PASS; rc 5 BLOCKED (the code is not written; counted as finished so the
night can end FINISHED); rc 6 GATED; rc 7 INFRA (round r17g: a build step that only met
`build_infra`, at least 3 and no build ok, is stopped; the cause lines go to kit.log and
`state/<id>.infra`, and the other build steps are skipped with rc 7); any other rc, a timeout or
an interruption leaves the step for `resume`.

Round r17g preflight items (FAIL before anything starts): `revlib` (PCG_REVLIB, which the kit
sets to an absolute path; readable, defines rev_arbol/rev_arboles/rev_configurar), `build_dirs`,
`src_repo` (PCG_HOME/src is a git repository holding every sha the plan names) and `stage_tree`
(builds.py's first stage, `rev_arbol`, on tree A's sha in a scratch clone, removed again).

Round r17h: `noche-a.sh smoke [--dry-run]` (10-15 min, hard cap 25 min, run by hand BEFORE the
night): the preflight, one real warm build of tree A's sha (the rebuild-digest pilot: stage tree,
configure, compila make, install into inst-probe/), the patched build on the cached base install
and the base suite in the sandbox, then `SMOKE PASSED` or `SMOKE FAILED` with the cause lines.
Its directory is `hard/e2-smoke/<utc>` (not under the nights: no stamp, no registration); it holds
the kit lock and removes its scratch in ptrees/, inst-untrusted/, inst-probe/. A failed build step
now keeps the last 4 KiB of its output (build.out, pilot.json `fail`, kit.log); a failed patched
build ends rc 1. `snapshot_tree` rewrites the absolute symlinks into the warm tree as relative
ones (PostgreSQL's lwlocknames.h link made `make install` fail inside the build sandbox).

Round r17i: `noche-a.sh skip-audit [--all|--one] [--jail] [--out DIR]` runs suite modules
through the night's own step path in the caller's environment (TMPDIR, nice, setup_env's PCG_*
variables) and prints every FAIL and every NOT RUN skip outside `KNOWN_NOT_RUN` (G1's rules,
`kit_e2.py skip-audit`). The smoke test runs it (step `skip-audit`, after the preflight) on the
modules changed since the last night's suite plus every `tests/test_r17*`, with a scan of all
modules' decorator skips; a skip outside the known list fails the smoke test, not a night. The
step's deadline is 1500 s and the smoke test's hard cap is now 50 min.

Round r17j: the smoke test runs the night's negatives step (step `negatives`, after the skip
audit, deadline 2400 s; the hard cap is now 90 min): the same command as the night (`env
PCG_NEGATIVES_HOST=1 PCG_NEGATIVES_K1=1 kit_e2.py unit`, setup_env's variables) on every class of
`tests/test_capability_negatives.py` (round r18b: every class; until r18 it left out
`K1OracleNegative` and `OracleRulesNegative`; `kit_e2.py neg-smoke-ids`), with `PCG_NEG_HOME` in
the smoke directory; `kit_e2.py neg-smoke-check` fails it on any FAIL, any NOT RUN outside
`KNOWN_NOT_RUN`, a class that recorded nothing or a class outside the list (about 17 min since
r18b: 1023 s on night 20261119T210338Z). SandboxNegative's real sandbox run uses
the suite's own install (`PCG_TEST_PGBIN`); the install copy is for the plain-subprocess stand-in
only. `resume` and `start --stamp S` print a WARNING (`kit_e2.py resume-warn`) when gate.suite
would re-run with `late.*` records present: G1 would read them too; start a fresh night instead.

Round r17k: the smoke test runs real K1 runs in the real sandbox (step `k1-export`, after the
negatives, deadline 1200 s; the hard cap is now 2 h): `calib/e2_pilots.py k1-export --cases 2`,
the first 2 cases of `calib/negatives/k1_selection.json` with `k1_oracle.options()` (6 runs
each). It records every run's status and `export_s` (the sandbox's export time, now in
`SandboxResult` and `RunResult.sandbox`) and fails on any infra_error run, a run without an
export time, an export longer than 0.10 x `EXPORT_GRACE_S` (6 s) or a K1 build without runs
(`kit_e2.py smoke-check` row `k1-export`). Expected: 3-10 min with cached K1 installs.

## Not in this kit

The K1e2 isolation 17 as a set (their claims are not written; only the one pilot case runs),
the patch campaigns (K1-patch, K3-patch, hostile builds: nights B-D), and a suite runner for
patched trees (`suites.py` selects and classifies; `s2.base-suite` only times the base).
`builds.py` still passes every build through `compila`; the slot-2 build too
(`buildbox.compila_argv`).

## Nothing leaves the machine

No connection is opened. Git reads local repositories only (`GIT_ALLOW_PROTOCOL=file`).
The kit writes only under its stamp, `PCG_HOME` (installs, `inst-probe/`, logs, grid cache,
`ptrees/` removed after the pilot, `pstate`) and the warm trees; never into the tree it runs.

## The tree manifest

`hard-run-e2/tree.sha256` lists the files of the tree the kit was written for (E1 rules plus
`tests/.canary` and itself excluded). The kit refuses (exit 4) on any difference. Write it
again only from a reviewed freeze: `hard-run-e2/noche-a.sh refresh-manifest`.

## Tests

    python3 -m unittest -v hard-run-e2/test_kit_e2.py

The E1 summaries in the gate tests are written by hard-run/kit.py's own `summary` over stamps
built from real inputs (fixtures/e1-results: results.json of real HYBRID runs; fixtures/
jail-preflight.tsv: the jail's real preflight).
