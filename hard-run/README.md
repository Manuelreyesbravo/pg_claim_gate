# hard-run: the out-of-jail kit

`afuera.sh` runs, on a normal host, everything the hardening rounds could not run inside the
agent jail: the hardened sandbox's mount layer, every test that was skipped as
BLOCKED_OUTSIDE_JAIL, the capability negatives, and the hardened recalibration of every
calibration set. It ends with one summary file: PASS, FAIL or NOT RUN per item, plus the sha256
manifest of the tree it ran on.

Run it from a normal terminal (not from an agent, a container or a systemd service with
sandboxing): the hardened sandbox needs to write `/proc/self/uid_map` and to call mount(2) in
its own user and mount namespaces. Where it cannot, it refuses (setup_error), and so does the kit.

## Quick start

    cd <checkout>/report-gate         # the directory above hard-run
    hard-run/afuera.sh nice               # step 0: host nice state; prints the renice fix
    hard-run/afuera.sh check-manifest     # is this the tree the kit was written for?
    hard-run/afuera.sh dry-run            # every step and command; runs nothing
    hard-run/afuera.sh preflight          # host checks only (seconds)
    hard-run/afuera.sh start              # preflight, then the whole run, detached
    hard-run/afuera.sh status             # step states and the log tail
    tail -f ~/lab-pg/report-gate/hard/afuera-runs/<stamp>/kit.log

`start` survives closing the terminal (setsid + nohup). `stop [STAMP]` ends it; `resume [STAMP]`
(foreground) or `start --stamp STAMP` (detached) continues it. Only one kit runs at a time
(a lock under the runs base).

Before you start: an earlier attack pass reniced most of your session's processes to nice 19
(hardening-e1.md 7.7, R3-F10). Log out and back in, or run `sudo renice -n 0 -u manu`, so
the builds and runs are not starved. `nice` (step 0, read only) shows the state; the preflight's
first item `host_nice` FAILs while this shell runs at nice > 0 or most of your processes sit at
nice >= 10. A command may also be written with a leading `--` (`--dry-run`). For Manu, in
Spanish: `MANU.md`.

## What it does

1. **Preflight** (stops the run if any item FAILs; the reason is printed and kept in
   `<stamp>/preflight.tsv`): host_nice (step 0, read only); kernel; Landlock ABI (>= 9, or the
   sandbox refuses); writing uid_map in a new user ns; a private noexec tmpfs in a new mount ns;
   then `pg_claim_gate/selfcheck.py` (round 8): `sandbox_selfrun`, one trivial run of the
   hardened sandbox, which must report `ok` with its mount ns (on a FAIL the line names the
   limit that fired, its configured and observed values, phase and elapsed time; all of it is
   in `pf/sandbox_selfrun.txt` and `.json`); `exec_guard`, the D-X12 probe inside the sandbox:
   `memfd_create` with flags 0, `MFD_EXEC` and `MFD_NOEXEC_SEAL` must fail with ENOSYS,
   `execveat` with EPERM, and a plain `execve` of `/bin/sh` must still run (`pf/exec_guard.*`);
   `memfd_noexec` (INFO), the value of `vm.memfd_noexec` on the host and in the sandbox, read
   only; `compila` on PATH; python >= 3.11; `PCG_TEST_PGBIN` (default ~/pg19/bin); the
   PostgreSQL clone `PCG_PG_ORIGIN`; the E1 baseline results; a writable verdict key directory;
   at least 40 GiB free (`PCG_AFUERA_MIN_FREE_GIB`). No FAIL can be accepted by an option.
   `vm.memfd_noexec` is not a layer and is never written: the kernel lets only the global root
   write it (every kernel, not some: the sysctl's permission check looks at the global root
   uid, so a user-ns root gets 'Permission denied', as on 2026-11-06), and value 2 would only
   force `MFD_NOEXEC_SEAL`, which ld.so still runs. The guard is the seccomp rule that
   `exec_guard` tests. Round 7's `memfd_noexec_pidns` item and `--allow-memfd-noexec-unset`
   are gone (hardening-e1.md section 12).
2. **Tests**, one chunk per module of `tests/`, with `PCG_REQUIRE_SANDBOX=1` (a refusing sandbox
   fails a test instead of skipping it) and `PCG_K1_REBUILD=1`. Every test is recorded on its
   own (`<stamp>/tests/*.json`). Then the capability negatives with `PCG_NEGATIVES_HOST=1` and
   `PCG_NEGATIVES_K1=1`, and a check that every BLOCKED_OUTSIDE_JAIL test named in the fix
   state passed (`<stamp>/expect.json`): FullSandbox, the mount half of HostContainment,
   NegativeControls, test_lockdown, Outside.test_x20, HybridLive and test_runner on the real
   sandbox, X10LiveTmpfsCap, test_oracles, test_verify, FullSandboxR4, SandboxNegative.
   Podman: only with `--podman` and `PCG_IMAGE=<image>` (`PodmanLive`); otherwise podman is
   never invoked and those tests are NOT RUN.
3. **Recalibration** into fresh run directories `<stamp>/runs/<set>/`: K1 (56, round 1), k1h
   (40), K3 (116), the K1 matrix, k3forge, k3steer, kcrash, kerror, each followed by its report
   (`results.json`, `report.md`). `test_builds.CachedInstall` runs after the matrix, which builds
   master's tip.
4. **Reports**, generated and then compared by their own generator's `check`, into
   `<stamp>/reports/`: `report-k1k3.md` (against the E1 baseline), `report-new.md`,
   `results.txt`, and `calib/seal.py check` (SEALABLE or every refusal).
5. **Summary**: `<stamp>/summary.txt`. Each item is PASS, FAIL or NOT RUN; figures are copied
   from the results files (over all cases and over decided cases, with their Wilson intervals,
   as the files carry them), never recomputed. The tree manifest is appended. Round 11: each
   headline figure is also recounted from its rows against the HYBRID baseline (`vs HYBRID`);
   the summary ends in `SEALABLE: yes|no` with every blocking reason (the rules of
   `hard/side/ingest/ingest.py`, which stays as a cross-check). A NOT RUN skip outside
   `kit.KNOWN_NOT_RUN` blocks it (D11-SKIP); K3 accepted > 0 or a WORSE figure prints a
   `SCOPE REVIEW:` headline and never blocks. A failure printed only in an interrupted step's
   log (no unit record) is counted. Round 12: a unit record that is valid JSON but not an object
   with a list of test objects is unreadable (never a crash) and blocks (F4); a record listing
   fewer tests than its step log ran (`Ran N tests`), or an rc-0 step log without that line,
   blocks (F5).

Rules of an item: a test passes only when it ran and passed; a skip because the sandbox refused,
or a BLOCKED_OUTSIDE_JAIL skip, is FAIL here; any other skip (an opt-in that was not enabled) is
NOT RUN with its reason. A set with 0 cases checked is NOT RUN.

## Chunks, resume, stop

Each step is a chunk with its own timeout (`dry-run` shows them), run in its own process group
under `timeout`. A step with rc 0 is finished and skipped on resume (`--redo GLOB` runs it
again). Any other rc, a timeout or an interruption leaves it unfinished, and the next `resume`
runs it again. The calibration runners skip every case that already has its verdict and rerun,
so a crashed or timed-out set continues where it stopped. `--only GLOB` restricts a run to some
steps (for example `--only 'suite.*'`).

`stop` reads `<stamp>/kit.pid`, checks that the PID is this kit, and sends it TERM. The kit then
kills its current step's process group (TERM, then KILL after 60 s) and exits. Nothing else is
signalled; there is no pkill. The PostgreSQL builds are started by `pg_claim_gate/builds.py`
through `compila` (make -j8, two shared slots) and are swept by their own run tag.

## Nothing leaves the machine

The kit opens no connection. Git may read only local repositories (`GIT_ALLOW_PROTOCOL=file`);
builds clone the local PostgreSQL clone with `--shared` and never fetch. The tests open their own
listeners on host loopback or unix sockets only. Results stay under
`~/lab-pg/report-gate/hard/afuera-runs/<stamp>/`.

## The tree manifest

`hard-run/tree.sha256` lists every file of the tree the kit was written for (not `__pycache__`,
and not `calib/<set>/runs/`, the sealed E1 runs, which `e1/verificado.sha256` covers). The kit
refuses to run (exit 4) when any listed file changed or is missing, or when a new file appears.
The one exception is `calib/<set>/runs-started.log`, append-only by design (a set run records
itself there): it may appear, and its recorded bytes must stay its prefix.

If the tree changed on purpose, review the change, then:

    hard-run/afuera.sh refresh-manifest
    hard-run/afuera.sh start

A stamp started on one manifest cannot be resumed on another. The kit never writes into the tree
apart from those runs-started.log lines; generated reports go to `<stamp>/reports/`. To ship them,
copy them into `calib/recal/` after review and refresh the manifest.

## Known issues the kit works around or reports

- `calib/seal.py negatives` cannot produce a record on Python >= 3.4: its driver lists the test
  ids after `suite.run()`, when unittest has already replaced them with None, so it crashes
  (AttributeError) and every class becomes NOT RUN. The kit runs
  `tests.test_capability_negatives` itself and builds the same per-class record with
  seal.py's own `classify()` (`kit.py unit2seal`). The defect stays in seal.py for its owner.
- K3, k3forge and k3steer: every case has absent or partial provenance (K3 116 partial; k3forge
  34 absent + 10 partial; k3steer 32 absent), which every calibration runner refuses. The kit
  runs these three sets, and only these, with the explicit `--calib-unsourced-ok` (contract 7):
  it is in each step's command (dry-run shows it), in every case record and results.json, and
  in `options.calib_unsourced_ok` of every verdict.json; `report-new.md` prints it per set.
  The truth sets (k1h, kcrash, kerror) and K1 never get it.
- K1 runs as `k1_run.py all --round 1`, the procedure `calib/recal_report.py` documents; the
  matrix writes under the round-0 directory, so K1's report also lists a round 0 whose cases
  are NOT RUN. The headline is round 1.
- Nothing here is a published figure. K1 and K3 are in-sample; the steering set has no
  out-of-sample miss rate. Calibration digests changed this round, so every number must come
  from this run.

## Testing the kit

    python3 hard-run/test_kit.py

This runs anywhere, the agent jail included, and never runs a gate test or a claim: shellcheck,
dry-run, the preflight's failure path (in a jail it must fail on uid_map and say so), the
manifest rules on a copy of the tree, and the step loop on a built-in selftest plan
(`PCG_AFUERA_RUNS=<scratch> hard-run/afuera.sh selftest`): rc per step, timeout, resume and stop.
