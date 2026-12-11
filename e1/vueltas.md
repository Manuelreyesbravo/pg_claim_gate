# E1 turns (what went wrong, what changed, and why)

Internal record. Times are UTC unless marked -03.

## Sandbox
1. Controls that looked failed were the test's own artifacts: PostgreSQL echoes the command in
   its error, so the markers were built at run time; COPY TO PROGRAM output goes to the server
   log, now included; "survivors" were the harness's own shells (`_ancestors()` excludes them);
   the connection storm needed psql by full path. All 13 controls then passed for real.
2. ASan dies under RLIMIT_AS: replaced by an RSS watchdog over all descendants.
3. A superuser reproducer could fabricate evidence: `COPY TO PROGRAM 'kill -SEGV'` (a fake
   crash), writing fake corruption, reading the run nonce. Fixed by a nested Landlock domain
   (exec only postgres/psql/ld-linux; writes only data, socket, build dirs), the nonce only in
   pipes, run.json unlinked before the steps, and an unprivileged reporter role by default.
   `reproducer.superuser` exists but downgrades corruption to "symptom" (contract 2.1).

## psql guard
4. Data lines of COPY FROM STDIN (`\N`, `\.`) were read as meta-commands: 7 K1 cases rejected.
   The guard now models psql's lexer; a fake `\! id` inside COPY data is still rejected,
   because a psql without the CVE-2026-6464 fix runs data lines as commands if the COPY fails.
5. Open, decided for E2: a plain `:name` interpolation is re-scanned by psql, so
   `\set v '\\! id'` then `:v` passes the guard. Contained by the exec lockdown; 4 of 56 K1
   cases use plain `:name`.

## K1
6. The selection was re-registered twice, both before any calibration run (log in
   `calib/k1/registrations.log`). The guard fix (4) and the one-session claim layout changed
   eligibility from 249 to 269 (contrib-fdw 1 -> 13), so the pre-registered stratified
   round-robin picked 4 different cases (out: 3b120b1e94dd, 86f7c82cf102, a8261c766067,
   e53544593835; in: 4fac4c1085ab, 5107398e6d5e, 648818ba3876, a40fdf658862). 3b120b1e94dd,
   the one informational end-to-end run (CONFIRMED), left the sample. The selection
   reproduces byte for byte from the algorithm (`test_selection_is_reproducible`, OK).
   The first registration line was written retroactively from the file, as it says.
7. Round 0 -> round 1, three harness fixes with the same selection, cases and builds:
   binaries loaded the system libpq (constant prefix + relocation left RUNPATH empty); a
   crashed backend made later judged steps "not run" instead of differing, as pg_regress
   reports them; extensions were pre-created where pg_regress does not. Both rounds are
   reported. K3 ran only after fix 7 (it changes a compare rule).
8. Audit refuted parts of the first write-up; corrected in the reports:
   - "all 4 misses are a truth-model limitation": only 2 are; 2 are a judging-rule gap
     (unchanged statements whose expected output changed are not judged). E2 fixes it.
   - "a TP shows the bug": 4 of 5 spot-checked; 648818ba3876 differs only by a reworded
     error message.
   - "Percentiles are nearest-rank": only p90 is; medians are interpolated.
9. Not fixed: 3 cases depend on earlier tests of the schedule (setup replays only
   test_setup.sql). E2 extractor work.

## K3
10. The regex near-miss mutants kept the regress test prefix, whose intentional errors trip
    the feature-absent rule: 22 of 24 never reached the oracle. Reported with the
    decided-only bound; rebuilt in E2.
11. Finding kept in the contract: the attribution rule (not the oracle) rejects false
    claims; a claim without fixed_by/blame is not calibrated by K3.

## Capability negatives
12. The trailing-whitespace normalisation is invisible to K1 (0 of 36 cases change when it
    is removed). The test that says so fails on purpose and was not weakened.
13. The "sandbox removed" control ran hostile tests on the host by design: one opened a TCP
    connection to 1.1.1.1:80 (no payload sent), and memory/disk hogs grew past 3 GiB before
    the harness guard stopped them. It now runs only with PCG_NEGATIVES_HOST=1 and is not
    part of verificar.sh. Not to be repeated without need.
14. One negatives run died without a traceback after 13 cases (cause unknown); relaunched
    with setsid, two complete runs gave identical counts.

## Not run in E1
Isolation, patches, bisect, adapters, podman backend.
