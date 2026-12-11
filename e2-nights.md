# e2-nights: the E2 run plan, split into nights that each end resumable

Status: PLAN. Nothing below has run. Build counts are the design-e2 section 13 model
(extrapolated from builds.jsonl, oldest-first); night A's pilot replaces them before night B,
and the design 9.7 cost stop rule applies. Manu decides when each night runs; the machine is
powered off between nights, so every night ends in a state the next one resumes from.

## 0. What "resumable" means here (and what was tested)

- Every multi-build job runs inside an e2_run campaign: `calib/<campaign>/campaign.json`,
  journal `runs/journal.jsonl` (append-only, one fsync per line, write-ahead of the job's
  state). `e2_run.py resume` replays it; jobs are pure functions of their observations.
- Tested (pure, e2-dev, tests.test_sched): SIGKILL of a running campaign mid-check, then resume
  equals an uninterrupted run; SIGTERM gives exit 3 with the running checks journaled; a torn
  last line is cut; a second resume does nothing. NOT RUN: a real power loss (fsync durability
  across power-off).
- Single checks outside a campaign (`bin/pg_claim_gate check ...`, K2) are atomic: a check that
  did not write its verdict.json is simply run again. The install cache makes the rerun cheap.
- Everything a later night needs lives on /home (btrfs): PCG_HOME (inst/, logs/, locks/),
  campaign dirs, PCG_PSTATE, the build trees. Nothing that must survive may be in /tmp or
  /dev/shm (tmpfs, lost at power-off).

## 1. Gates before night A (no builds; about 1-2 h; any evening)

G1. Freeze: copy e2-dev to `hard/freeze-e2/` with its sha256 manifest; every run below uses the
    frozen tree, never e2-dev. Run the whole suite there OUTSIDE the jail:
    `PCG_REQUIRE_SANDBOX=1 PCG_NEGATIVES_HOST=1 PCG_NEGATIVES_K1=1 python3 -m unittest discover
    -v -s tests -t .` It must pass with the 121 jail skips now run (sandbox, Integration,
    HostLoopbackControls, K1Oracle). No number counts before this passes.
G2. Registrations from the frozen tree: `python3 -I calib/k1_build.py k1e2 --reason ...` into
    a fresh calib/k1e2 (the e2-dev registrations.log is a dev draft, remove it first); the same
    for calib/k3e2 and calib/k2. Each campaign.json is registered with its sha256 and carries
    cost_model {builds_per_case, wall_s_per_case} in slot-seconds (e2_run refuses an
    inverse-bisect campaign without it). NOT WRITTEN: a campaign writer that turns
    calib/k1e2/selection.json and calib/k3e2/selection.json into campaign.json files (twopoint
    and bisect jobs on the registered D5 windows). Today only the hand-made pilot campaign
    exists (hard/r4/e2/wp8/live/k1pilot).
G3. D2 (Manu): the design 9.6 keep set (~110 GB model) is larger than the 60 GiB LRU cap, and
    kept bytes count inside the cap, so with that keep set every unkept install is evicted on
    each build and bisect probes thrash. Decide: a larger cap, or a keep set that fits (E1 keys
    plus the endpoints of the campaigns of the coming night only). Keep-lists are written after
    this decision and before night A.
G4. Lead decisions that change registered sets: WP6 steps cap (eval-plan-qual-trigger, 469
    steps, one of the two specs of K1 commit 8e0c252753ba; DECIDED 2026-11-08: 512, registered
    2026-11-09, e2-status.md section 24); WP12 K3 steering rows; direct
    bisect with a NR bad end (now AMBIGUOUS, vueltas-e2 16); K2 mails in the repo.
G5. Machine: plugged in (on battery the laptop suspends), no tool that snapshots /home during
    a night, at least 4 GiB MemAvailable before a build (the scheduler's own gate).

## 2. The nights

Each night has two compile slots: slot 1 = trusted builds in rg-master-cassert (tree B stays
off until its probe passes), slot 2 = the untrusted/patch lane. "BLOCKED" means the code that
would run it does not exist yet; the slot then takes the named fallback. Round r17l: a step
that copies a warm tree (builds.snapshot_tree) runs alone, after both slots (noche-a.sh slot 3);
in a night with patch-lane builds the copy and its base build must share one lane-lock span
(e2-status.md section 31, open).

### Night A (about 4-5 h, about 215 builds model)

Slot 1:
- R1 (0 builds, the E1 recalibration gate).
- Pilot: rebuild-digest probe (1 build; NOT WRITTEN, design 9.6), tree-B probe (3 builds into
  inst-probe/; NOT WRITTEN, design 9.4), one real inverse bisect (about 12 builds), then campaign
  `calib/k1e2-twopoint` (K1e2 two-point [56:128], about 150 builds):
  `python3 -I calib/e2_run.py start --dir calib/k1e2-twopoint --trusted-regress`
- K1e2 isolation pilot (one case at N=10, about 2 builds): written (round r6/e2: WP3 M2
  run_isolation; HYBRID-shown, see e2-status 12). The other 16 of the isolation 17 stay NOT
  RUN: their claims are not written.
Slot 2:
- K2 base arms (about 20 builds), default mode, one check per claim, no --trusted-regress:
  the commands in correos-pg-e2-draft.md section 5.
- Reflink copy, one patched build (`s2.patched-build`: buildbox under compila,
  Profile.BUILD) and one base suite wall time (`s2.base-suite`): written in round r6/e2,
  NOT RUN (outside only). Slot 2 runs in parallel with slot 1 (noche-a.sh); since round r17l
  the reflink copy and the patched build run after both slots (slot 3).
End of night: the two-point campaign finishes (exit 0) or is stopped by PID (exit 3).
Resumable state: k1e2-twopoint journal; K2 verdict.json files written so far.
Morning check: `e2_run.py status --dir calib/k1e2-twopoint`; the pilot's measured build and
check times replace the model numbers for nights B-D (written into the cost_model before
night B's campaign is registered; a changed campaign file is a new sha256).

### Night B (about 6-7 h, about 500 builds model)

Slot 1: campaign `calib/k1e2-inverse` (inverse bisect over the cases whose two-point fixed_by is
CONFIRMED under v2, D5 windows), part 1, about 400 of about 670 builds:
`python3 -I calib/e2_run.py start --dir calib/k1e2-inverse --trusted-regress`
- The cost stop rule is evaluated once, over the first 20 inverse cases to finish. If it writes
  stop:true the campaign stops itself (exit 3) and `resume` under the same sha256 refuses
  (CampaignStopped). Continuing then needs a re-registered campaign (Manu).
Slot 2: K1-patch 44 + K3-patch 46 + hostile 10 (about 100 L3 builds): BLOCKED (PatchJob, L3
buildbox, suites runner). Fallback: K3-bisect non-steering rows (48 of 60, at most about 30
builds), campaign `calib/k3e2-bisect` with --trusted-regress, moved here from night C.
End of night: stop by PID at the window's end. Resumable state: k1e2-inverse journal (and
k3e2-bisect's).
Round r19 (e2-status.md section 37): written as `noche-a.sh start --night b`. Slot 1 as above over
the registered set (calib/k1e2/inverse-set.json, 110 cases) with the registered cost model
(calib/k1e2/inverse-cost-model.json); slot 2 is NOT RUN (the patch lanes BLOCKED; K3-bisect
needs calib/k3e2 registered from a frozen tree first).

### Night C (about 6-7 h, about 590 builds model)

Slot 1: `python3 -I calib/e2_run.py resume --dir calib/k1e2-inverse --trusted-regress` (the
rest, about 270), then the direct strict set inside the grid (K1e2-blame, about 200; D7 strict
regex introducers; NOT WRITTEN: its selection and campaign).
Slot 2: direct bisect on pre-gnu17 shas (about 100; another flags_digest, nothing shared); the
12 K3 steering rows in their own campaign WITHOUT --trusted-regress
(`calib/k3e2-steering`, default-mode claims; they are capped either way since round 2, but the
registered protocol runs them unflagged); K2 patch arms (about 6): BLOCKED (WP9 patched
installs).
Checks: K3-forge; K3-iso BLOCKED (needs K1e2 slice (d), which needs the isolation runner).
End of night: stop by PID. Resumable state: the journals named above.
Round r22 (e2-status.md section 40): written as `noche-a.sh start --night c`. Slot 1: k3e2-bisect
(48, --trusted-regress), k3e2-steering (12, without it), k1e2-sensitivity (16, moved here from
night D), k1e2-blame (26 strict direct bisects); the k1e2-inverse resume is not needed (night B
finished all 110). NOT RUN: pre-gnu17 direct bisect, K3-forge, K3-iso, K2 patch arms.

### Night D (about 5 h, about 380 builds model)

Slot 1: the 16-case full re-search subset and the 16-case sensitivity windows (about 380,
partly cached). The full re-search is NOT IMPLEMENTED (rerun replays steps and re-measures the
endpoints and the final pair; rerun_check.bisect_mode says so). The sensitivity windows can run
as bisect jobs once their campaign is written.
Slot 2: make-up for unfinished jobs: `resume` of every campaign with work left.
Checks: reruns of all E2 verdicts (about 2 h): `bin/pg_claim_gate rerun <verdict.json>
[--trusted-regress]` (the flag exactly as the original run), then the reports.
End of night: every campaign exit 0, or listed as unfinished with its resume command.

Totals (model): about 1,685 builds (215 + 500 + 590 + 380) = the design's "about 1,700". With
today's code, the BLOCKED items (about 100 L3 builds, about 30 isolation builds, about 6 K2
patch arms: about 136) do not run, nor does the full re-search part of night D: at most about
1,550 builds are runnable once G1-G5 and the campaign writer exist.

## 3. Ending a night (the operator's sequence)

1. `cat calib/<campaign>/runs/e2_run.pid`, then `kill -TERM <that pid>` (by PID only; never by
   pattern). Running work finishes and is journaled; a build in flight runs to its end, so allow
   up to one build plus one check (about 10-15 min; NOT VERIFIED on real builds).
2. Wait for the process to exit; exit code 3 = stopped and resumable, 0 = finished, 2 = refused
   input (nothing ran; fix and start again).
3. `python3 -I calib/e2_run.py status --dir calib/<campaign>`: records counted, no torn line
   (a torn line is also cut on the next resume).
4. Copy the printed resume command into the night's log. `sync`, then power off.
5. Next night: the printed resume command, with the same --trusted-regress value (a different
   value is refused). Before it, `last -x` shows whether the machine was off as planned.

## 4. What each night leaves for the report

- Night A: K1e2 two-point [56:128], K2 base cells, the pilot's cost numbers. Isolation 17: NOT RUN.
- Night B/C: K1e2 inverse bisect (EXACT/OFF/AMBIGUOUS/BUDGET/STOPPED; BOUNDS_INVALID and
  ABORTED outside the denominator; AMBIGUOUS(non_monotone) is new in round 2 and is reported in
  its own line), K3-bisect classes, direct strict set.
- Night D: rerun agreement (SAME / differences), sensitivity exactness.
- Every BLOCKED item is printed as NOT RUN with its reason.
