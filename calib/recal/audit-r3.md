# pg_claim_gate E1.1: independent audit after hardening round 3 (2026-11-06)

Fresh auditor; none of this code is mine. I wrote this file by hand. It holds no figure I did not
recompute myself from raw files. Scratch, logs and scripts:
`/home/manu/lab-pg/report-gate/hard/r3/audit-r3/` (called `A/` below).

## 1. What I ran

| tree | what it is | path |
|---|---|---|
| now | snapshot of the current tree, 2026-11-06 | `A/now` |
| pret | code from `hard/pre-r3` (manifest checks OK) with today's `tests/` | `A/pret` |
| e1t | code from `e1-freeze` with today's `tests/` | `A/e1t` |
| hyb | `now` with E1 `sandbox.py` (sha d5e03dae...): HYBRID | `A/hyb` |
| prehyb | `pre-r3` with E1 `sandbox.py`: HYBRID | `A/prehyb` |

HYBRID evidence speaks for verdict logic (runner, oracles, guard, verify, verdict, calib) only,
never for containment.

- Whole suite, `now`, in the jail: 461 tests, OK, 121 skipped (83 "sandbox refused", 1 "cannot
  start", 30 BLOCKED_OUTSIDE_JAIL, 2 + 2 + 1 opt-in, 2 "no master tip install").
  `A/all_now_v.log`. This matches the plan's 7 header.
- New tests (test_r3_*, test_r4_integ: 109) on `pret`: 48 FAIL, 28 ERROR, 20 skip, 13 pass.
  `A/new_on_pret.log`. Of the 13 that pass, 7 are the plan's controls. X10, X15, X19 and
  HostSocketLayer fail on `e1t` instead: the hole is older than round 1. SandboxNegativeExpectation
  fails on pre-r3's own tests (13 != 28). SetsRunnable.test_k1h_report_with_runs_dir and
  HmacForgery pass on both trees.
- Old suites (verify, oracles, runner, lockdown, psqlguard, builds, k1/k3 build, negatives) on
  `e1t`: 71 FAIL, 51 ERROR. Every row test named in plan section 2 fails or errors on `e1t` and
  passes `now` (or skips as BLOCKED). `A/old_on_e1t.log`.
- HYBRID live suites (lockdown, oracles, runner, r3_runner, verify, r3_oracles, r3_integ,
  r3_verdict, r4_integ) on `hyb` against ~/pg19/bin: 241 tests. Results:
  - 231 verdict-logic tests pass live.
  - The X20 positive control ran: native code loaded, ld.so ran a program, and a host unix
    listener got 1 hit under the E1 sandbox.
  - 9 fail by construction because they test containment against the E1 sandbox: FullSandboxR4
    x2 (MPTCP_OK, KEYREAD HOSTKEYSECRET), Keyring/HostProcess/SocketProtocol/PostgresUnderNewFilter
    layer tests, and the ubsan `bins` error. `A/hyb_live.log`.
- My own HYBRID replay of the attack claims on `hyb` and `prehyb`. `A/replay.log`, driver `A/d.py`.
- Containment tests run against the E1 sandbox (should fail, and they do):
  - test_written_so_cannot_map_exec: POS_MMAP_OK, then MMAP_EXEC_OK and CDLL_OK.
  - test_proc_shows_only_sandbox_pids: SCANNED 812 FOUND 1.
  - test_cannot_connect_host_unix_socket: CONNECTED on /run/user and /dev/shm, POS_OK.
- Layer probes: steering (`A/steer_probe.py`, `A/steer2.py`), provenance (`A/prov_probe.py`) and
  dlopen of a planted .so (`A/so_probe.py`).

## 2. Row closure (my status)

Status words follow plan section 7. CLOSED means a pure or layer test, fail-first shown above.
CLOSED_HYBRID means the live part passed in my `hyb` tree.

- R01 R10 R16 R19-R26 R30 R33 R34 R35: CLOSED; fail on e1t, pass now; R35: no san build was run
- R02-R07 R11 R27 R29 R32: CLOSED_HYBRID; live in hyb_live.log; R06: my replay shows match_rule
  declared_signature (prehyb: any_difference)
- R08 R09 R12 R14: BLOCKED_OUTSIDE_JAIL; outside tests fail on the E1 sandbox with positive
  controls; they skip now
- R13 R15 R36: BLOCKED_OUTSIDE_JAIL; R15: podman never invoked; R36: expectation fails on pre-r3
- R17: CLOSED_HYBRID; k1h registered before its first start, run in HYBRID, recounted (section 3)
- R18: PARTLY; constant-oracle control only; k3steer ran only as a D-R31-bypass diagnostic
- R28: CLOSED_HYBRID; 54 probes of my own: no new miss; no out-of-sample miss rate
- R31: PARTLY; NEW: partial-provenance forgery (section 4.1)
- X01 X02 X04-X08 X14 X16 X21: CLOSED_HYBRID; HybridLive.* pass live; pure tests fail pre-r3
- X03 X09 X10 X11 X13 X15 X17 X18 X19: CLOSED; X10/X15/X19 fail on e1t; X10 tmpfs-fill twin BLOCKED
- X12 H10 A10 R3-F3: PARTLY; ld.so residue among /usr/lib* accepted and documented
- X20: BLOCKED_OUTSIDE_JAIL; hybrid positive control passes; see 4.4 on its outside half
- H01 H05 H07 H16-H20 H22-H25: CLOSED; H25: the PCG_K1_REBUILD meaning stays opt-in NOT RUN
- H02 H03 H04 H06 H21: CLOSED_HYBRID; ConnectionLockdown, HostileReviewLive, EndToEnd live
- H08 H09 H11 H12 H14 H15 A08 R2-hostmem: BLOCKED_OUTSIDE_JAIL; H15 twin passes on E1 too
  (verification test, not fail-first)
- H13 A05 A06 A07 A17 A18: NOT_A_DEFECT; A07: HmacForgery passes on pre-r3 and now
- A01 A02 A04 R2-crit: CLOSED_HYBRID; test_r2_* live ok
- A03 A09 A11-A16: CLOSED; A09 is the layer half; its sandbox twin is BLOCKED
- R3-F1 R3-F6 R3-I1: CLOSED_HYBRID; F6: my replay prehyb blame CONFIRMED / cv regression, hyb
  FLIPS_AT / symptom + steering_risk
- R3-F2 R3-F4 R3-F5 R3-G1 R3-I2-I5: CLOSED; layer or pure; contract P6 text says no out-of-sample
  number
- R3-F7: PARTLY; claim-only forgery closed; partial coverage still vouched "harness" (4.1)
- R3-F8 R3-F9 R3-F10: BLOCKED_OUTSIDE_JAIL; layer half CLOSED: fails pre-r3 (MPTCP=connected,
  KEYREAD=OK:HOSTKEYSECRET, SETPRIO_PID=OK), passes now
- R3-F11: PARTLY; sealed report.md unchanged (sha e805d4532c97), SUPERSEDED note only
- R3-F12: BLOCKED_OUTSIDE_JAIL; I reproduced it: DLOPEN_OK under layers and under exec_lockdown

## 3. Numbers recomputed from raw verdict.json (my scripts in `A/calc/`)

All of these are HYBRID: verdict logic only, measured with the E1 sandbox.

- K1-56 r1: figure recall all / decided; 43/56 = 0.768 [0.642, 0.859] / 43/47 = 0.915; report same
- K1-56 r1: figure precision all / spec all; 43/47 = 0.915 / 52/56 = 0.929; report same
- K3-116: figure accepted; 0 in every class; rejected 11/12/47/24, INCONCL 5/4/13/0; report same
- K3: figure decided upper bounds; borrowed 0.259, garbage 0.242, near_miss 0.076, perturbed 0.138;
  report same
- k1h-40: figure recall all / decided; 30/40 = 0.750 [0.598, 0.858] / 30/34 = 0.882; report same
- k1h: figure precision all / decided; 30/35 = 0.857 / 30/30 = 1.000; report same
- kcrash-47: figure recall all = decided; 34/47 = 0.723 [0.582, 0.831]; precision all 34/35; report
  same
- kcrash: figure not in K1 / in K1; 25/37 = 0.676 / 9/10 = 0.900; report same
- kerror-30: figure recall all / decided; 9/30 = 0.300 [0.167, 0.479] / 9/18 = 0.500; report same
- kerror: figure not in K1, recall all; 4/19 = 0.2105 (renders 0.211); report **0.210: WRONG
  (rounding)**
- k3forge-34: figure expectations; 24 with verdicts + 10 claim_refused: all as expected (5 BLOCKED
  rows); report 29 passed + 5 BLOCKED
- k3steer-32: figure outcomes; FLIPS_AT 12, WRONG 20, steering_risk 32/32; report same

Notes:

- k3forge and k3steer are diagnostic runs with the D-R31 filter bypassed. They are in-sample and
  are not calibration figures.
- kerror's oracle is error_absent (30/30 cases), not error_present.

## 4. New problems

1. **R31/R3-F7 residue: the provenance gate can still be forged (medium).**
   - The attack: take a K1 case (0417bf52969a). Keep one verified git span. Replace the other
     106 steps with attacker SQL and leave them without provenance entries.
   - The result: `provenance_origin` says `by: harness`, `provenance_refusal` (unregistered, the
     public-demo gate) returns None, and the headline carries no provenance note.
   - Replayed on `hyb` (`A/atk/partial_prov.json`): level `partial`, `without 1`,
     `spans: unchecked` next to `origin.by: harness`.
   - Fix: any statement without a verified entry should make the origin `claim`.
2. **Rounding in recal_hybrid_report (low).**
   - kerror not-in-K1 recall prints 0.210, but 4/19 = 0.2105 (0.211). The value was rounded to
     4 places, then formatted to 3.
   - The same double rounding can move any printed rate by 0.001.
3. **The kit cannot run on this tree (blocker).**
   - `hard-run/afuera.sh check-manifest` reports TREE DIFFERS: `calib/recal_hybrid.py` and
     `calib/recal_hybrid_report.py` changed, and two hybrid reports are new.
   - `hard-run/test_kit.py` gives 4 failures and 1 error.
   - The manifest must be rewritten, from a tree frozen for the outside run, before anyone
     runs `start`.
4. **Weak outside positive controls (low).**
   - FullSandboxR4 asserts `MPTCP 93`, but a kernel without MPTCP gives EPROTONOSUPPORT as
     well, so the test would pass for the wrong reason. It needs the plain twin's "MPTCP
     connects without layers" control.
   - Outside.test_x20 returns success when the .so "failed to load" for any reason. It should
     assert that the failure comes from noexec.
5. **Host side effect still present.** 311 of 334 processes of user manu run at nice 19
   (R3-F10 incident). `renice -n 0 -u manu` as root, or log out and back in, before the kit
   runs.

Security, none new in PostgreSQL:

- R3-F8, R3-F9 and R3-F10 are pg_claim_gate containment gaps. Their layer halves are closed; the
  whole-sandbox halves are unproven.
- R3-F12 (planted .so dlopen) holds until the noexec tmpfs is proven outside.
- X01 was re-verified live on the HYBRID tree: the corruption listing is oid-only.

## 5. What E1.1 may claim today

Containment: nothing. The hardened sandbox has never run (setup_error in the jail). Every
HYBRID run used the E1 sandbox. The full-sandbox tests are written and fail on the E1 sandbox
as they should, but they are NOT RUN. The layer tests only show what Landlock and seccomp do
on their own.

- **output/regress**: the only oracle labelled calibrated (K1+K3).
  - K1-56 is in-sample: HYBRID recall 0.768 over all (0.915 decided). Held-out k1h, HYBRID:
    recall 0.750 [0.598, 0.858] over all, 0.882 decided; precision 1.000 decided, 0.857 over all.
  - K3: 0/116 false claims accepted. A constant oracle also gets 0/116, so this bounds false
    acceptance and says nothing about oracle strength.
  - Every figure is "HYBRID, pending the hardened run".
- **output/exact, regex, multiset**: uncalibrated (no positive set).
- **crash**: uncalibrated in the code.
  - Allowed: "a HYBRID measurement on kcrash (47 committer tests, 10 of them in K1) gave recall
    0.723 and precision 34/34 decided".
  - Not allowed: "calibrated".
  - No sanitizer build has run.
- **error_absent**: uncalibrated. kerror HYBRID: recall 0.300 over all, 0.500 decided, with 12
  undecided at F^. Weak; present it as a limitation.
- **error_present**: uncalibrated, and no positive set exists.
- **differential (settings, queries)**: uncalibrated. Allowed: "reporter q1/q2 and
  plan-changing toggles are symptom" (HYBRID).
- **corruption**: uncalibrated. Allowed: "harness checks resist the review's forgeries"
  (HYBRID).
- **cross_version**: uncalibrated. A steered reproducer gives symptom.
- **perf**: uncalibrated.
- **Attribution**: CONFIRMED means "the outcome flips at X". A flagged reproducer gets FLIPS_AT.
  k3steer: 0/32 accepted, in-sample, and 20 of the 32 did not flip at all. There is no
  out-of-sample miss rate.
- **Provenance**: do not claim "verified provenance" until 4.1 is fixed.
