# k3asymh: what changed at the second registration (round-5 note)

Written in round 5 from file mtimes, registrations.log and the round-4 calibration result
(hard/review4/close.json, row R18). Nothing in this directory or in calib/cases/k3asymh/ was
changed by this note.

## Timeline (UTC, 2026-11-06)

- 05:55:24 first registration of both halves by one command (`calib/sets_r4.py k3asym`):
  k3asym selection sha256 cca88053..., k3asymh 5c7e82f7..., guard psqlguard 6c924b4e.
- Between 05:55:24 and 05:58:06 a static scan of the run half (k3asym) showed every base K1
  case flagged by steering_scan through its own test_setup.sql (registrations.log line 3 and
  close.json R18: "Detection was redefined as a scan hit on the gate step because the first
  static scan of the run half showed every base flagged through test_setup.sql").
- 05:58:05.36 calib/sets_r4.py last modified (one second before the second registration).
  Its METRIC block is the one the second registration describes ("located detection: a scan
  hit on the gate step").
- 05:58:06 second registration, again of both halves by the same command: k3asym 9e4559fe...,
  k3asymh 5d9ac80c..., same guard. k3asym/selection.json mtime 05:58:06.475, k3asymh
  05:58:06.576. All 24 + 24 case files have mtime 05:58:06, because registry.register rewrites
  every case file at each registration; their mtimes do not say whether their bytes changed.
- 05:58:08 calib/k3asym/static.json written (the scan re-run; the first scan's output was
  overwritten and is not kept).
- 06:09:08 first run start of k3asym (round-4 HYBRID run). k3asymh: no runs-started.log, no
  static.json, no run directory.

## What changed, and why

The metric field of the selection: close.json says detection was "redefined" as located
detection (a scan hit on steps[gate_step]). The earlier wording is not kept; the comment above
METRIC in calib/sets_r4.py suggests it was the claim-level steering_risk, which the scan had
just shown to flag every base. The metric is written into both halves' selection.json, so
the held-out half's sha256 changed too, although (as far as the files show) nobody ran or
scanned it: the generator always writes both halves.

## What can and cannot be checked

- Can: the unchanged generator rebuilds the SECOND registration byte for byte today (both
  selection.json files, 9e4559fe... and 5d9ac80c..., and all 48 case files; round-5 check,
  hard/r5/k3asymh2/tools/recon.py).
- Cannot: the first registration's bytes are kept nowhere. Every copy found (hard/r4/calib/
  hybrid-tree, hard/r4/e2/integ2/prev, hard/r4/e2/wp12/freeze-copy, hard/r5/int/prehyb) holds
  the second one. Dropping the metric field from today's rebuild gives e73c60fd... and
  a7d263d8..., not cca88053... and 5c7e82f7..., so the first selection was not simply today's
  without a metric. Whether the case list or any case file also changed between 05:55:24 and
  05:58:06 cannot be shown either way.
- The claim that k3asymh was not looked at rests on the absence of its runs-started.log,
  static.json and run directory, not on a check of what happened in those three minutes.

## Consequence

k3asymh is retired as the held-out set. It stays registered as it is and is never run.
Round 5 replaces it with k3asymh2 (calib/sets_r5.py): a fresh seeded draw from CONFIRMED K1
bases that k3asym does not use, the same generator and metric, registered before its one run
(calib/k3asymh2/registrations.log, calib/recal/report-k3asymh2.md).
