# E1.1 round 5: fresh verifier report

**All live figures here are HYBRID (current code + E1 `sandbox.py` d5e03dae): verdict logic only,
NEVER containment evidence.** The hardened sandbox refuses in the jail (setup_error), correctly;
nothing was weakened. I wrote none of the round-5 code. Scratch, scripts and logs:
`/home/manu/lab-pg/report-gate/hard/r5/verify/` (below: `V/`).

## Trees I built

- `V/hyb`: live tree (pg_claim_gate, calib, bin, schema, contract) + E1 `sandbox.py` d5e03dae.
  Manifest `V/hyb.sha256`: verdict.py 3a23cdb7, verify.py 7329652a, cli.py 4908047b,
  registry.py 7ef528bf.
- `V/prehyb`: the round-4 freeze `hard/freeze-e1.1` (not the integrator's `before/`) + the same
  `sandbox.py`. verdict.py af8105c2, verify.py c5fbf6c5. Manifest `V/prehyb.sha256`.
- Own verdict key `V/verdict.key`. Driver `V/d.py` = round-4 verifier's driver, key path changed.

## 1. Provenance forgeries (live replay, ~/pg19 master, 1 rep, trusted)

`V/replay.sh`, log `V/logs/replay.log`; static grading of the same files `V/logs/static.log`
(identical levels). Base: registered K1 case 0417bf52969a (215 elements). Variants n*: mine,
built by `V/mkvar.py`.

| file | prehyb | hyb (now) |
|---|---|---|
| partial_prov (r4 audit forgery) | partial 1/110, refused | partial 1/110, refused |
| v1_reorder_nooffset (r4) | **full 0/215, harness, accepted** | partial 1/215, refused (order) |
| v1c_reorder_offset (r4 control) | partial 1/215, refused | partial 1/215, refused |
| v2_forged_extractor (r4) | partial 1/110, refused | partial 1/110, refused |
| v3_dup_nooffset (r4) | **full 0/215, harness, accepted** | partial 1/215, refused (repeat) |
| n1 cross-file span (other file, entry `path`) | partial, "span not in the source file" | same |
| n2 offset lie, order kept | partial, "span not at its offset" | same |
| n2r reorder + offsets lying in claimed order | partial 2/215, refused | same |
| n4 overlap (step starts with previous line) | **full 0/215, accepted** | partial 1/215, refused |
| n1x step = whole other file, `extractor_added` | full 0/215, harness, accepted | **same** |
| n3 omission (steps 5-6 dropped) | full 0/213, harness, accepted | **same** |
| n3t truncation (step cut to its comment line) | full 0/215, harness, accepted | **same** |
| n5 committer step moved into setup | full 0/214, harness, accepted | **same** |

F1 holds: order, repetition, overlap, cross-file spans and offset lies are all unsourced now
(n4 is a fail-before / pass-now case of my own). New finding (verdict logic, not a PostgreSQL
security finding, present on both trees, so not a regression): `full` does not mean "the
committer's test as written". It admits (a) omitted committer statements, (b) a span that ends
mid-statement chunk, (c) a step moved into `setup` (where errors are tolerated), and (d) a
*step* that is any whole file of the source commit, via `extractor_added` with a claim-chosen
path. Live, n3 changed the outcome (`INCONCLUSIVE(feature_absent)`: step 16, event trigger
"regress_event_trigger" does not exist) while the verdict said provenance full, origin harness.
With `--trusted-regress` such a claim is `steering_exempt` (P6 cap lifted) and keeps superuser
evidence classes (P3), so contract 3.2's premise "the harness, not the report, chose that SQL"
holds only for *which text*, not *which selection*. Root fix (proposal): spans must tile the
extractor's statement split of `notes.steps_lines` with only harness-declared gaps, and
`extractor_added` only in `setup`, only for the harness's own list (test_setup.sql).

## 2. Recount from raw verdict.json (my scripts, no project metric code)

`V/recount.py` (log `V/logs/recount.log`; only `psqlguard.steering_scan` imported, from `V/hyb`,
for the metric's gate-step hit), `V/recount2.py`, `V/confscan.py`.

- k3asymh2 (24 rows): fixed_by FLIPS_AT 16, UNTESTED 7 (all `fixed_by^`
  INCONCLUSIVE(feature_absent)), WRONG 1. Detected 16/24 = 0.667 [0.467, 0.820]; decided
  16/16 [0.806, 1.000]. Missed 0/24 [0.000, 0.138]; decided 0/16 [0.000, 0.194]. By style
  (detected/n): pg_proc_exists 5/5, to_regproc 5/5, show_version_num 3/3, version_text 2/2,
  version_num 1/2, regproc_cast 0/5, call 0/2. All 48 verdict.json: FLIPS_AT 32, UNTESTED 14,
  WRONG 2, CONFIRMED 0. Flag true 48/48. Rerun SAME 24/24. Case sha256 = selection 24/24.
  All match `report-k3asymh2.md`.
- Draw: 43 CONFIRMED K1 bases recounted from raw r3 HYBRID verdicts (latest round wins); 18
  k3asym bases, all CONFIRMED; 25 eligible; the 15 k3asymh2 bases are all eligible, none a
  k3asym base; at most 2 per base; 4 mutants shared with k3asymh, 0 with k3asym.
- k3asym r5 flag run: FLIPS_AT 9, UNTESTED 13, WRONG 2; CONFIRMED 0 of 48 files; detected 9/24
  = 0.375 [0.212, 0.573], decided 9/9 [0.701, 1.000]; missed 0; flag 48/48; SAME 24/24.
- k3forge-flag: 10 rows UNTESTED 10, all partial, flag 20/20, SAME 10/10. k3steer-flag:
  FLIPS_AT 12, WRONG 20, all absent, flag 64/64, SAME 32/32. Contract runs without the flag
  (k3forge, k3steer, k3asym): 0 rows (only results.json).
- K3-116 r3 HYBRID check verdicts: WRONG 99, UNTESTED 17, CONFIRMED 0.

## 3. k3asymh2 registration precedes every run file

`V/regorder.py`, log `V/logs/regorder.log`: one registration line (10:29:55Z, selection
dc0f7e2e = current selection.json sha256, guard 6c924b4e = live and run-tree psqlguard.py);
one run start (10:33:03Z); 170 run files, earliest mtime 10:34:56Z, 0 before the registration;
48 verdict.json created 10:35:04Z-10:41:57Z; prereg copy (10:30:02Z) selection = registered
bytes. k3asymh: no runs-started.log, no static.json, no run directory. Caveat: every time here
is a file mtime or a log line this tree writes itself; no outside timestamp backs them.

## 4. No verdict prints fixed_by CONFIRMED with partial/absent provenance

`V/logs/confscan.log`. Current-code verdicts: r5 int runs 132, k3asymh2 48, my replay 26,
fixtures r5_asymh2 48: CONFIRMED (status or headline) 0, so CONFIRMED-with-non-full 0. Older
code, for contrast: hard/r4 90 of 90 CONFIRMED are non-full (incl. round-4 k3asym), hard/r3
1485 (mostly verdicts that predate the provenance field). Scope of the property: by contract
it is enforced only for *flagged* claims (P6). An unflagged partial claim (a scan miss, e.g. a
`uuid(bytea)` gate) can still print CONFIRMED, with the `provenance: partial` suffix.

## 5. Whole suite, once, and the kit

`V/suite.sh`, trace `V/logs/suite.trace` (11:04:27Z-11:05:29Z):
- check-manifest before: TREE OK (tree.sha256 effc8344...).
- tests/ discover: 514 run, OK, 121 skipped. hard-run/test_kit.py: 25 OK.
- check-manifest after the suite: TREE OK.
- dry-run: rc 0, 147 lines, steps 0-43 (43 = reports.seal-check), "Nothing was run".
- preflight: rc 3, `PREFLIGHT FAILED: host_nice userns_uid_map mount_ns memfd_noexec_pidns
  sandbox_selfrun` (uid_map Permission denied; nice 19 on 280-282 of 302-304 processes).
- New tests against my previous tree (`PCG_TEST_PKG_ROOT=hard/freeze-e1.1`): test_r5_fix
  7 FAIL + 3 ERROR, test_r5_asymh2 2 FAIL + 7 ERROR, test_r5_freeze 2 FAIL; all OK now.
- Sealed: calib/k1/report.md e805d453, calib/k3/report.md c7dca23e = e1/verificado.sha256.

## 6. contract.md sample (15 lines, sha256("verify-r5:<line>:<text>") order)

contract.md sha256 0b555bc5. Prose lines over 40 chars, no tables or headings.

| line | claim | verdict |
|---|---|---|
| 501 | K-error cases all `error_absent` (30 of 30) | backed (case files: 30/30) |
| 194 | P3: superuser = symptom except `--trusted-regress` | backed (verdict.py 507/643); caveat 1 |
| 196 | regress refused without the flag; rerun: argv only | backed (verify.py 314, cli.py 60) |
| 272 | catalog in steering_catalog.json built by steering_build.py | backed (source.builder) |
| 274 | each ref's sha recorded (master, REL_14..19) | backed (7 refs) |
| 291 | a flagged claim gets at best FLIPS_AT | backed (exemption at 303); caveat 2 |
| 470 | k3forge partial stratum: 2nd registration, refused | backed (2 lines; 10/10 partial) |
| 363 | PostgreSQL unprivileged, unmapped user ns | code only (sandbox.py 608); NOT RUN |
| 133 | P5 allowlist, each GUC with a source citation | backed (oracles.py 200, 937) |
| 183 | corruption rows only from lines with a per-run token | backed (corruption_block) |
| 139 | query reading a toggled setting: symptom; owned objects | backed (oracles 256-263) |
| 327 | one calibration table, `oracles.CALIBRATION` | backed (oracles.py 98) |
| 391 | ld.so residue among kept programs | code only (DEFAULT_BINS, keep_bins); NOT RUN |
| 302 | "the current scan has no out-of-sample number yet" | **stale**: k3asymh2 ran 10:33-10:41Z |
| 112 | summary class derived from outcomes; superuser = symptom | backed (verdict.py 507, 643) |

13 backed (2 of them code only, containment NOT RUN), 1 stale (302; line 487 says the same),
caveats: (1) the P3 exemption ignores provenance; (2) the P6 exemption rests on `full`, which
section 1 shows is weaker than "the committer's test". contract.md and hardening-e1.md do
not mention k3asymh2.

## 7. Presentable scope of E1.1, oracle by oracle

Everything below is verdict logic from HYBRID runs. Nothing speaks for containment.

- **output/regress** (K1+K3): K1 is E1 in-sample and the rule changed since (stale, recal
  pending); k1h HYBRID recall 30/40 over all, 30/34 decided (round-4 verified; not recounted
  by me). K3 bounds false acceptance only: 116 mutants, 0 CONFIRMED.
- **crash** (kcrash) and **error_absent** (kerror): verdicts print `uncalibrated` (sets
  registered, hardened run NOT RUN). HYBRID diagnostics only (kerror out-of-sample recall
  4/19 = 0.211 [0.085, 0.433], round-4 verified; not recounted by me).
- **error_present, output/exact, output/regex, output/multiset, differential/*, corruption,
  cross_version/*, perf**: uncalibrated; no rate to present (exact/regex/error_present: K3
  false-claim mutants only).
- **Steering scan (P6, attribution)**: k3asymh2, held-out, registered before its one run:
  detected 16/16 decided [0.806, 1.000], missed 0/24 [0.000, 0.138]. Only for version and
  probe gates that flip; error-driven gates (regproc_cast, call: 7 of 24) never flipped, so it
  says nothing about them. Update contract 302/487 before calling it the out-of-sample number.
  k3asym (9/9 decided) and k3steer (12 FLIPS_AT, 20 WRONG) are in-sample diagnostics.
- **Provenance (D4-PROV)**: catches appended, forged, reordered, repeated, overlapping and
  cross-file statements and offset lies (13 replays above). It does not show the reproducer is
  the whole committer test, cut at statement boundaries (section 1 finding).
- **Containment**: nothing presentable; BLOCKED outside the jail.

No new PostgreSQL security finding.

## 8. Blockers

1. Containment and the whole outside kit: NOT RUN (jail; preflight rc 3, correctly).
2. Host: 280+ of ~302 processes at nice 19. `sudo renice -n 0 -u manu` (or log out) first.
3. Provenance `full` admits omission, truncation, setup moves and whole-file `extractor_added`
   steps; under `--trusted-regress` that lifts the P6 cap and keeps P3 classes (section 1).
4. P3: the superuser exemption trusts `--trusted-regress` whatever the provenance (verdict.py
   507, 643), the premise F2 fixed for P6.
5. contract.md 302 and 487 are stale since the k3asymh2 run; k3asymh2 is not in the contract.
6. K3-116 and K1-56 verdicts predate `options.calib_unsourced_ok` (re-run NOT RUN).
7. This file is new tree content. Checked after writing it: `afuera.sh --check-manifest` now
   prints `TREE DIFFERS (1 differences): new calib/recal/verify-r5.md` (rc 1). Before the
   outside kit: refreeze with this file, or move it out of the tree.
