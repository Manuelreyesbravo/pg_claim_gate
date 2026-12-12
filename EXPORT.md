# Public export

This tree is the frozen E2 code (freeze-e2zq) with the changes below; every number in the results
table was measured on
the frozen tree, not on this copy.

## Left out

- calib/understand-readers.txt: internal notes on a private toolkit
- correos-pg-e2-draft.md: internal draft of our list mails (not a result)
- hard-run-e2/MANU-e2.md: operator notes in Spanish for the person running the nights
- calib/k2/mails/: copies of our sent list mails with third-party addresses in the headers; the
  mails are public in the list archives; K2 tests skip without them

## Changed

- Internal path prefixes in captured logs and fixtures, one script default and one design line,
  rewritten to neutral ones (`/home/manu/aportes`, `/home/manu/report-gate-e1`, `never names
  internal tools.`, `~/aportes`); 42 files.
- Tests that read the operator notes skip when they are absent: tests/test_r17h.py,
  tests/test_r17i.py, tests/test_r17j.py, tests/test_r17k.py.
- Test patches:
  - test_k2_claims_pin_shas_and_cite_mail_lines skips without the sent mails
  - test_k2_repro6_as_sent_fails_g1_and_the_rewrite_is_minimal skips without the sent mails
  - the two K2 mutants are NOT RUN when their target test (the K2 rebuild from the sent mails)
    cannot run
  - tests/fixtures/bisect/k1_observations.json: source_root points at tests/fixtures/bisect/e1-k1/,
    which holds the 1 E1 K1 verdict file(s) the tests open (sha256 checked against the fixture), and
    its sources read calib/k1/e1-runs/ instead of calib/k1/runs/ (the mutant runner's copy skips
    directories named runs); the test that re-derives all 236 rows skips without the rest
- hard-run/tree.sha256 (the E1 tree's manifest): 1 left-out path(s) dropped and the sha256 of 26
  rewritten file(s) refreshed; hard-run-e2/tree.sha256 regenerated over this tree.

## Manifests and later commits

- hard-run-e2/tree.sha256 describes this tree as exported, at commit fef5955. Check it there:
  `git worktree add <dir> fef5955 && cd <dir> && grep -v '^#' hard-run-e2/tree.sha256 |
  sha256sum -c --quiet` passes for every line. Later commits change listed files (the relicense
  changed every source header), so the same command fails on those files at a later commit.
- The manifests under results/e2/sources/ are the records of the frozen trees the E2 nights ran
  on. They do not verify against this tree at any commit: it leaves out and rewrites files (above).

## E3 results (results/e3/)

- Published: each campaign's campaign.json and claims/, its runs' journal.jsonl, results.json and
  per-check verdicts (runs/checks/), the reports (report/, rerun-report/), the part B
  recomputation, the preregistrations, gen_table_e3.py and the table it writes, REWRITES.json and
  the manifest results/e3/e3.sha256 (`cd results/e3 && sha256sum -c e3.sha256`). Left out: the
  runner's pid and lock files. No build logs or installs were ever under results/e3/.
- Changed: the 5 campaign.json files named each claim by its absolute path on the machine the runs
  used; here each is `claims/<name>.json`, relative to the campaign's directory. No other byte
  changed. REWRITES.json lists, for each, the sha256 its runs name (sealed) and this copy's; the
  report scripts read a listed copy as the sealed campaign (calib/export_rewrites.py). The sealed
  sha256 cannot be recomputed from this copy, since the original prefix is not published. The 4
  report files were generated again from this copy and are identical except for generated_utc.
