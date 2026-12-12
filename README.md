# pg_claim_gate

**A report claims, PostgreSQL decides.**

pg_claim_gate takes a claim about PostgreSQL's behaviour (the SQL or isolation spec that shows
it, the expected result, and the commits it names) and checks it by running it on real builds of
the commits involved, in a sandbox, several times. It answers with a verdict document: whether the
behaviour reproduces at each build, whether the commit said to fix it does, where the behaviour
flips (bisect), and whether a patch fixes it without breaking the regression tests its files
select. Each verdict says how far it can be trusted: which oracle decided it, whether that oracle
is calibrated, and why not when it is not.

It is a research prototype. Nothing here is meant to replace a human reading a report; the goal is
to tell a reader, before they spend time on a report, what PostgreSQL itself says about it.

## What has been measured

`results/e2/table-v5.md` lists every figure we state, each read by a script from a sealed run
output; `results/e2/sources-v5.md` gives the sha256 of each of those outputs, and
`results/e2/sources/` holds them. Read the table's "How to read these numbers" and "Not stated"
sections before quoting a number. `results/e3/table-e3.md` does the same for the direct bisect
after the `PRESENT_SINCE` rule, from the outputs in `results/e3/` (manifest `results/e3/e3.sha256`).
In short:

- Inverse bisect (find the commit where a committed fix's own test starts passing): EXACT 81 of
  88 on the registered set and 107 of 110 on a second, disjoint set; no case named a wrong commit.
  A bisect result means "behaviour flips at X", not "X introduced the bug".
- Direct bisect (where the behaviour starts): it names X only when X^ was observed without the
  behaviour. When the claim cannot run before X (the feature it uses is newer), the answer is
  `PRESENT_SINCE` X: present from X on, possibly older (since `bisect/v2`; the E2 direct-bisect
  figures in the table were measured under the earlier rule, which reported such an X as found).
  On 18 new fixes chosen before any run (`results/e3/table-e3.md`), 11 got an answer: 2 named the
  commit the fix cites, 9 gave a "present since" bound, 0 named a wrong commit (Wilson95 0% to
  25.9%); 7 got no answer.
  When the good ref already shows the behaviour, `bisect --lo-back N` (off by default) looks
  further back, one more probe per move; raise `--max-steps` to match.
- Two-point check (bug present at the fix's parent, gone at the fix) on 141 fixes no one had
  looked at: precision 124/125, recall 124/141. This is with the committer's own test and expected
  output as the oracle; it does not transfer to claims without one.
- False claims (mutated, borrowed, steered or forged): the counts per class and their Wilson95
  upper bounds are in the table; most sets are small.

Only two oracles are calibrated (`output`/`regress`/`correct` and `crash`); every other verdict is
marked uncalibrated, with the reason, in the verdict itself.

## Requirements

- Linux with unprivileged user namespaces (the sandbox is built from them; see
  `pg_claim_gate/sandbox.py` for what it isolates and its known gaps).
- Python 3 (developed and tested on 3.15; no older version tested), the PostgreSQL build
  dependencies, ccache.
- A clone of the PostgreSQL repository (`PCG_PG_ORIGIN`, default `~/Proyectos/postgresql`);
  it is only read.
- A work directory for builds and installs (`PCG_HOME`, default `~/lab-pg/report-gate`). A
  calibration run builds hundreds of commits; plan disk and time accordingly.

## Use

```
bin/pg_claim_gate check claim.json [--reps N] [--out DIR]
bin/pg_claim_gate rerun verdict.json
bin/pg_claim_gate bisect claim.json --direction inverse|direct --good REF --bad REF
```

`contract.md` defines the claim, the verdict and every word in it; `claim.schema.json` is the
claim's schema; `examples/` has one claim. `design-e1.md` and `design-e2.md` are the two
calibration designs, `e2-status.md` the development record, `vueltas-e2.md` every deviation from
the design.

## Tests

```
python3 -B -m unittest discover -s tests -t .
```

Some tests need a PostgreSQL build or the sandbox and say NOT RUN when they cannot run.

## This tree

`EXPORT.md` lists what this public copy leaves out of the frozen tree the numbers were measured
on, and what it changes.

## License

PostgreSQL License. Copyright 2026 Manuel Reyes Bravo. See LICENSE.
Up to commit fef5955 (2026-12-10) the repository was published under the Apache License 2.0;
from the next commit on, all of it, sealed records included, is under the PostgreSQL License
(see NOTICE).
