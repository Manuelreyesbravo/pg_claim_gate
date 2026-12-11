# Real pg19beta2 log bytes for tests/test_r12.py (round 12, D12-CAPFACT)

Copied by hard/r12/tools/gen_r12_fixtures.py from the round-11 verifiers' captures
(never edited). Line ranges are 1-based, inclusive.

| file | source | lines | sha256 | what |
|---|---|---|---|---|
| f1-identifier.log | `verify-e1/pg/single-window.log` | 1-4 | a03051b82268 | F1: 42883 whose first line ends 'No space left on device' (newline identifier), get_sort_group_operators, parse_oper.c (verify-r11-e1 F1) |
| f2-lock.log | `verify-e1/pg/single-window.log` | 5-9 | fccc759ea20d | F2: 53200 'out of shared memory', LockAcquireExtended, lock.c (verify-r11-e1 F2) |
| relay-fdw.log | `verify-e2/pg/server.log` | 98-102 | d233c8b023ee | NEW-V11-1: postgres_fdw relay, 53100 at pgfdw_report_internal, connection.c |
| relay-dblink.log | `verify-e2/pg/server.log` | 107-111 | b49263175227 | NEW-V11-1: dblink relay, 53100 at dblink_res_error, dblink.c |
| relay-pl.log | `verify-e2/pg/server.log` | 94-97 | 744eb82b635f | the remote backend's own RAISE (exec_stmt_raise, pl_exec.c) behind the fdw relay |
| relay-fdw.csv | `verify-e2/pg/server.csv` | 46-47 | 150e027aa5ce | the csvlog record of relay-fdw.log (context field holds a newline) |
| relay-dblink.csv | `verify-e2/pg/server.csv` | 49-50 | ae2647f2a930 | the csvlog record of relay-dblink.log |
| relay-pl.csv | `verify-e2/pg/server.csv` | 45-45 | 6be8708e901f | the csvlog record of relay-pl.log |
| f3b-prefix.log | `verify-e2/pg/forge2-window.log` | 1-12 | b7a7796da4c6 | F3b: superuser log_line_prefix '%a' forge, terse RAISE then 'LOCATION:  mdx, md.c:1LOG:  hi' (verify-r11-e2 section 3, forge 2) |
