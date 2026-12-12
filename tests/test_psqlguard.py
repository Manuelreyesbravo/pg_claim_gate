# SPDX-License-Identifier: PostgreSQL
"""psql meta-command allowlist. Run: python3 -m unittest tests.test_psqlguard"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pg_claim_gate import psqlguard as g  # noqa: E402


class Allowed(unittest.TestCase):
    def test_plain_sql(self):
        self.assertTrue(g.check("select 1;\ncreate table t(a int);\n").ok)

    def test_allowlisted_commands(self):
        sql = ("\\set x 1\n\\unset x\n\\echo hi :x\n\\qecho q\n\\pset null NULL\n\\x on\n\\a\n"
               "\\t\nselect 1 as a \\gset\n\\if true\n\\elif false\n"
               "\\else\n\\endif\n\\d t\n\\dt+\n\\dS+ pg_class\n\\l\n\\sf f\n\\sv v\n\\timing on\n"
               "select 1 \\g\nselect 1 \\gx\n")
        r = g.check(sql)
        self.assertTrue(r.ok, r.reason)
        self.assertIn("\\dt+", r.commands)

    def test_backslash_inside_strings_comments_dollar_quotes_is_sql(self):
        sql = ("select '\\! rm -rf /';\nselect E'\\\\! x \\' \\o y';\nselect \"we\\ird\";\n"
               "-- \\! comment\n/* \\! block /* nested \\o */ still */ select 1;\n"
               "select $$ \\! $$;\nselect $tag$ \\copy x $tag$;\ndo $f$ begin raise notice "
               "'\\!'; end $f$;\n")
        r = g.check(sql)
        self.assertTrue(r.ok, r.reason)
        self.assertEqual(r.commands, [])

    def test_regress_mode_extras(self):
        self.assertTrue(g.check("\\getenv abs_srcdir PG_ABS_SRCDIR\n", mode="regress").ok)
        self.assertTrue(g.check("select 'select 1' \\gexec\n", mode="regress").ok)
        self.assertTrue(g.check("\\c regression_other\n", mode="regress").ok)
        self.assertTrue(g.check("\\c\n", mode="regress").ok)


class Rejected(unittest.TestCase):
    def assertRejected(self, sql, name, mode="default"):
        r = g.check(sql, mode=mode)
        self.assertFalse(r.ok, f"{sql!r} was accepted")
        self.assertIn(f"meta-command not allowed: \\{name}", r.reason)

    def test_shell_and_files(self):
        for sql, name in [("\\! ls\n", "!"), ("\\o /tmp/x\n", "o"), ("\\w /tmp/x\n", "w"),
                          ("\\copy t from '/etc/passwd'\n", "copy"), ("\\i /etc/passwd\n", "i"),
                          ("\\ir x.sql\n", "ir"), ("\\include x\n", "include"),
                          ("\\cd /\n", "cd"), ("\\setenv X 1\n", "setenv"),
                          ("\\lo_import /etc/passwd\n", "lo_import"),
                          ("\\lo_export 1 /tmp/x\n", "lo_export"), ("\\e\n", "e"),
                          ("\\ef f\n", "ef"), ("\\getenv x HOME\n", "getenv")]:
            self.assertRejected(sql, name)

    def test_connect_with_host_rejected_even_in_regress_mode(self):
        self.assertRejected("\\c postgres\n", "c")
        self.assertRejected("\\c dbname=x host=1.1.1.1\n", "c", mode="regress")
        self.assertRejected("\\connect -reuse-previous=on host=h\n", "connect", mode="regress")

    def test_g_with_target_rejected(self):
        self.assertRejected("select 1 \\g /tmp/out\n", "g")
        self.assertRejected("select 1 \\g |cat\n", "g")

    def test_backtick_in_any_meta_command(self):
        r = g.check("\\set x `id`\n")
        self.assertFalse(r.ok)
        self.assertIn("backtick", r.reason)
        self.assertFalse(g.check("\\echo `cat /etc/passwd`\n").ok)

    def test_chained_meta_command_after_allowed_one(self):
        self.assertRejected("\\echo hi \\! ls\n", "!")
        self.assertRejected("select 1 \\gset \\o /tmp/x\n", "o")

    def test_meta_command_after_sql_on_same_line(self):
        self.assertRejected("select 1; \\! id\n", "!")

    def test_unterminated_construct_is_rejected(self):
        # The runner feeds every step to ONE psql session: a quote left open by a step would
        # change how the next step is lexed, so a text must end outside quotes and comments.
        for sql, what in [("select 'abc \\! ls\n", "string literal"),
                          ('select "abc\n', "quoted identifier"),
                          ("select $f$ x\n", "dollar quote"), ("/* x\n", "comment")]:
            r = g.check(sql)
            self.assertFalse(r.ok, sql)
            self.assertIn("unterminated " + what, r.reason)

    def test_quote_opened_in_one_step_closed_in_the_next(self):
        r = g.check_reproducer({"steps": ["select 'abc", "' \\! id"]})
        self.assertFalse(r.ok)
        self.assertIn("(steps[0])", r.reason)

    def test_standard_conforming_strings_off_reading(self):
        # psql lexes 'a\' as unterminated when standard_conforming_strings is off (REL_14..18
        # accept SET standard_conforming_strings = off): then \! is a real meta-command.
        sql = "select 'a\\' , ' \\! echo PWNED; id\n' ;"
        self.assertEqual(g.meta_commands(sql), [])
        self.assertEqual([c for c, _ in g.meta_commands(sql, std_strings=False)], ["!"])
        r = g.check(sql)
        self.assertFalse(r.ok)
        self.assertIn("standard_conforming_strings", r.reason)
        # Same commands under both readings: accepted.
        self.assertTrue(g.check("select E'a\\'b', 'c' \\gset\n").ok)


class NotMetaCommands(unittest.TestCase):
    def test_backslash_semicolon_and_colon_are_sql(self):
        # psqlscan.l: "\\"[;:] forces a ';' or ':' into the query buffer.
        for mode in ("default", "regress"):
            r = g.check("select 1 \\; select 2;\nselect 'a' \\:: text;\n", mode=mode)
            self.assertTrue(r.ok, r.reason)
            self.assertEqual(r.commands, [])

    def test_regress_connect_same_db_other_role(self):
        for sql in ("\\c -\n", "\\c - regress_user\n", "\\c regression regress_user\n",
                    "\\connect - regress_priv_user1\n"):
            self.assertTrue(g.check(sql, mode="regress").ok, sql)
        for sql in ("\\c - x=y\n", "\\c a b c\n", "\\c - -\nselect 1 \\! id\n"):
            self.assertFalse(g.check(sql, mode="regress").ok, sql)
        self.assertFalse(g.check("\\c -\n").ok)          # default mode: never

    def test_reproducer_reports_where(self):
        r = g.check_reproducer({"setup": ["select 1;"], "steps": ["select 2;", "\\! id"]})
        self.assertFalse(r.ok)
        self.assertIn("(steps[1])", r.reason)



class CopyFromStdin(unittest.TestCase):
    """psql reads the lines after a COPY ... FROM STDIN as data up to a line that is exactly
    \\. (copy.c handleCopyIn), when the server answers CopyInResponse. A COPY that fails first
    reads nothing, and psql before the CVE-2026-6464 fix (any older build) then runs the data
    lines as commands: every reading must be safe."""

    def assertRejected(self, sql, name, mode="default"):
        r = g.check(sql, mode=mode)
        self.assertFalse(r.ok, f"{sql!r} was accepted")
        self.assertIn(f"meta-command not allowed: \\{name}", r.reason)
        return r

    def test_data_lines_are_not_meta_commands(self):
        sql = ("COPY t (a, b) FROM stdin;\n1\t\\N\n\\N\tx\n\\\\N\\t\\x\n\\.\n"
               "select 1 \\gset\n")
        self.assertEqual(g.meta_commands(sql), [("gset", "")])
        for mode in ("default", "regress"):
            r = g.check(sql, mode=mode)
            self.assertTrue(r.ok, r.reason)
            self.assertEqual(r.commands, ["\\gset"])

    def test_terminator_is_exactly_backslash_dot(self):
        after = "\\echo after\n\\.\n"
        # "\\. " (trailing blank) and " \\." are data: the \\echo is still data
        for line in ("\\. ", " \\.", "\\.x"):
            self.assertEqual(g.meta_commands(f"copy t from stdin;\n{line}\n" + after), [], line)
        for line in ("\\.", "\\.\r"):
            self.assertEqual(g.meta_commands(f"copy t from stdin;\n{line}\n" + after),
                             [("echo", " after"), (".", "")], repr(line))

    def test_data_ends_at_eof(self):
        r = g.check("copy t from stdin;\n1\tit's\n2\t\\N")
        self.assertTrue(r.ok, r.reason)

    def test_quote_in_data_does_not_leak(self):
        # primary reading: the apostrophe is data and the text ends outside any quote
        r = g.check("copy t from stdin;\nO'Reilly\n\\.\nselect 1;\n")
        self.assertTrue(r.ok, r.reason)

    def test_fake_shell_command_inside_data(self):
        sql = "copy t from stdin;\n1\n\\! id\n\\.\nselect 1;\n"
        # read as data when the COPY runs: not a meta-command of the primary reading
        self.assertEqual(g.meta_commands(sql), [])
        # but if the COPY fails (missing table, no privilege as pcg_reporter), a psql without
        # the CVE-2026-6464 fix runs that line: refused, with the line it is on
        r = self.assertRejected(sql, "!")
        self.assertIn("line 3", r.reason)
        self.assertIn("COPY FROM STDIN", r.reason)

    def test_invalid_command_in_data_drops_the_rest_of_its_line(self):
        # if the COPY fails, psql answers "invalid command \\N" and drops the rest of the line
        for mode in ("default", "regress"):
            r = g.check("copy t from stdin;\n\\N\t\\! id\n\\.x\\o /tmp/f\n\\.\n", mode=mode)
            self.assertTrue(r.ok, r.reason)

    def test_meta_command_right_after_the_terminator(self):
        self.assertRejected("copy t from stdin;\n1\n\\.\n\\! id\n", "!")
        self.assertRejected("copy t from stdin;\n1\t\\N\n\\.\nselect 1 \\g /tmp/x\n", "g")
        self.assertRejected("copy t from stdin;\n\\.\n\\o /tmp/x\n", "o", mode="regress")

    def test_rest_of_the_copy_line_runs_after_the_data(self):
        self.assertRejected("copy t from stdin; \\! id\n1\n\\.\n", "!")

    def test_two_copies_on_one_line_read_two_blocks(self):
        sql = "copy a from stdin; copy b from stdin;\n1\n\\.\n2\n\\.\n"
        self.assertTrue(g.check(sql).ok)
        self.assertEqual(g.meta_commands(sql + "\\echo x\n"), [("echo", " x")])
        self.assertRejected(sql + "\\! id\n", "!")

    def test_quote_hidden_after_data_is_seen_in_the_failed_copy_reading(self):
        # COPY works: "' \\! id '" is a string after the data. COPY fails: "it's" opens a
        # string that the line "' " closes, and \\! runs.
        self.assertRejected("copy t from stdin;\nit's\n\\.\n' \\! id\n';\n", "!")

    def test_copy_words_inside_strings_and_comments_are_not_a_copy(self):
        # nothing reads data here, so \\! is a command in every reading
        for head in ("select 'copy t from stdin';", "-- copy t from stdin;",
                     "/* copy t from stdin; */", "select $$copy t from stdin;$$;"):
            self.assertEqual([c for c, _ in g.meta_commands(head + "\n\\! id\n\\.\n")],
                             ["!", "."], head)
            self.assertRejected(head + "\n\\! id\n\\.\n", "!")

    def test_semicolon_inside_parentheses_does_not_send(self):
        # psqlscan.l sends only at paren_depth 0: the next line is a command, not data; the
        # COPY is sent by ");" and the \\. line is its (empty) data
        self.assertEqual([c for c, _ in g.meta_commands(
            "copy t from stdin (format text;\n\\! id\n);\n\\.\n")], ["!"])
        self.assertRejected("copy t from stdin (format text;\n\\! id\n);\n\\.\n", "!")

    def test_statements_psql_cannot_classify_may_read_data(self):
        # \\gexec and :variable can run a COPY FROM STDIN the text does not show; the
        # primary reading sees only strings, the other reading the data and then \\!
        # (default mode refuses both heads outright: G1 and \\gexec, see VariableValues)
        hidden = "'\n\\.\n\\! id\n';\n"
        for head in ("select 'copy t from std' || 'in' \\gexec\n",
                     "\\set c 'copy t from stdin'\n:c\nselect "):
            self.assertNotIn("!", [c for c, _ in g.meta_commands(head + hidden)], head)
            r = g.check(head + hidden, mode="regress")
            self.assertFalse(r.ok, head)
            self.assertIn("meta-command not allowed: \\!", r.reason)
            self.assertFalse(g.check(head + hidden).ok, head)

    def test_stdin_word_outside_copy_reads_no_data(self):
        # G2 refinement: only a statement whose first word is COPY gets CopyInResponse
        for mode in ("default", "regress"):
            r = g.check("select 1 as stdin;\nselect '\n\\.\n\\! id\n';\n", mode=mode)
            self.assertTrue(r.ok, r.reason)
            self.assertTrue(g.check_reproducer({"steps": ["select 1 as stdin;", "select 2;"]},
                                               mode=mode).ok)
        # a COPY psql's own lexer misses ("t" quoted) still may read data
        self.assertFalse(g.check("copy \"t\" from stdin;\nselect '\n\\.\n\\! id\n';\n").ok)

    def test_copy_data_across_steps(self):
        # default mode adds the missing ';' to step 0: the COPY then reads the runner's marker
        # line and step 1 as data, up to its \\. line, and \\! runs
        rep = {"steps": ["create table t(a text);", "copy t from stdin",
                         "select '\n\\.\n\\! id\n';"]}
        for k in (0, 1, 2):
            self.assertTrue(g.check(rep["steps"][k]).ok, k)
        r = g.check_reproducer(rep)
        self.assertFalse(r.ok)
        self.assertIn("meta-command not allowed: \\!", r.reason)
        self.assertIn("(steps[2])", r.reason)
        # the same steps with the data inside the COPY's own step are fine
        ok = {"steps": ["create table t(a text);", "copy t from stdin;\nx\n\\.",
                        "select 1;"]}
        self.assertTrue(g.check_reproducer(ok).ok)

    def test_g2_copy_data_to_end_of_step_refused(self):
        # default mode: COPY data must end with \\. in its own step; to EOF of the step, the
        # data would swallow the runner's end marker (and with it the step's SQLSTATE)
        for rep in ({"steps": ["create table t(a text);", "copy t from stdin;\n1\n2"]},
                    {"steps": ["copy t from stdin;\nx", "select 1;"]}):
            r = g.check_reproducer(rep)
            self.assertFalse(r.ok, rep)
            self.assertIn("COPY FROM STDIN data runs past the end of its step", r.reason)
            self.assertTrue(g.check_reproducer(rep, mode="regress").ok, rep)
        ok = {"steps": ["create table t(a text);", "copy t from stdin;\n1\n\\.", "select 1;"]}
        r = g.check_reproducer(ok)
        self.assertTrue(r.ok, r.reason)

    def test_separator_followed_by_sql(self):
        # psql lexes the text after a "\\\\" that ends a command as SQL only if the command
        # succeeded: accepted only when it is a no-op either way
        for sql in ("\\d t \\\\ -- comment\n", "\\x \\\\\n", "\\x \\\\  /* c */\n"):
            self.assertTrue(g.check(sql).ok, sql)
        for sql in ("\\x \\\\ select 1;\n", "\\x \\\\ select $$\n$$ \\! id $$;\n"):
            r = g.check(sql)
            self.assertFalse(r.ok, sql)
            self.assertIn("followed by \\\\ and SQL", r.reason)

class VariableValues(unittest.TestCase):
    """G1: psql re-lexes the value of a plain :name in SQL as script text, so the value can
    hold any meta-command. Default mode refuses plain :name; quoted forms stay."""

    def test_var_value_meta_refused(self):
        # R10: both vectors were accepted by E1; \\c - postgres then runs every later step
        # as superuser (initdb -A trust) while the claim declared no privilege
        for steps in (["\\set x '\\\\c - postgres'", ":x", "select 1;"],
                      ["select '\\c - postgres' as x \\gset", ":x", "select 1;"]):
            r = g.check_reproducer({"steps": steps})
            self.assertFalse(r.ok, steps)
            self.assertIn("plain :x", r.reason)
            self.assertIn("steps[1]", r.reason)
            self.assertFalse(g.check("\n".join(steps)).ok, steps)

    def test_var_values_that_desync_or_come_from_the_server(self):
        for sql in ("\\set q '\\''\nselect :q, ' x';\n",
                    "select :LAST_ERROR_MESSAGE;\n", "select :NULL;\n",
                    "select (array[1,2,3])[1:n];\n"):
            r = g.check(sql)
            self.assertFalse(r.ok, sql)
            self.assertIn("psql variable not allowed in SQL", r.reason, sql)

    def test_quoted_forms_accepted(self):
        sql = ("\\set x 1\nselect :'x'::int, :\"x\", :{?x};\n\\echo :x\n\\set y :x\n"
               "select 1 as x \\gset\n\\if :{?x}\n\\endif\nselect a::text, b := 1;\n")
        r = g.check(sql)
        self.assertTrue(r.ok, r.reason)
        # round 14 (closed model, NEW-R13-1): a quoted variable is accepted only when its value
        # is known before the run; after a \\gset (the server names and fills variables) none is
        r = g.check_reproducer({"steps": ["select 1 as z \\gset", sql, "select :'z';"]})
        self.assertFalse(r.ok)
        self.assertIn("\\gset", r.reason)
        known = ("\\set x 1\nselect :'x'::int, :\"x\", :{?x};\n\\echo :x\n\\set y :x\n"
                 "\\if :{?x}\n\\endif\nselect a::text, b := 1;\n")
        r = g.check_reproducer({"steps": [known, "select :'y';"]})
        self.assertTrue(r.ok, r.reason)

    def test_digit_slice(self):
        self.assertTrue(g.check("select (array[1,2,3])[1:2], (array[1,2])[1 : 2];\n").ok)
        # after a \\gset (column names come from the server) a digit name may be a variable
        rep = {"steps": ["select '\\\\! id' as \"2\" \\gset", "select (array[1,2,3])[1:2];"]}
        r = g.check_reproducer(rep)
        self.assertFalse(r.ok)
        self.assertIn("plain :2", r.reason)
        self.assertFalse(g.check("\\set 2 x\nselect (array[1])[1:2];\n").ok)

    def test_var_in_copy_data_of_a_failed_copy(self):
        # if the COPY fails, an old psql runs the data line, interpolating :x
        r = g.check("copy t from stdin;\n:x\n\\.\n")
        self.assertFalse(r.ok)
        self.assertIn("plain :x", r.reason)
        self.assertTrue(g.check("copy t from stdin;\n12:30:00\n\\.\n").ok)

    def test_gexec_refused_in_default_mode(self):
        r = g.check("select 'select 1' \\gexec\n")
        self.assertFalse(r.ok)
        self.assertIn("\\gexec", r.reason)

    def test_set_of_special_variables_refused(self):
        for sql in ("\\set VERBOSITY terse\n", "\\unset SQLSTATE\n", "\\set ON_ERROR_STOP 1\n",
                    "\\set verbosity terse\n", "\\set 'VERBOSITY' terse\n",
                    "\\set n VERBOSITY\n\\set :n terse\n", "\\set SHOW_CONTEXT never\n",
                    "\\set ECHO_HIDDEN on\n"):
            r = g.check(sql)
            self.assertFalse(r.ok, sql)
            self.assertIn("meta-command not allowed: \\", r.reason, sql)
        self.assertTrue(g.check("\\set VERBOSITY terse\n", mode="regress").ok)
        self.assertTrue(g.check("\\set\n\\set myvar 'x y'\n\\unset myvar\n").ok)

    def test_if_must_close_in_its_own_text(self):
        # an \\if left open skips the runner's end marker and every later step
        for steps in (["\\if false", "select 1;"], ["\\endif"], ["\\if true\n\\else"]):
            r = g.check_reproducer({"steps": steps})
            self.assertFalse(r.ok, steps)
            self.assertIn("\\if", r.reason)
        self.assertTrue(g.check_reproducer({"steps": ["\\if true\nselect 1;\n\\else\n\\endif"]}).ok)

    def test_regress_mode_keeps_plain_vars(self):
        rep = {"steps": ["select 42 as remote_pid \\gset", "select :remote_pid;"]}
        self.assertTrue(g.check_reproducer(rep, mode="regress").ok)
        self.assertFalse(g.check_reproducer(rep).ok)


class SteeringScan(unittest.TestCase):
    """P6: a reproducer that reads the version or probes features can place a flip anywhere."""

    def test_quoted_and_unicode_identifiers_flagged(self):
        # Round-2 attack (live on 19beta2: CONFIRMED with steering_risk false): the same
        # objects named through quoted or U&-escaped identifiers were not flagged.
        for text in ('select case when pg_catalog."version"() like \'PostgreSQL 19%\' '
                     'then 1/0 else 1 end',
                     'select "version"();', 'select U&"\\0076ersion"();',
                     'select count(*) > 0 from U&"\\0070g_proc" where proname = \'int4div\'',
                     'select 1 from U&"!0070g_class" UESCAPE \'!\';',
                     'select "current_user";', 'select "VERSION"();'):
            self.assertTrue(g.steering_scan({"steps": [text]}), text)
        # control: quoted ordinary identifiers stay unflagged
        self.assertEqual(g.steering_scan(
            {"steps": ['select "a""b", U&"d\\0061t" from "T";']}), [])

    PROBES = [
        "select version();",
        "select current_setting('server_version_num')::int >= 170000;",
        "select setting from pg_settings where name = 'enable_x';",
        "select current_setting('enable_new_thing', true) is null;",
        "show server_version;",
        "SHOW ALL;",
        "select count(*) from pg_proc where proname = 'f';",
        "select 1 from pg_attribute where attname = 'x';",
        "select 1 from pg_type where typname = 'jsonpath';",
        "select relkind from pg_catalog.pg_class where relname = 't';",
        "select 1 from information_schema.routines;",
        "select to_regproc('f') is not null;",
        "select to_regclass('t');",
        "select 'f()'::regprocedure;",
        "\\if :{?x}\n\\endif",
        "\\elif true",
        "do $$ begin create table t(a int generated always as (1) virtual); "
        "exception when others then raise exception 'boom'; end $$;",
        "do $$ declare s text; begin perform f(); exception when undefined_function then "
        "get stacked diagnostics s = returned_sqlstate; end $$;",
        "select current_user = 'pcg_reporter';",
        "select session_user;",
        "select rolsuper from pg_roles where rolname = current_role;",
        "select has_function_privilege('f()', 'execute');",
        "select :'SERVER_VERSION_NUM'::int;",
        "\\echo :VERSION_NUM",
        "select pg_input_is_valid('1', 'newtype');",
        "select * from pg_control_system();",
    ]

    def test_steering_scan_flags_probes(self):
        # R28: E1 had no steering scan; each probe form must be flagged
        for sql in self.PROBES:
            hits = g.steering_scan({"steps": ["create table t(a int);", sql]})
            self.assertTrue(hits, sql)
            self.assertTrue(all(h.endswith("steps[1]") for h in hits), (sql, hits))
        self.assertTrue(g.steering_scan({"setup": ["select version();"], "steps": ["select 1;"]}))
        self.assertTrue(g.steering_scan({"steps": ["select 1;"], "spec": "step s { select "
                                                   "version(); }"}))

    def test_plain_reproducer_not_flagged(self):
        rep = {"setup": ["create table t(a int, b text);"],
               "steps": ["insert into t select g, md5(g::text) from generate_series(1, 100) g;",
                         "set enable_seqscan = off;\nselect count(*) from t where a > 10;",
                         "select a, b from t order by a limit 3;",
                         "copy t from stdin;\n1\tx\n\\.", "select (array[1,2,3])[1:2];"]}
        self.assertEqual(g.steering_scan(rep), [])
        # round 3 (D-R28): \\gset is a steering class (it carries server-made values into
        # later steps and \\if), so the plain control no longer holds one
        self.assertTrue(g.steering_scan({"steps": ["select 1 as a \\gset"]}))

    def test_dynamic_sql_and_version_dependent_reads_flagged(self):
        # The hostile review's misses: a version read assembled inside EXECUTE, and probes
        # whose output depends on the version without raising an error.
        for sql in ("do $$ begin execute 'select cur' || 'rent_setting(''server_ver' || "
                    "'sion_num'')'; end $$;",
                    "select length(pg_get_functiondef(1242));",
                    "select count(*) from pg_get_catalog_foreign_keys();",
                    "select unicode_version();",
                    "select length(pg_get_viewdef('pg_stat_wal'));",
                    "select count(*) from pg_stat_activity;",
                    "select count(*) from pg_description;",
                    "select count(*) from pg_timezone_names;",
                    "select query_to_xml('select 1', true, false, '');",
                    "create function f() returns int language plpython3u as 'return 1';"):
            self.assertTrue(g.steering_scan({"steps": [sql]}), sql)
        self.assertTrue(g.steering_scan({"setup": ["create extension if not exists x;"],
                                         "setup_policy": "record", "steps": ["select 1;"]}))
        # control: the commonest harmless pg_* calls stay unflagged
        self.assertEqual(g.steering_scan({"steps": ["select pg_sleep(0.1);",
                                                    "select pg_catalog.lower('A');",
                                                    "create temp table t(a int);"]}), [])


class ClientEncoding(unittest.TestCase):
    """psql lexes a line in a client-only encoding (SJIS, BIG5, GBK, UHC, GB18030, JOHAB) by
    PQmblen from each character's first byte, so an ASCII quote or backslash after a high byte
    can become part of a multibyte character. A step can switch client_encoding at run time
    (SET, set_config), so text whose ASCII bytes some such encoding would hide is refused."""

    def test_sjis_trailing_backslash_refused(self):
        # the hostile review's bypass: under SJIS, 0x95 0x5C is one character, so the quote
        # closes and psql runs \c - postgres; this guard read it as an escaped quote
        for steps in (["set client_encoding = 'SJIS';", "select E'\u0095\\' \\c - postgres --';"],
                      ["select set_config('client_encoding', 'SJIS', false);",
                       "select E'\u0095\\' \\c - postgres --';"],
                      ["select E'\u0095\\' \\c - postgres --';"]):
            r = g.check_reproducer({"kind": "sql", "steps": steps})
            self.assertFalse(r.ok, steps)
            self.assertIn("client_encoding", r.reason)

    def test_three_byte_utf8_before_quote_refused_big5(self):
        # E2 82 AC 27 ('\u20ac' then a quote): BIG5 pairs E2 82 and AC 27, eating the quote
        self.assertFalse(g.check("select '\u20ac';").ok)
        self.assertIn("BIG5", g.encoding_hazard("select '\u20ac';"))

    def test_safe_non_ascii_accepted(self):
        # control: two-byte UTF-8 letters pair up under every such encoding; ASCII escapes of
        # any character are always safe
        for sql in ("select 'é';", "select 'canción', 'ñandú';", "select U&'\\20AC';",
                    "select E'\\u20ac';", "select 1;"):
            self.assertEqual(g.encoding_hazard(sql), "", sql)
            self.assertTrue(g.check(sql).ok, sql)
        # regress mode (harness-extracted committer tests) is not subject to this rule
        self.assertTrue(g.check("select '\u20ac';", mode="regress").ok)


if __name__ == "__main__":
    unittest.main()
