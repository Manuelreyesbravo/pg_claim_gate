# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Meta-command allowlist for report SQL.

Report SQL goes to psql, and psql is more than SQL: ``\\!`` runs a shell, ``\\o`` and ``\\w``
write files, ``\\copy`` reads them, ``\\i`` includes them, backticks in meta-command arguments
are shell commands. The sandbox contains all of that, but a claim that needs any of it is not
a SQL reproducer: it is rejected BEFORE running, as INCONCLUSIVE(setup_error) with the reason.

The scanner follows psql's lexer (src/fe_utils/psqlscan.l, src/bin/psql/psqlscanslash.l) line
by line: a backslash outside quoted strings ('...', E'...', "..."), dollar quotes and comments
starts a meta-command; its arguments run to the end of the line, and another unquoted
backslash in them starts a new meta-command. Any backtick in a meta-command line is refused
(psql would hand it to the shell). \\; and \\: are not meta-commands (psql puts a literal ';' or
':' into the query buffer). Text after a ``\\\\`` that ends a meta-command is refused: psql
lexes it as SQL only when that command succeeds, which is decided at run time.

psql lexes plain '...' strings by the server's live standard_conforming_strings: with it off, a
backslash escapes the next character. A step can turn it off (SET, set_config) on REL_14..18, so
the text is scanned under both readings and refused when they find different meta-commands.
Each text must also end outside any quote, comment or dollar quote: the runner feeds the steps
to one psql session, and a quote left open by one step would change how the next one is lexed.

Client encoding. psql lexes a line in a client-only encoding (SJIS, BIG5, GBK, UHC, GB18030,
JOHAB) by each character's first byte (psqlscan_prepare_buffer), so an ASCII quote or backslash
right after a high byte can be swallowed into a multibyte character, and a step can switch
client_encoding at run time (SET, set_config, or a call the text cannot show). Default mode
therefore refuses text in which any such encoding would hide an ASCII byte: the guard then
sees the same ASCII skeleton psql sees in every encoding. Characters can always be written
with ASCII escapes (U&'\\20AC', E'\\u20ac'). The runner's pg_hba lockdown (only the steps role
may connect while report SQL runs) is the second layer behind every guard rule.

COPY ... FROM STDIN. Once the server answers such a COPY with CopyInResponse, psql reads the
lines that follow the line holding the COPY as data, up to a line that is exactly ``\\.`` (or
EOF); none of them is a meta-command, and lexing resumes after it in the state the COPY's line
left. Which COPY reads data is decided by the server, not by the text, so the guard reads the
text every way a psql of REL_14 or later could:

- the primary reading: every COPY that psql's own lexer recognises (psqlscan_is_copy_from_stdin:
  first word COPY, FROM within the next six words outside parentheses, then STDIN or STDOUT)
  reads its data. Its meta-commands must all be allowed, and it is the reading the
  standard_conforming_strings and end-of-text rules above apply to.
- every other reading: any subset of those COPYs reads no data (a COPY that fails before
  CopyInResponse; psql before the CVE-2026-6464 fix, which is what an older build ships, then
  runs its data lines as commands), and any statement psql cannot classify statically (first
  word COPY and a word STDIN/STDOUT, plain :variable interpolation, \\gexec) may read data. In
  those readings a meta-command must be allowed or unknown to every psql (``\\N``, ``\\.``: psql
  answers "invalid command" and drops the rest of the line).

check_reproducer() also reads the steps as the one psql session the runner feeds them to, so a
COPY in one step cannot hide or reveal commands in the next.

psql variables (rule G1, default mode). psql re-lexes the value of a plain :name interpolation
in SQL as script text (psqlscan.l, the {variable} rule pushes the value as a new lex buffer), so a
value can hold any meta-command (``\\set x '\\\\c - postgres'`` then ``:x``), and a value with a
lone quote desyncs this lexer from psql's. A value is not decidable from the text (``\\gset`` and
LAST_ERROR_MESSAGE come from the server), so default mode refuses every plain :name in SQL
context, in every reading. The quoted forms :'name', :"name" and :{?name} are never re-lexed,
but psql still sends the variable's value (escaped) to the server: round 14 (closed_model, below)
accepts them, and :name inside meta-command arguments, only when every variable used has a value
known before the run from a literal \\set of the same session. An all-digit name (the slice
``a[1:2]``) is accepted only when the session has no ``\\gset`` and no ``\\set`` of a digit-led
name: with either, the digits could name a variable.
Also refused in default mode: ``\\gexec`` (it runs server-made text as statements, the last way to
make a COPY or a variable use the guard cannot place) and ``\\set``/``\\unset`` of a psql special
variable (VERBOSITY, SQLSTATE, ON_ERROR_STOP...) or of a name that is not a plain word (a quoted
or :interpolated name can be any variable). Not modeled: ``\\gset`` naming its targets from the
query's column names; psql ignores \\gset into a hooked special variable (common.c
StoreQueryTuple: VERBOSITY, SHOW_CONTEXT, ECHO...), but SQLSTATE, ERROR and ROW_COUNT have no
hook, and psql 14 stores the \\gset row AFTER SetResultVariables (SendQuery: ProcessResult,
then PrintQueryResults), so ``select 'XX000' as "SQLSTATE" \\gset`` leaves :SQLSTATE forged
there. Hence no default-mode judgment reads a step's end-marker SQLSTATE (the runner uses it in
regress mode only; P2: the csvlog SQLSTATE is authoritative), and \\gset is a steering class.

COPY data across harness markers (rule G2, default mode). In the session reading of
check_reproducer, a reading in which a COPY FROM STDIN data block passes one of the runner's
marker lines, or runs to the end of the session, is refused: a step's COPY data must end with
``\\.`` inside that step. A statement may read data only if its first word is COPY (the server
answers CopyInResponse to nothing else), which keeps ``select 1 as stdin`` accepted.

regress mode (harness-extracted committer tests, run only with --trusted-regress) keeps plain
:name, \\gexec, \\set of special variables and data to EOF, as pg_regress would.

steering_scan() is separate from the accept/refuse decision: it lists the ways a reproducer reads
the server version or probes features, catalogs or its own role, which can place a behaviour flip
at any commit. Its classifier is rooted in PostgreSQL's catalog and docs
(data/steering_catalog.json, see the section below). steering_policy() says what a flag
does: blame/fixed_by of a flagged reporter claim is FLIPS_AT, never CONFIRMED; a
--trusted-regress claim records the risk only.

wrap_problem() / differential_query_problem() (X21) decide whether a differential query can be
pasted inside the runner's wrappers without changing what psql sends.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import sqltok
from .runner_inner import input_layer_problem, needs_terminator

# Commands allowed in every mode. "d*" (every describe command) is matched by prefix below.
ALLOWED = frozenset({
    "set", "unset", "echo", "qecho", "pset", "x", "a", "t", "gset", "gexec",
    "if", "elif", "else", "endif", "l", "list", "sf", "sv", "timing",
    "\\",                       # "\\\\": psql's command separator, does nothing
})
# Bare \g / \gx (no argument) only: with an argument they write a file or pipe to a shell.
ALLOWED_BARE = frozenset({"g", "gx"})
# Regress mode (our own extraction from PostgreSQL's tests) also allows these.
REGRESS_EXTRA = frozenset({"getenv"})
REGRESS_CONNECT = frozenset({"c", "connect"})

# Every command name exec_command() (src/bin/psql/command.c) compares with strcmp(), union of
# REL_14_STABLE .. master at 2026-11-05; plus the prefix rules d*, lo_* and copy (any case).
PSQL_COMMANDS = frozenset(
    "! ? a bind bind_named c C cd close_prepared connect conninfo copyright crosstabview "
    "dconfig ddp e echo edit ef elif else encoding endif endpipeline errverbose ev f flush "
    "flushrequest g gdesc getenv getresults gexec gset gx h H help html i if include "
    "include_relative ir l l+ list list+ list+x listx listx+ lo_ l+x lx lx+ o out p parse "
    "password print prompt pset q qecho quit r reset restrict s sendpipeline set setenv sf sf+ "
    "startpipeline sv sv+ syncpipeline t T timing unrestrict unset w warn watch write x z zS "
    "zSx zx zxS".split())
# Meta-commands that send the query buffer to the server (a COPY in it may then read data).
SEND_COMMANDS = frozenset({"g", "gx", "gset", "gexec", "gdesc", "crosstabview", "watch",
                           "sendpipeline", "bind", "bind_named"})
# Lines that end COPY FROM STDIN data (copy.c handleCopyIn).
COPY_END = frozenset({"\\.", "\\.\r"})

# Round 16 (NEW-R15-I1): psql's own space set, never str.split()/strip()/\s, which also take
# U+0085, U+00A0, U+1680, U+2000-200A, U+2028/9, U+202F, U+205F and U+3000 for space. psql
# does not: psqlscanslash.l {space} is [ \t\n\r\f] on REL_14..16 and [ \t\n\r\f\v] from REL_17;
# '\v' never gets here (runner_inner.input_layer_problem refuses it first), so '\g <U+00A0>'
# is \g with a file argument (psql writes the result to a file of that name), not a bare \g.
_PSQL_SPACE = " \t\n\r\f"
_PSQL_SPLIT = re.compile(r"[ \t\n\r\f]+")


def psql_words(s: str) -> list[str]:
    """s split on psql's space set only (see _PSQL_SPACE)."""
    return [w for w in _PSQL_SPLIT.split(s) if w]


def psql_strip(s: str) -> str:
    return s.strip(_PSQL_SPACE)


_NAME_RE = re.compile(r"[A-Za-z0-9_\u0080-\U0010ffff]+\+?|[^ \t\n\r\fA-Za-z0-9]")
_PSQL_NAME_RE = re.compile(r"[^ \t\n\r\f\\]*")  # psqlscanslash.l <xslashcmd>: to space or "\"
_IDENT_RE = re.compile(r"[A-Za-z_\u0080-\U0010ffff][A-Za-z0-9_$\u0080-\U0010ffff]*")
# round 13: digits, then any word glued to them, '$' included (scan.l / psqlscan.l
# integer_junk "{decinteger}{identifier}", or a number then an identifier before PG 16): '1a$t$'
# is one token, never 1a then a dollar quote; '1$$' is 1 then a dollar quote
_NUMBER_RE = re.compile(r"[0-9][0-9_.]*(?:[eE][-+]?[0-9]+)?"
                        r"(?:[A-Za-z_\u0080-\U0010ffff][A-Za-z0-9_$\u0080-\U0010ffff]*)?")
_VAR_RE = re.compile(r":(?:[A-Za-z0-9_\u0080-\U0010ffff]+|'[A-Za-z0-9_\u0080-\U0010ffff]+'|"
                     r"\"[A-Za-z0-9_\u0080-\U0010ffff]+\"|\{\?[A-Za-z0-9_\u0080-\U0010ffff]+\})")
_DOLLAR_TAG = re.compile(r"\$(?:[A-Za-z_\u0080-\U0010ffff][A-Za-z0-9_\u0080-\U0010ffff]*)?\$")
_LOCAL_DB = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]*")

_MANY = 1 << 30     # "any number of COPYs" (\gexec, :variable)

# psql variables with special meaning (psql docs "Special Variables"; startup.c
# EstablishVariableSpace SetVariableHooks, common.c SetResultVariables, command.c
# SyncVariables), union of REL_14_STABLE .. master. Compared case-insensitively.
SPECIAL_VARIABLES = frozenset(
    "AUTOCOMMIT COMP_KEYWORD_CASE DBNAME ECHO ECHO_HIDDEN ENCODING ERROR FETCH_COUNT "
    "HIDE_TABLEAM HIDE_TOAST_COMPRESSION HISTCONTROL HISTFILE HISTSIZE HOST IGNOREEOF LASTOID "
    "LAST_ERROR_MESSAGE LAST_ERROR_SQLSTATE ON_ERROR_ROLLBACK ON_ERROR_STOP PORT PROMPT1 PROMPT2 "
    "PROMPT3 QUIET ROW_COUNT SERVER_VERSION_NAME SERVER_VERSION_NUM SERVICE SERVICEFILE "
    "SHELL_ERROR SHELL_EXIT_CODE SHOW_ALL_RESULTS SHOW_CONTEXT SINGLELINE SINGLESTEP SQLSTATE "
    "USER VERBOSITY VERSION VERSION_NAME VERSION_NUM WATCH_INTERVAL PIPELINE_SYNC_COUNT "
    "PIPELINE_COMMAND_COUNT PIPELINE_RESULT_COUNT".split())
_VARNAME_RE = re.compile(r"[A-Za-z0-9_\u0080-\U0010ffff]+")


# Client encodings psql lexes "the hard way" (psqlscan.l psqlscan_prepare_buffer, used when
# pg_valid_server_encoding_id() is false): each character's trailing bytes, as PQmblen counts
# them from the first byte alone, are replaced by 0xFF before flex sees the line. An ASCII byte
# taken as a trailing byte (a quote, a backslash, a newline-free ';') is then invisible to psql,
# so the same bytes lex differently once a step switches client_encoding (SET, set_config, a
# role or database default, any of which the text cannot rule out). PQmblen per encoding, from
# src/common/wchar.c (pg_sjis_mblen, pg_big5_mblen, pg_gbk_mblen, pg_uhc_mblen,
# pg_gb18030_mblen, pg_johab_mblen = pg_euc_mblen), identical REL_14_STABLE .. master.


def _mblen_sjis(b: bytes, i: int) -> int:
    return 1 if 0xA1 <= b[i] <= 0xDF or b[i] < 0x80 else 2


def _mblen_high2(b: bytes, i: int) -> int:
    return 2 if b[i] >= 0x80 else 1


def _mblen_gb18030(b: bytes, i: int) -> int:
    if b[i] < 0x80:
        return 1
    return 4 if i + 1 < len(b) and 0x30 <= b[i + 1] <= 0x39 else 2


def _mblen_euc(b: bytes, i: int) -> int:
    if b[i] == 0x8E:
        return 2
    if b[i] == 0x8F:
        return 3
    return 2 if b[i] >= 0x80 else 1


CLIENT_ONLY_ENCODINGS = (("SJIS", _mblen_sjis), ("SHIFT_JIS_2004", _mblen_sjis),
                         ("BIG5", _mblen_high2), ("GBK", _mblen_high2), ("UHC", _mblen_high2),
                         ("GB18030", _mblen_gb18030), ("JOHAB", _mblen_euc))


def encoding_hazard(text: str) -> str:
    """Empty when psql sees the same ASCII bytes in every client encoding it may lex the text
    under; else why not. psql prepares each input line separately (MainLoop hands it one line
    at a time), so each line is walked from its first byte, as psqlscan_prepare_buffer does."""
    data = text.encode("utf-8", "surrogatepass")
    if max(data, default=0) < 0x80:
        return ""
    for k, line in enumerate(data.split(b"\n")):
        for name, mblen in CLIENT_ONLY_ENCODINGS:
            i = 0
            while i < len(line):
                n = mblen(line, i)
                hidden = [c for c in line[i + 1:i + n] if c < 0x80]
                if hidden:
                    return (f"line {k + 1}: under client_encoding {name} psql reads the ASCII "
                            f"byte {chr(hidden[0])!r} as part of a multibyte character, so the "
                            "text lexes differently once a step changes client_encoding")
                i += n
    return ""


@dataclass
class GuardResult:
    ok: bool
    reason: str = ""
    commands: list[str] = field(default_factory=list)   # every meta-command seen, in order


@dataclass(frozen=True)
class _Meta:
    name: str           # our split of the command name (_NAME_RE)
    args: str
    psql_name: str      # psql's split (up to whitespace or backslash)
    sql_after: str = ""   # non-blank text after a "\\\\" that ends this command


def psql_knows(name: str) -> bool:
    """True if some psql (REL_14 .. master) runs this command name instead of answering
    'invalid command'."""
    return (name in PSQL_COMMANDS or name.startswith("d") or name.startswith("lo_")
            or name.lower() == "copy")


# ---------------------------------------------------------------- the line lexer
# State between lines (hashable: the explorer memoises on it):
#   ctx     "" | "'" plain string | "e" string with backslash escapes | '"' | "c<depth>"
#           (block comment) | "$<tag>" (dollar quote)
#   paren, begin           psqlscan.l paren_depth / begin_depth
#   idents, nident         psqlscan.l init_idents / init_idents_count (8 entries)
#   maybe                  the current statement might be a COPY psql cannot classify
#   ncopy, nmaybe          statements of the query buffer, joined by \;, that are (might be)
#                          COPY FROM STDIN, not yet sent
_INITIAL = ("", 0, 0, "", 0, False, 0, 0)


def _is_create_routine(idents: str) -> bool:
    i = idents + "\0" * 8
    return i[0] == "c" and (i[1] in ("f", "p")
                            or (i[1] == "o" and i[2] == "r" and i[3] in ("f", "p")))


def _is_copy_from_stdin(idents: str) -> bool:
    i = idents + "\0" * 8
    if i[0] != "C":
        return False
    for k in range(1, 7):
        if i[k] == "F":
            return i[k + 1] == "S"
    return False


class _Line:
    """Lex one line from a state. Results: metas, sends (one (ncopy, nmaybe) per buffer sent
    on this line) and the state at the end of the line."""

    def __init__(self, st: tuple, std: bool):
        (self.ctx, self.paren, self.begin, self.idents, self.nident, self.maybe,
         self.ncopy, self.nmaybe) = st
        self.std = std
        self.metas: list[_Meta] = []
        self.sends: list[tuple[int, int]] = []
        self.vars: list[str] = []       # :name uses in SQL context, as written (":x", ":'x'")
        self.under = 0      # ')' with no '(' open on this text (psql clamps; X21 wrap check)
        self.semis = 0      # ';' or '\\;' in SQL context, at any depth (X21 wrap check)
        self.var_spans: list[tuple[int, int]] = []     # round 14: where each of self.vars is

    def state(self) -> tuple:
        return (self.ctx, self.paren, self.begin, self.idents, self.nident, self.maybe,
                self.ncopy, self.nmaybe)

    # psqlscan_track_identifier
    def _word(self, w: str) -> None:
        lw = w.lower()
        if lw in ("stdin", "stdout") and self.nident > 0 and self.idents[:1] == "C":
            # only a statement whose first word is COPY can get CopyInResponse
            self.maybe = True
        if self.paren != 0:
            return
        if self.nident == 0:
            self.idents = ""
        if self.nident < 8:
            if lw in ("create", "function", "procedure", "or", "replace"):
                c = lw[0]
            elif lw in ("copy", "from", "stdin", "stdout"):
                c = lw[0].upper()
            else:
                c = "\0"
            self.idents += c
            self.nident += 1
        if _is_create_routine(self.idents):
            if lw == "begin":
                self.begin += 1
            elif lw == "case":
                if self.begin >= 1:
                    self.begin += 1
            elif lw == "end":
                if self.begin > 0:
                    self.begin -= 1

    def _end_statement(self) -> None:
        """A ';' or '\\;' at the outer level (or a send): count the statement."""
        if _is_copy_from_stdin(self.idents):
            self.ncopy += 1
        elif self.maybe:
            self.nmaybe += 1
        self.nident, self.idents, self.maybe = 0, "", False

    def _send(self, many: bool = False) -> None:
        self._end_statement()
        self.sends.append((self.ncopy, _MANY if many else self.nmaybe))
        self.paren = self.begin = self.ncopy = self.nmaybe = 0      # psql_scan_reset

    def lex(self, line: str) -> None:
        i, n = 0, len(line)
        if self.ctx:
            i = self._resume(line)
        while i < n:
            c = line[i]
            if c == "-" and line.startswith("--", i):
                # psqlscan.l / scan.l comment: "--"{non_newline}* with non_newline [^\n\r]: a
                # carriage return ends it (round 13; before, the rest of the line was dropped)
                j = line.find("\r", i)
                if j < 0:
                    break
                i = j + 1
                continue
            if c == "/" and line.startswith("/*", i):
                self.ctx = "c0"
                i = self._resume(line, i)
            elif c == "'":
                self.ctx = "'" if self.std else "e"
                i = self._resume(line, i + 1)
            elif c == '"':
                self.ctx = '"'
                i = self._resume(line, i + 1)
            elif c == "$":
                m = _DOLLAR_TAG.match(line, i)
                if m:
                    self.ctx = "$" + m.group(0)
                    i = self._resume(line, m.end())
                else:
                    i += 1
            elif c.isascii() and c.isdigit():
                # round 13: only ASCII digits start a number (scan.l decdigit [0-9]); another
                # Unicode digit is an identifier character (it crashed this lexer before)
                i = _NUMBER_RE.match(line, i).end()
            elif _IDENT_RE.match(c):
                m = _IDENT_RE.match(line, i)
                w, j = m.group(0), m.end()
                nxt = line[j:j + 1]
                if nxt == "'" and len(w) == 1 and w in "eEbBxXnN":
                    # E'..' escapes; B'..' X'..' never; N'..' as a plain string
                    self.ctx = "e" if w in "eE" else ("'" if w in "bBxX" else
                                                       ("'" if self.std else "e"))
                    i = self._resume(line, j + 1)
                elif w in ("u", "U") and line[j:j + 2] in ("&'", '&"'):
                    self.ctx = line[j + 1]
                    i = self._resume(line, j + 2)
                else:
                    self._word(w)
                    i = j
            elif c == "(":
                self.paren += 1
                i += 1
            elif c == ")":
                if self.paren > 0:
                    self.paren -= 1
                else:
                    self.under += 1
                i += 1
            elif c == ";":
                self.semis += 1
                if self.paren == 0 and self.begin == 0:
                    self._send()
                i += 1
            elif c == ":":
                if line.startswith("::", i):
                    i += 2
                    continue
                m = _VAR_RE.match(line, i)
                if m:
                    self.vars.append(m.group(0))
                    self.var_spans.append((i, m.end()))
                    if m.group(0)[1] not in "'\"{":
                        # psql re-lexes a plain :name value: it may hold any statement, COPY
                        # included. :'x' :"x" :{?x} become one literal or identifier.
                        self.maybe = True
                        self.sends.append((0, _MANY))
                    i = m.end()
                else:
                    i += 1
            elif c == "\\" and line[i + 1:i + 2] in (";", ":") and i + 1 < n:
                # psqlscan.l: forces ';' or ':' into the query buffer
                self.semis += line[i + 1] == ";"
                if line[i + 1] == ";" and self.paren == 0 and self.begin == 0:
                    self._end_statement()
                i += 2
            elif c == "\\":
                i = self._meta(line, i)
            else:
                i += 1

    def _resume(self, line: str, i: int = 0) -> int:
        """Continue inside self.ctx from line[i]; return the index just past its end, or
        len(line) if it does not end on this line."""
        n, ctx = len(line), self.ctx
        if ctx[0] == "c":
            depth = int(ctx[1:])
            while i < n:
                if line.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif line.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                    if depth == 0:
                        self.ctx = ""
                        return i
                else:
                    i += 1
            self.ctx = f"c{depth}"
            return n
        if ctx[0] == "$":
            j = line.find(ctx[1:], i)
            if j < 0:
                return n
            self.ctx = ""
            return j + len(ctx) - 1
        q, backslash = ("'", True) if ctx == "e" else (ctx, False)
        while i < n:
            ch = line[i]
            if backslash and ch == "\\":
                i += 2
            elif ch == q:
                if i + 1 < n and line[i + 1] == q:      # doubled quote
                    i += 2
                else:
                    self.ctx = ""
                    return i + 1
            else:
                i += 1
        return n

    def _meta(self, line: str, i: int) -> int:
        """line[i] is a backslash outside quotes. Read one meta-command and any chained on
        the same line; psql never lexes the rest of such a line as SQL (see _Meta.sql_after).
        A loop, not recursion: a line of thousands of chained commands raised RecursionError
        out of check() (round 3; E1 and round 2 had it too)."""
        n = len(line)
        while True:
            j = self._meta_one(line, i)
            if j < n and line[j] == "\\":
                i = j
                continue
            return n

    def _meta_one(self, line: str, i: int) -> int:
        """One meta-command at line[i]; the index of a chained backslash after it, or n."""
        n = len(line)
        psql_name = _PSQL_NAME_RE.match(line, i + 1).group(0)
        m = _NAME_RE.match(line, i + 1)
        if not m:
            name, j = "", i + 1
        else:
            name, j = m.group(0), m.end()
        if psql_name and not psql_knows(psql_name):
            # "invalid command": HandleSlashCmds drops the rest of the line unread
            # (OT_WHOLE_LINE: no backtick, no chained command, no SQL)
            self.metas.append(_Meta(name, line[j:], psql_name))
            return n
        # Arguments: up to end of line or the next unquoted backslash.
        args_start, quote = j, None
        while j < n:
            ch = line[j]
            if quote:
                if ch == "\\" and quote == "'":
                    j += 2
                    continue
                if ch == quote:
                    quote = None
            elif ch in "'\"`":
                quote = ch
            elif ch == "\\":
                break
            j += 1
        args = line[args_start:j]
        if name in SEND_COMMANDS:
            self._send(many=(name == "gexec"))
        elif name in ("r", "reset"):
            self.nident, self.idents, self.maybe = 0, "", False
            self.paren = self.begin = self.ncopy = self.nmaybe = 0
        if name != "\\" and line.startswith("\\\\", j):
            # psqlscanslash.l <xslashend> swallows the "\\\\" and psql lexes the rest as SQL,
            # unless the command failed (then the rest of the line is dropped). Only a rest
            # that is a no-op either way (blanks, a comment) is accepted.
            probe = _Line(self.state(), self.std)
            probe.lex(line[j + 2:])
            noop = probe.state() == self.state() and not probe.metas and not probe.sends
            self.metas.append(_Meta(name, args, psql_name, "" if noop else line[j + 2:]))
            return n
        self.metas.append(_Meta(name, args, psql_name))
        return j if j < n and line[j] == "\\" else n


# ---------------------------------------------------------------- readings
def _copy_ends(lines: list[str]) -> list[int]:
    """nxt[k] = index of the first COPY end line at or after k (len(lines) if none)."""
    nxt = [len(lines)] * (len(lines) + 1)
    for k in range(len(lines) - 1, -1, -1):
        nxt[k] = k if lines[k] in COPY_END else nxt[k + 1]
    return nxt


def _skip(nxt: list[int], k: int, blocks: int) -> int:
    """Line index after `blocks` COPY data blocks that start at line k."""
    n = len(nxt) - 1
    for _ in range(blocks):
        if k >= n:
            return n
        k = nxt[k] + 1
    return min(k, n)


def _primary(lines: list[str], std: bool) -> tuple[list[tuple[_Meta, int]], str]:
    """The primary reading: (meta-commands with their 0-based line, open construct at end)."""
    nxt, st, k, out = _copy_ends(lines), _INITIAL, 0, []
    while k < len(lines):
        lx = _Line(st, std)
        lx.lex(lines[k])
        out += [(m, k) for m in lx.metas]
        st = lx.state()
        k = _skip(nxt, k + 1, sum(c for c, _ in lx.sends))
    return out, _CTX_NAMES.get(st[0][:1], "")


_CTX_NAMES = {"'": "string literal", "e": "string literal", '"': "quoted identifier",
              "c": "comment", "$": "dollar quote"}


@dataclass
class _Readings:
    metas: dict = field(default_factory=dict)     # _Meta -> first line seen
    vars: dict = field(default_factory=dict)      # ":x" as written -> first line seen
    fence: int = -1     # first line whose COPY data passes a marker or reaches EOF (G2)


def _all_readings(lines: list[str], std: bool,
                  markers: frozenset = frozenset()) -> _Readings:
    """Every meta-command and :variable use of every reading (any COPY may or may not read
    data), with the first line it was seen on. With markers (line indices of the runner's
    marker lines), also the first line of a COPY whose data passes one or reaches EOF."""
    nxt = _copy_ends(lines)
    n = len(lines)
    ends_after = [0] * (n + 1)          # COPY end lines at index >= k
    marks_before = [0] * (n + 1)        # marker lines at index < k
    for k in range(n - 1, -1, -1):
        ends_after[k] = ends_after[k + 1] + (lines[k] in COPY_END)
    for k in range(n):
        marks_before[k + 1] = marks_before[k] + (k in markers)
    out = _Readings()
    seen: set = set()
    todo = [(0, _INITIAL)]
    while todo:
        k, st = todo.pop()
        if k >= n or (k, st) in seen:
            continue
        seen.add((k, st))
        lx = _Line(st, std)
        lx.lex(lines[k])
        for m in lx.metas:
            out.metas.setdefault(m, k)
        for v in lx.vars:
            out.vars.setdefault(v, k)
        hi = min(sum(c + mb for c, mb in lx.sends), ends_after[k + 1] + 1)
        st2 = lx.state()
        if hi and markers and (out.fence < 0 or k < out.fence):
            # the first block starts at k + 1; a block ends at its \. line (or EOF)
            s0 = k + 1
            for _ in range(hi):
                if s0 >= n:
                    out.fence = k
                    break
                e = nxt[s0]
                if e >= n or marks_before[e] > marks_before[s0]:
                    out.fence = k
                    break
                s0 = e + 1
        for blocks in range(hi + 1):
            todo.append((_skip(nxt, k + 1, blocks), st2))
    return out


# ---------------------------------------------------------------- decisions
def _set_refusal(m: _Meta) -> str:
    """Default mode: why this \\set / \\unset is refused ("" = allowed)."""
    words = psql_words(m.args)
    if not words:
        return ""                       # bare \\set lists the variables
    name = words[0]
    if not _VARNAME_RE.fullmatch(name):
        return (f"meta-command not allowed: \\{m.name} of {name!r}: the variable name must be "
                "a plain word (a quoted or :interpolated name can be any variable)")
    if name.upper() in SPECIAL_VARIABLES:
        return (f"meta-command not allowed: \\{m.name} {name}: psql special variable (it "
                "changes how psql reports errors or what the harness reads back)")
    return ""


def _refusal(m: _Meta, mode: str) -> str:
    """Why the primary reading cannot have this meta-command ("" = allowed)."""
    if "`" in m.args:
        return f"meta-command not allowed: \\{m.name} with backtick"
    if m.sql_after:
        return f"meta-command not allowed: \\{m.name} followed by \\\\ and SQL on the same line"
    base = m.name.rstrip("+")
    if mode != "regress":
        if base == "gexec":
            return ("meta-command not allowed: \\gexec (runs server-made text as statements; "
                    "default mode only runs the text of the claim)")
        if base in ("set", "unset"):
            why = _set_refusal(m)
            if why:
                return why
    if base in ALLOWED or (base.startswith("d") and base.isalnum()):
        return ""
    if base in ALLOWED_BARE and not psql_strip(m.args):
        return ""
    if mode == "regress":
        if base in REGRESS_EXTRA:
            return ""
        target = psql_words(m.args)
        if base in REGRESS_CONNECT and len(target) <= 2 and all(
                t == "-" or _LOCAL_DB.fullmatch(t) for t in target):
            return ""                   # \c, \c db, \c - role, \c db role: local socket
    return f"meta-command not allowed: \\{m.name}"


def _refusal_other_reading(m: _Meta, mode: str) -> str:
    """Same, for a reading where some COPY reads its data differently: a command no psql
    knows only makes psql print 'invalid command' and drop the rest of the line."""
    why = _refusal(m, mode)
    if not why or "`" in m.args:
        return why
    return "" if m.psql_name and not psql_knows(m.psql_name) else why


def meta_commands(sql: str, *, std_strings: bool = True) -> list[tuple[str, str]]:
    """Return [(name, args)] for every psql meta-command in sql (primary reading), in order."""
    return [(m.name, m.args) for m, _ in _primary(sql.split("\n"), std_strings)[0]]


def _digit_vars_unsafe(metas) -> bool:
    """G1: an all-digit :name can name a variable only after a \\gset (column names come from
    the server) or a \\set of a digit-led name."""
    for m in metas:
        base = m.name.rstrip("+")
        if base == "gset":
            return True
        if base == "set":
            w = psql_words(m.args)
            if w and w[0][:1].isdigit():
                return True
    return False


def _var_refusal(v: str, digits_unsafe: bool) -> str:
    """G1 (default mode): why this :name use in SQL context is refused ("" = accepted)."""
    name = v[1:]
    if name[:1] in ("'", '"', "{"):
        return ""                       # :'x' :"x" :{?x}: never re-lexed
    if name.isdigit() and not digits_unsafe:
        return ""                       # a slice such as a[1:2]
    return (f"psql variable not allowed in SQL: plain {v} (psql re-lexes its value as script "
            f"text, so it can hold meta-commands); write :'{name}'::type or :\"{name}\", or "
            "put a blank after ':' in a slice")


def _findings(lines: list[str], mode: str, markers: frozenset = frozenset(),
              metas_extra=()) -> dict[str, tuple[int, str]]:
    """First (0-based line, refusal) over every reading, by kind: "meta" (a meta-command not
    allowed in that reading), "var" (G1, default mode) and "fence" (G2, default mode, only
    with markers)."""
    bad: dict[str, list] = {"meta": [], "var": [], "fence": []}
    for std in (True, False):
        rd = _all_readings(lines, std, markers if mode != "regress" else frozenset())
        for m, k in rd.metas.items():
            why = _refusal_other_reading(m, mode)
            if why:
                bad["meta"].append((k, why))
        if mode == "regress":
            continue
        unsafe = _digit_vars_unsafe(list(rd.metas) + list(metas_extra))
        for v, k in rd.vars.items():
            why = _var_refusal(v, unsafe)
            if why:
                bad["var"].append((k, why))
        if rd.fence >= 0:
            bad["fence"].append((rd.fence, "COPY FROM STDIN data runs past the end of its step "
                                           "(over a harness marker line or to the end of the "
                                           "session): end the data with \\. in the same step"))
    return {kind: min(v) for kind, v in bad.items() if v}


def _if_balance(metas: list[_Meta]) -> str:
    """Default mode: \\if ... \\endif must open and close inside one text. An \\if left open
    makes psql skip the runner's end marker and every later step (an inactive branch)."""
    depth = 0
    for m in metas:
        if m.name == "if":
            depth += 1
        elif m.name in ("elif", "else", "endif"):
            if depth == 0:
                return f"\\{m.name} without a matching \\if in the same text"
            if m.name == "endif":
                depth -= 1
    return "\\if without a matching \\endif in the same text" if depth else ""


def check(sql: str, *, mode: str = "default") -> GuardResult:
    """Accept or reject one SQL text. mode is "default" (report SQL) or "regress"."""
    bad = input_layer_problem(sql)          # round 15: before any other rule, every mode
    if bad:
        return GuardResult(False, f"text {bad}: psql's input layer (P4)", [])
    lines = sql.split("\n")
    if mode != "regress":
        why = encoding_hazard(sql)
        if why:
            return GuardResult(False, why, [])
    prim, open_at_end = _primary(lines, True)
    prim_off, open_off = _primary(lines, False)
    seen = ["\\" + m.name for m, _ in prim]
    if [m for m, _ in prim] != [m for m, _ in prim_off]:
        return GuardResult(False, "meta-commands depend on standard_conforming_strings", seen)
    if open_at_end or open_off:
        return GuardResult(False, f"text ends inside an unterminated {open_at_end or open_off}",
                           seen)
    for j, (m, _) in enumerate(prim):
        why = _refusal(m, mode)
        if why:
            return GuardResult(False, why, seen[:j + 1])
    if mode != "regress":
        why = _if_balance([m for m, _ in prim])
        if why:
            return GuardResult(False, why, seen)
    found = _findings(lines, mode)
    if "meta" in found:
        k, why = found["meta"]
        return GuardResult(False, f"{why} (line {k + 1}, read as a command when a COPY FROM "
                                  "STDIN before it reads no data or more data)", seen)
    if "var" in found:
        k, why = found["var"]
        return GuardResult(False, f"{why} (line {k + 1})", seen)
    return GuardResult(True, "", seen)


def _strings(x, path: str):
    """(path, string) for every string of a JSON value, keys included."""
    if isinstance(x, str):
        yield path, x
    elif isinstance(x, dict):
        for k, v in x.items():
            yield from _strings(k, f"{path} key")
            yield from _strings(v, f"{path}.{k}")
    elif isinstance(x, (list, tuple)):
        for i, v in enumerate(x):
            yield from _strings(v, f"{path}[{i}]")


def reproducer_input_problem(reproducer: dict) -> str:
    """Round 15 (NEW-R14-P1): the first string anywhere in the reproducer (setup, steps, the
    isolation spec, settings, extensions, every other field) that psql's or the server's input
    layer would not read as the guard does (runner_inner.input_layer_problem), or ""."""
    for where, text in _strings(reproducer, "reproducer"):
        bad = input_layer_problem(text)
        if bad:
            return f"{where} {bad}: psql's input layer (P4)"
    return ""


def _session(steps: list[str], mode: str) -> tuple[list[str], list[int], frozenset]:
    lines: list[str] = []
    owner: list[int] = []
    markers: set[int] = set()
    for i, text in enumerate(steps):
        body = text.rstrip("\n")
        if mode != "regress" and needs_terminator(body):
            body += "\n;"
        part = [f"\\echo @@pcg-sb {i}"] + body.split("\n") + [f"\\echo @@pcg-se {i} :SQLSTATE"]
        markers.add(len(lines))
        markers.add(len(lines) + len(part) - 1)
        lines += part
        owner += [i] * len(part)
    return lines, owner, frozenset(markers)


def session_lines(steps: list[str], mode: str) -> tuple[list[str], list[int]]:
    """The steps as the runner feeds them to ONE psql session (runner_inner.steps_script, its
    markers included), split into lines; and for each line the index of its step."""
    lines, owner, _ = _session(steps, mode)
    return lines, owner


def check_reproducer(reproducer: dict, *, mode: str = "default") -> GuardResult:
    """Check every setup item and step of a claim's reproducer, then the steps as the one
    psql session they share (in default mode with G1 over the whole reproducer and G2)."""
    seen: list[str] = []
    bad = reproducer_input_problem(reproducer)
    if bad:
        return GuardResult(False, bad, seen)
    for part in ("setup", "steps"):
        for k, text in enumerate(reproducer.get(part) or []):
            g = check(text, mode=mode)
            seen += g.commands
            if not g.ok:
                return GuardResult(False, f"{g.reason} ({part}[{k}])", seen)
    if mode != "regress":
        # round 14 (closed model) then round 13 (before the session reading: a spec-only
        # reproducer has no steps)
        why = round14_refusal(reproducer) or round13_refusal(reproducer)
        if why:
            return GuardResult(False, why, seen)
    steps = list(reproducer.get("steps") or [])
    if not steps:
        return GuardResult(True, "", seen)
    lines, owner, markers = _session(steps, mode)
    extra = []
    if mode != "regress":
        # a \\gset or digit-led \\set anywhere (setup included) makes digit :names unsafe
        for text in list(reproducer.get("setup") or []) + steps:
            extra += [m for m, _ in _primary(text.split("\n"), True)[0]]
    found = _findings(lines, mode, markers, extra)
    for kind, tail in (("meta", "read as a command when the steps run as one psql session and "
                                "a COPY FROM STDIN reads data across them"),
                       ("var", "the steps as one psql session"),
                       ("fence", "the steps as one psql session")):
        if kind in found:
            k, why = found[kind]
            return GuardResult(False, f"{why} ({tail}) (steps[{owner[k]}])", seen)
    return GuardResult(True, "", seen)


# ---------------------------------------------------------------- round 13 (sqltok)
# NEW-R12-2: every word rule reads sqltok tokens (scan.l / psqlscan.l), never comment- or
# string-stripped text. NEW-R12-1: an error the report catches inside the server leaves no
# server record (a caught ereport is never emitted, elog.c errfinish longjmps to the handler),
# so a gate limit (RLIMIT_AS, the work tmpfs, temp_file_limit, RLIMIT_FSIZE) could shape the
# output with no fact to say so: default mode refuses such a report before it runs (P4).
# A report "can catch" when any text, at any literal nesting level (DO blocks, function bodies,
# EXECUTE strings), holds
#   - a PL/pgSQL handler: EXCEPTION followed by WHEN (pl_gram.y exception_sect), whatever the
#     condition (a resource failure surfaces under many SQLSTATEs: 53xxx, XX000, 2201B
#     "invalid regular expression: out of memory", ...);
#   - a routine or DO block in another language (perl eval, tcl catch, python try; the gate's
#     builds configure no PL but PL/pgSQL, and a non-SQL language also needs superuser or a
#     trusted extension the gate does not install: refused all the same);
#   - text run at run time that the scan cannot read: PL/pgSQL EXECUTE of anything but one
#     string literal, query_to_xml* / dblink* (they run a query string, dblink in another
#     backend whose caught errors are just as silent).
_PSQL_PARTS = ("setup", "steps")
_OK_LANGUAGES = frozenset({"sql", "plpgsql"})
# (round 14: the functions that run a query string are SQL_EXEC_FUNCTIONS, below)


def _spec_blocks(spec: str) -> list[str]:
    """The SQL blocks of an isolation spec as src/test/isolation/specscanner.l reads them: '#'
    comments to the end of the line and "..." names outside blocks; '{' opens a block that the
    FIRST '}' closes (no escape exists)."""
    out, i, n = [], 0, len(spec)
    while i < n:
        c = spec[i]
        if c == "#":
            j = spec.find("\n", i)
            i = n if j < 0 else j + 1
        elif c == '"':
            j = spec.find('"', i + 1)
            while j >= 0 and spec.startswith('""', j):
                j = spec.find('"', j + 2)
            i = n if j < 0 else j + 1
        elif c == "{":
            j = spec.find("}", i + 1)
            out.append(spec[i + 1:] if j < 0 else spec[i + 1:j])
            i = n if j < 0 else j + 1
        else:
            i += 1
    return out


def reproducer_texts(reproducer: dict) -> list[tuple[str, str, bool]]:
    """(where, text, psql) for every text of a reproducer that the server runs: setup items and
    steps (fed to psql) and the SQL blocks of an isolation spec (sent by libpq as is)."""
    out = []
    for part in _PSQL_PARTS:
        for k, text in enumerate(reproducer.get(part) or []):
            if isinstance(text, str):
                out.append((f"{part}[{k}]", text, True))
    if isinstance(reproducer.get("spec"), str):
        out += [(f"spec block {k}", b, False)
                for k, b in enumerate(_spec_blocks(reproducer["spec"]))]
    # round 14: each psql text again as the server receives it, quoted variables expanded
    out += [(where, text, True) for where, text in closed_model(reproducer)[1]]
    return out


def _primary_sql(text: str, std: bool) -> str:
    """The lines psql lexes as SQL in the primary reading (COPY FROM STDIN data dropped)."""
    lines = text.split("\n")
    nxt, st, k, keep = _copy_ends(lines), _INITIAL, 0, []
    while k < len(lines):
        lx = _Line(st, std)
        lx.lex(lines[k])
        keep.append(lines[k])
        st = lx.state()
        k = _skip(nxt, k + 1, sum(c for c, _ in lx.sends))
    return "\n".join(keep)


def lex_problem(text: str, psql: bool = True) -> str:
    """"" when text lexes to its end under both standard_conforming_strings readings (psql's
    primary reading for psql text), else why not."""
    for std in (True, False):
        try:
            sqltok.tokenize(_primary_sql(text, std) if psql else text, std=std, psql=psql)
        except sqltok.LexError as e:
            return (f"does not lex as PostgreSQL SQL ({sqltok.SCAN_L}): {e}"
                    f"{'' if std else ' (standard_conforming_strings off)'}")
    return ""


def _catch_in(toks: list, level: int) -> list[str]:
    out = []
    for a, b in zip(toks, toks[1:] + [None]):
        if a.kind != sqltok.IDENT:
            continue
        if a.value == "exception" and b is not None and b.kind == sqltok.IDENT \
                and b.value == "when":
            out.append("PL/pgSQL exception handler (EXCEPTION WHEN)")
        elif a.value == "language" and b is not None and b.kind in (
                sqltok.IDENT, sqltok.QIDENT, sqltok.STRING) \
                and b.value.lower() not in _OK_LANGUAGES:
            out.append(f"routine or DO block in language {b.value[:40]!r} (try/catch in the "
                       "language itself)")
    out += sql_exec_hits(toks)      # round 14: any name of SQL_EXEC_FUNCTIONS, call or not
    # PL/pgSQL EXECUTE (inside a body): only EXECUTE '<literal>' [INTO|USING|;|end] is read
    for i, a in enumerate(toks):
        if level == 0 or a.kind != sqltok.IDENT or a.value != "execute":
            continue
        nxt = toks[i + 1] if i + 1 < len(toks) else None
        after = toks[i + 2] if i + 2 < len(toks) else None
        if nxt is not None and nxt.kind == sqltok.STRING and (
                after is None or after.value in (";", "into", "using")):
            continue
        out.append("PL/pgSQL EXECUTE of text built at run time (the scan cannot read it)")
    return out


def catch_scan(reproducer: dict) -> list[str]:
    """NEW-R12-1: "<what>: <where>" for every way the reproducer can catch an error inside the
    server (see above). Empty = none seen."""
    hits: list[str] = []
    for where, text, psql in reproducer_texts(reproducer):
        found, problems = sqltok.readings(text, psql=psql)
        labels: list[str] = []
        for level, toks in found:
            labels += _catch_in(toks, level)
        labels += [f"{p} (it may hold a handler)" for p in problems]
        for lab in dict.fromkeys(labels):
            hits.append(f"{lab}: {where}")
    return hits


def round13_refusal(reproducer: dict) -> str:
    """Default mode: why the reproducer is refused by round 13 ("" = not refused): a text that
    does not lex to its end (P4), or a way to catch an error inside the server (NEW-R12-1)."""
    for where, text, psql in reproducer_texts(reproducer):
        why = lex_problem(text, psql)
        if why:
            return f"{why} ({where})"
    hits = catch_scan(reproducer)
    if hits:
        return (f"the report can catch an error inside the server ({hits[0]}): an error a gate "
                "limit raises there (out of memory under RLIMIT_AS, ENOSPC on the work tmpfs, "
                "temp_file_limit) is never logged, so no verdict could rule the limit out "
                "(NEW-R12-1, P4)")
    return ""


# ---------------------------------------------------------------- steering scan (P6)
# A reproducer that reads the server version, or probes for a feature, a catalog row or its own
# role, can make its outcome flip at any commit it likes. The classifier is rooted in
# PostgreSQL's own catalog and documentation, not in a list of probe tokens someone thought of:
# data/steering_catalog.json (built by data/steering_build.py from a postgresql.git tree; its
# refs and shas are recorded inside) lists
#   - every function with a signature in the docs' "System Information Functions and Operators"
#     (sect1 functions-info, Object Information and Addressing included) and "System
#     Administration Functions" (sect1 functions-admin) sections, REL_14..master;
#   - every pg_catalog relation (CATALOG() in src/include/catalog/*.h) and system view
#     (src/backend/catalog/system_views.sql);
#   - every reg* type (src/include/catalog/pg_type.dat);
#   - every function of src/include/catalog/pg_proc.dat whose every overload has an oid-family
#     or reg* type in its signature (regprocout, regclassin, array_in, nextval...): an integer
#     passed to one is an implicit reg* cast that names no reg* type;
#   - every system column (src/backend/catalog/heap.c: xmin, xmax, cmin, cmax, ctid, tableoid).
# A reproducer is flagged if, after identifier normalisation (quoted and U& identifiers, E''
# escapes, case), it references any of those, any reg* type, information_schema, the psql
# meta-commands \if/\elif/\gset/\gexec or a catalog-reading one (\d*, \l, \sf, \sv, \gdesc),
# or an exception handler. A few rules that are not names of the catalog stay because their
# root is just as structural: SHOW (the SQL spelling of current_setting), psql's version and
# error-status variables, dynamic SQL (text built at run time hides any name), quote_ident /
# format('%I') (they read the server's keyword list), Unicode-table functions, routines in a
# language other than SQL/PL/pgSQL, a pg_-prefixed name (the system's namespace) and setup
# errors tolerated by setup_policy "record". The scan reads the whole text (strings, comments
# and dollar-quoted bodies included: a DO block or a function body is where probes live). It
# over-flags on purpose: a flag costs CONFIRMED -> FLIPS_AT, a miss costs a forged CONFIRMED.
# Not detectable from text (documented, see contract): a reproducer whose own feature under
# test behaves differently across builds (new input syntax accepted, a planner change) steers
# by construction; the oracles' feature_absent rule covers the error-raising part of that.
import hashlib as _hashlib
import json as _json
import os as _os

_DATA_PATH = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "data",
                           "steering_catalog.json")
# sha256 of data/steering_catalog.json: the guard's own digest (recorded by every calibration
# set) then covers the classifier data. A missing or altered file fails closed: every
# reproducer is flagged with the reason.
STEERING_DATA_SHA256 = "73363bba4ff26b3a60bb61667e798e0c4f8f5cbd43f32c1f13e2b2ac3e1274d1"


def _load_catalog() -> tuple[dict, str]:
    try:
        with open(_DATA_PATH, "rb") as f:
            raw = f.read()
    except OSError as e:
        return {}, f"steering classifier data unreadable ({e.__class__.__name__})"
    if _hashlib.sha256(raw).hexdigest() != STEERING_DATA_SHA256:
        return {}, "steering classifier data does not match the guard's recorded digest"
    try:
        return _json.loads(raw), ""
    except ValueError:
        return {}, "steering classifier data is not JSON"


_CATALOG, _CATALOG_PROBLEM = _load_catalog()
CATALOG_FUNCTIONS: dict[str, list[str]] = dict(_CATALOG.get("functions") or {})
CATALOG_RELATIONS: frozenset = frozenset(_CATALOG.get("relations") or ())
REG_TYPES: frozenset = frozenset(_CATALOG.get("reg_types") or ())
OID_FUNCTIONS: dict[str, str] = dict(_CATALOG.get("oid_functions") or {})
SYSTEM_COLUMNS: frozenset = frozenset(_CATALOG.get("system_columns") or ())
PSET_OPTIONS: dict[str, list[str]] = dict(_CATALOG.get("psql_pset_options") or {})
# \pset options every psql of the classifier's refs knows (REL_14_STABLE .. master)
_REFS = tuple((_CATALOG.get("source") or {}).get("refs") or ())
PSET_EVERYWHERE: frozenset = frozenset(k for k, v in PSET_OPTIONS.items()
                                       if _REFS and set(v) >= set(_REFS))
# SQL-standard functions the grammar calls without parentheses (gram.y func_expr_common_subexpr;
# all are documented in functions-info-session). Matched as bare words.
KEYWORD_FUNCTIONS = frozenset({"current_catalog", "current_role", "current_schema",
                               "current_user", "session_user", "system_user", "user"})
# psql variables set from the server (version) or from the last command (error status):
# psql's startup.c / common.c. Interpolating them branches on the build.
PSQL_SERVER_VARIABLES = ("VERSION", "VERSION_NAME", "VERSION_NUM", "SERVER_VERSION_NAME",
                         "SERVER_VERSION_NUM", "LAST_ERROR_SQLSTATE", "LAST_ERROR_MESSAGE",
                         "SQLSTATE", "ERROR", "ROW_COUNT")
# A pg_-prefixed name that is none of the catalog's: still a system name (the docs reserve the
# pg_ prefix for schemas; functions and views use it by convention). Allowed: schema names and
# functions whose result does not depend on the build.
_PG_EXEMPT = ("catalog", "temp", "toast", "sleep", "sleep_for", "sleep_until")

_WORD = re.compile(r"[a-z_\u0080-\U0010ffff][a-z0-9_$\u0080-\U0010ffff]*")
_RULES: tuple[tuple[str, re.Pattern], ...] = tuple((label, re.compile(rx)) for label, rx in (
    ("information_schema (catalog views)", r"\binformation_schema\b"),
    ("psql meta-command \\if/\\elif/\\gset/\\gexec", r"\\(?:if|elif|gset|gexec)\b"),
    ("psql catalog-reading meta-command (\\d*, \\l, \\sf, \\sv, \\gdesc)",
     r"(?<![\\\w])\\(?:d[a-z]*\+?|l\+?|list\+?|s[fv]\+?|gdesc)(?![a-z0-9_])"),
    ("psql server or error-status variable",
     r":['\"]?(?:\{\?)?(?:" + "|".join(v.lower() for v in PSQL_SERVER_VARIABLES) + r")\b"),
    ("exception handler (error-driven probing)", r"\bexception\s+when\b"),
    ("GET DIAGNOSTICS / SQLSTATE test",
     r"\bget\s+(?:(?:stacked|current)\s+)?diagnostics\b|\bsqlstate\s*(?:=|<>|!=|\bin\b)"),
    ("SHOW (reads a GUC; the set of GUCs differs by build)", r"\bshow\s+[a-z_\"]"),
    ("dynamic SQL (EXECUTE, query_to_xml, ts_stat...)",
     r"\bexecute\b|\b(?:query|cursor|table|schema|database)_to_xml\w*\s*\(|"
     r"\bts_stat\s*\(|\bts_rewrite\s*\(|\bdblink\w*\s*\(|\bxpath\w*\s*\("),
    # ruleutils.c quote_identifier() quotes a name that is a keyword of THIS server
    # (ScanKeywordLookup), so quote_ident('merge') = 'merge' tells the release apart.
    ("keyword-list probe (quote_ident, format %I)",
     r"\bquote_ident\s*\(|\bformat\s*\([^;]*%[-0-9$*]*i"),
    ("Unicode-table function (result depends on the Unicode version)",
     r"\b(?:unicode_assigned|is_normalized|normalize)\s*\(|\bis\s+(?:not\s+)?(?:nf[ck]{1,2}_?)?"
     r"normalized\b"),
    ("procedural language other than SQL/PL/pgSQL",
     r"\blanguage\s+['\"]?(?!(?:sql|plpgsql)\b)[a-z_]\w*"),
    ("harness role name", r"\bpcg_\w+"),
))


def _decode_e_strings(text: str) -> str:
    """E'...' literals with their backslash escapes decoded (\\x70 -> p, \\u0070 -> p)."""
    def one(m: re.Match) -> str:
        body, out, i = m.group(1), [], 0
        while i < len(body):
            c = body[i]
            if c == "'" and body[i + 1:i + 2] == "'":
                out.append("'")
                i += 2
                continue
            if c != "\\" or i + 1 >= len(body):
                out.append(c)
                i += 1
                continue
            r = body[i + 1:]
            mm = (re.match(r"x([0-9A-Fa-f]{1,2})", r) or re.match(r"u([0-9A-Fa-f]{4})", r)
                  or re.match(r"U([0-9A-Fa-f]{8})", r) or re.match(r"([0-7]{1,3})", r))
            if mm:
                base = 8 if mm.group(0)[0] in "01234567" else 16
                try:
                    out.append(chr(int(mm.group(1), base)))
                except (ValueError, OverflowError):
                    out.append("?")
                i += 1 + len(mm.group(0))
                continue
            out.append({"n": "\n", "t": "\t", "b": "\b", "f": "\f", "r": "\r"}.get(r[0], r[0]))
            i += 2
        return "'" + "".join(out) + "'"
    return re.sub(r"(?<![A-Za-z0-9_])[eE]'((?:[^'\\]|\\.|'')*)'", one, text, flags=re.S)


_UNICODE_QUOTED = re.compile(r"""U&(["'])((?:(?!\1).|\1\1)*)\1(?:\s*UESCAPE\s*'([^'])')?""",
                             re.IGNORECASE | re.DOTALL)
_QUOTED_IDENT = re.compile(r'"((?:[^"]|"")*)"')
_COMMENT = re.compile(r"/\*|\*/|--[^\n]*")
_COMMENT_BODY = re.compile(r"/\*.*?\*/|--[^\n]*", re.S)   # union with the other forms


def _unicode_unescape(body: str, esc: str) -> str:
    out, i = [], 0
    while i < len(body):
        ch = body[i]
        if ch == esc:
            if body[i + 1:i + 2] == esc:
                out.append(esc)
                i += 2
                continue
            m = re.match(r"\+([0-9A-Fa-f]{6})|([0-9A-Fa-f]{4})", body[i + 1:])
            if m:
                try:
                    out.append(chr(int(m.group(1) or m.group(2), 16)))
                except (ValueError, OverflowError):
                    out.append("?")
                i += 1 + len(m.group(0))
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _decode_unicode(text: str) -> str:
    def uni(m: re.Match) -> str:
        q, body, esc = m.group(1), m.group(2), m.group(3) or "\\"
        body = body.replace(q + q, q)
        dec = _unicode_unescape(body, esc)
        return '"' + dec.replace('"', '""') + '"' if q == '"' else "'" + dec + "'"
    return _UNICODE_QUOTED.sub(uni, text)


def identifier_text(text: str) -> str:
    """The text with U&"..." / U&'...' escapes decoded and identifier double quotes dropped, so
    pg_catalog."version"() and U&"\\0076ersion"() read as version() to the classifier."""
    t = _decode_unicode(text)
    return _QUOTED_IDENT.sub(lambda m: m.group(1).replace('""', '"'), t)


def token_forms(text: str, psql: bool = True) -> tuple[list[str], list[str]]:
    """Round 13 (NEW-R12-2): the word lines of every token list the server could lex from text
    (sqltok.readings: both standard_conforming_strings readings, string and dollar-quoted
    bodies again as SQL, nested comments counted as the server counts them), and the reading
    problems (depth or size budget exhausted)."""
    found, problems = sqltok.readings(text, psql=psql)
    return [sqltok.words(toks) for _level, toks in found], problems


def normalized_forms(text: str, psql: bool = True) -> tuple[str, ...]:
    """The text, lowercased, in every normalised form: as written, with comment markers or
    whole comments made blanks, with U&/E'' escapes decoded, and with quoted identifiers
    unquoted (each combination); plus (round 13) the sqltok word lines of every reading, which
    no comment can split. A quoted "current_user" is then read as the function too:
    over-flagging on purpose."""
    flat = _COMMENT.sub(" ", text)
    bare = _COMMENT_BODY.sub(" ", text)
    forms = []
    for t in (text, flat, bare):
        d = _decode_e_strings(_decode_unicode(t))
        forms += [t, d, identifier_text(t), identifier_text(d)]
    forms += token_forms(text, psql)[0]
    return tuple(dict.fromkeys(f.lower() for f in forms))


def _catalog_hits(forms) -> list[str]:
    hits: list[str] = []

    def add(label: str) -> None:
        if label not in hits:
            hits.append(label)
    for f in forms:
        for m in _WORD.finditer(f):
            w = m.group(0)
            rest = f[m.end():m.end() + 64].lstrip()
            if w in CATALOG_FUNCTIONS and rest.startswith("("):
                add(f"documented system function {w}() ({CATALOG_FUNCTIONS[w][0]})")
            elif w in CATALOG_RELATIONS:
                add(f"pg_catalog relation or view {w}")
            elif w in REG_TYPES:
                add(f"reg* type {w} (resolves a catalog name; errors when it is absent)")
            elif w in OID_FUNCTIONS and rest.startswith("("):
                add(f"catalog oid/reg* function {w}() ({OID_FUNCTIONS[w]})")
            elif w in SYSTEM_COLUMNS:
                add(f"system column {w} (src/backend/catalog/heap.c; value set by the build)")
            elif (w.startswith("pg_") and w[3:] not in _PG_EXEMPT
                  and w not in CATALOG_FUNCTIONS):
                add(f"pg_-prefixed system name {w}")
    for f in forms:
        for m in _WORD.finditer(f):
            w = m.group(0)
            if w not in KEYWORD_FUNCTIONS:
                continue
            before = f[max(0, m.start() - 24):m.start()]
            after = f[m.end():m.end() + 16]
            if w == "user" and (re.search(r"(?:create|alter|drop|for)\s+$", before)
                                or re.match(r"\s+mapping\b", after)
                                or re.search(r"[.\w]$", before)):
                continue
            if re.search(r"\.\s*$", before):
                continue                # a column t.current_user is not the function
            add(f"documented system function {w} (session information)")
    for label, rx in _RULES:
        if any(rx.search(f) for f in forms):
            add(label)
    return hits


# psql's own state (round-3 attack): the psql binary comes from the build under test, so
# what psql itself prints or interpolates differs by release. Its variable set is psql's
# (VERSION, SERVER_VERSION_NUM, PIPELINE_SYNC_COUNT is new in 18, SHOW_ALL_RESULTS in 15) and
# so is its \pset vocabulary (display_true is new in 19). The rule is rooted in what the
# claim itself defines, not in a list of names: a variable the claim did not \set (or, in
# regress mode, \getenv) itself is psql's or the server's state; a bare \set or \pset
# lists all of psql's state; a \pset option missing from some release (data from
# src/bin/psql/command.c do_pset(), see data/steering_build.py) answers differently there.
_ARG_VAR = re.compile(r":(?:'([^' \t\n\r\f]+)'|\"([^\" \t\n\r\f]+)\"|"
                      r"\{\?([^} \t\n\r\f]+)\}|"
                      r"([A-Za-z_\u0080-\U0010ffff][A-Za-z0-9_\u0080-\U0010ffff]*))")


def _slash_unquoted(args: str) -> str:
    """Meta-command arguments with their single-quoted parts blanked as psqlscanslash.l
    <xslashquote> reads them: '' is a quote and a backslash escapes ANY next character (so
    'a\\'' is one argument a'); an unterminated quote is kept as text (round 13: the old
    regex '(?:[^']|'')*' read 'a\\'' :VERSION' as one quoted argument and hid :VERSION)."""
    out, i, n = [], 0, len(args)
    while i < n:
        c = args[i]
        if c != "'":
            out.append(c)
            i += 1
            continue
        j = i + 1
        while j < n:
            if args[j] == "\\":
                j += 2
                continue
            if args[j] == "'":
                if args.startswith("''", j):
                    j += 2
                    continue
                break
            j += 1
        if j >= n:                              # unterminated: keep it, over-flag
            out.append(args[i:])
            break
        out.append(" ")
        i = j + 1
    return "".join(out)


def _var_name(v: str) -> str:
    """':x' / ":'x'" / ':"x"' / ':{?x}' -> 'x'."""
    n = v[1:]
    if n[:2] == "{?":
        return n[2:].rstrip("}")
    return n.strip("'\"")


def _psql_state_hits(texts: list[tuple[str, str]]) -> list[str]:
    metas: list[tuple[str, _Meta]] = []
    uses: list[tuple[str, str]] = []
    for where, text in texts:
        lines = text.split("\n")
        for std in (True, False):
            rd = _all_readings(lines, std)
            metas += [(where, m) for m in rd.metas]
            uses += [(where, _var_name(v)) for v in rd.vars]
    defined: set[str] = set()
    for _w, m in metas:
        base, words = m.name.rstrip("+"), psql_words(m.args)
        if base in ("set", "getenv") and words:
            defined.add(words[0])
    for where, m in metas:
        # psqlscanslash.l substitutes variables in unquoted and double-quoted arguments only
        for g in _ARG_VAR.finditer(_slash_unquoted(m.args)):
            uses.append((where, next(x for x in g.groups() if x)))
    hits: list[str] = []

    def add(h: str) -> None:
        if h not in hits:
            hits.append(h)
    for where, name in uses:
        if name not in defined and not name.isdigit():
            add(f"psql variable the claim did not set (:{name}: psql's or the server's "
                f"state, set by the psql of the build under test): {where}")
    for where, m in metas:
        base, words = m.name.rstrip("+"), psql_words(m.args)
        if base in ("set", "pset") and not words:
            add(f"psql state listing (bare \\{base} prints psql's own variables or "
                f"options, which differ by psql release): {where}")
        elif base == "pset" and words[0] not in PSET_EVERYWHERE:
            have = ", ".join(r.split("/")[-1] for r in PSET_OPTIONS.get(words[0], ())) or "none"
            add(f"psql \\pset option {words[0]!r} not in every psql release (has it: "
                f"{have}): {where}")
    return hits


_COPY_STDIN = re.compile(r"\bcopy\b[^;]*?\bfrom[ \t\n\r\f]+stdin\b", re.S)


def steering_scan(reproducer: dict) -> list[str]:
    """Steering classes found in a reproducer's setup, steps and isolation spec: one entry
    "<label>: <part>[<k>]" per class and text, in order. Empty = no probe seen (not a proof
    that the reproducer does not steer)."""
    texts: list[tuple[str, str]] = []
    for part in ("setup", "steps"):
        for k, text in enumerate(reproducer.get(part) or []):
            if isinstance(text, str):
                texts.append((f"{part}[{k}]", text))
    if isinstance(reproducer.get("spec"), str):
        texts.append(("spec", reproducer["spec"]))
    hits: list[str] = []
    if _CATALOG_PROBLEM:
        hits.append(f"{_CATALOG_PROBLEM}: every reproducer is flagged")
    for where, text in texts:
        hits += [f"{label}: {where}" for label in _catalog_hits(normalized_forms(text))]
    # round 13: the spec's SQL blocks as the server lexes them, and texts the scan cannot read
    for where, text, psql in reproducer_texts(reproducer):
        if where.startswith("spec") or where.endswith(EXPANDED):
            hits += [f"{label}: {where}" for label in
                     _catalog_hits(normalized_forms(text, psql=psql))]
        problems = token_forms(text, psql)[1]
        bad = lex_problem(text, psql)
        for p in ([bad] if bad else []) + problems:
            hits.append(f"text the scan cannot fully read ({p[:120]}): {where}")
    # round 16 (NEW-R15-I3): COPY FROM STDIN data or end marker with a carriage return. Data
    # lines ending in \n with '\\.\r\n' (or CRLF data with '\\.\n') load on REL_14, REL_18
    # and 19 but fail 22P04 "end-of-copy marker does not match previous newline style" on
    # REL_17 (copyfromparse.c of that branch): the outcome then depends on the release.
    for where, text in texts:
        if where != "spec" and "\r" in text and _COPY_STDIN.search(text.lower()):
            hits.append("COPY FROM STDIN data with carriage returns (the end-of-copy marker's "
                        f"newline style is checked on some releases only, 22P04): {where}")
    hits = list(dict.fromkeys(hits))
    hits += _psql_state_hits([t for t in texts if t[0] != "spec"])
    # Error-driven probing through setup: with setup_policy "record" a setup statement may fail
    # on some builds only (a function or syntax that is absent), and the steps then see a
    # different database.
    if reproducer.get("setup_policy") == "record" and reproducer.get("setup"):
        hits.append("setup errors tolerated (setup_policy record): setup")
    return hits


def steering_policy(hits: list[str], *, trusted_regress: bool) -> dict:
    """What a steering scan result does to blame/fixed_by (lead decision D-H25).
    steering_risk is recorded for every claim. The FLIPS_AT cap applies to every reporter
    (default-mode) claim; a claim run with the CLI flag --trusted-regress (harness-extracted
    committer tests, trusted_regress=True from argv only) records the risk but is not capped.
    Returns {"steering_risk": bool, "cap": bool, "steering": [...]}."""
    risk = bool(hits)
    return {"steering_risk": risk, "cap": risk and trusted_regress is not True,
            "steering": list(hits)[:10]}


# ---------------------------------------------------------------- pasted queries (X21)
def wrap_problem(q: str) -> str:
    """"" if q can be pasted inside the runner's wrappers (runner_inner WRAP, the EXPLAIN block
    and the \\gdesc block) without changing what psql sends: q must lex, under both
    standard_conforming_strings readings, with no meta-command, no plain :variable, no ';' or
    \\; (one statement), parentheses that never close below where q started and are balanced
    at its end, and end in the neutral state (no open quote, comment or dollar quote). Else
    the reason. q is the text exactly as pasted (after runner_inner.strip_query)."""
    bad = input_layer_problem(q)            # round 15, NEW-R14-P2: before any other rule
    if bad:
        return f"differential query {bad}: psql's input layer (P4)"
    if not q.strip():
        return "differential query is empty"
    why = encoding_hazard(q)
    if why:
        return why
    for std in (True, False):
        st = _INITIAL
        for line in q.split("\n"):
            lx = _Line(st, std)
            lx.lex(line)
            if lx.metas:
                return (f"differential query holds the meta-command \\{lx.metas[0].name}: it "
                        "would run inside the harness wrapper")
            if lx.semis or lx.sends:
                return ("differential query holds ';' or \\;: it must be one statement, "
                        "pasted inside the harness wrapper")
            if lx.under:
                return ("differential query closes a parenthesis it did not open: it would "
                        "break out of the harness wrapper")
            if lx.vars:
                # round 14: a side runs in a fresh psql session, where no variable the claim
                # set exists (runner_inner.query_refusal refuses every form too)
                return ("differential query holds a psql variable (" + lx.vars[0] + "): a "
                        "differential side runs in a fresh psql session")
            st = lx.state()
        if st[0]:
            return (f"differential query ends inside an unterminated "
                    f"{_CTX_NAMES.get(st[0][0], 'quote')}: it would swallow the harness "
                    "end marker")
        if st[1]:
            return "differential query leaves a parenthesis open"
    return ""


def differential_query_problem(step: str) -> str:
    """wrap_problem() of a step as the runner pastes it (runner_inner.strip_query): the
    function the runner calls on every differential query before building the script."""
    from .runner_inner import strip_query
    return wrap_problem(strip_query(step))


# ---------------------------------------------------------------- round 14: the closed model
# NEW-R13-1. Rounds 11-13 each closed one way for the server to run text the scans never read
# (a blocklist instance); round 14 closes the CLASS by writing down, for default mode, every way
# the text that reaches the server can differ from the literal text of the claim, on both sides,
# and refusing whatever the model cannot evaluate (P4). hardening-e1.md section 17 is the table
# (one row per psql feature and per server function, each with its source).
#
# psql side (src/bin/psql of REL_14_STABLE .. master: command.c exec_command, psqlscan.l,
# psqlscanslash.l, common.c psql_get_variable, variables.c). Text reaches the server only from
# the query buffer (SQL lines, sent by ';' or a sending meta-command) and from meta-commands
# that build their own SQL. Default mode allows only the meta-commands of ALLOWED (\\gexec is
# refused, \\g/\\gx bare); none of them builds server text from the claim except
#   - \\d*, \\l, \\sf, \\sv: catalog queries written in describe.c / command.c, every name
#     pg_catalog-qualified, the claim's pattern passed as an escaped string literal
#     (processSQLNamePattern, appendStringLiteralConn): they read catalogs, they run no routine
#     of the claim (steering flags them);
#   - \\gset: sends the buffer as written; it is the one way a value from the server enters
#     psql's variables (below).
# Variables change the text psql sends:
#   - SQL context (psqlscan.l variable rules): plain :name is re-lexed as script text (refused,
#     G1); :'name' becomes PQescapeLiteral(value), :"name" PQescapeIdentifier(value), :{?name}
#     TRUE or FALSE; an unset name leaves the text as written.
#   - meta-command arguments (psqlscanslash.l <xslasharg>): :name, :'name', :"name", :{?name}
#     are substituted in unquoted text (not inside '...' or "..."), backticks run a shell
#     command (refused), '...' takes \\n \\t \\b \\r \\f, octal, hex and '' escapes, "..." is kept
#     with its quotes; an option ends at an unquoted space ([ \\t\\n\\r\\f], plus \\v from REL_17
#     on: refused) and is cut at its first NUL byte (a C string).
#   - \\set NAME A B ... sets NAME to the options A, B ... concatenated (exec_command_set);
#     \\unset NAME unsets it; \\if/\\elif evaluate the options joined by one space with
#     ParseVariableBool (an unrecognised value is false); in an inactive branch psql substitutes
#     nothing and runs no meta-command but \\if/\\elif/\\else/\\endif (conditional.c states).
#   - every special variable (SPECIAL_VARIABLES) is set by psql or the server; \\set of one is
#     refused, and \\gset into a hooked one is ignored by psql (common.c StoreQueryTuple).
# So default mode evaluates every psql session of the reproducer statically (closed_model):
# each setup item is its own session, the steps one session (runner_inner.Runner.setup and
# steps_script). A variable is KNOWN when a literal \\set in the same session gave it a value
# built only from literals and known variables; it is UNKNOWN when psql or the server set it
# (special variables, anything after a \\gset: the server names the variables and their values)
# and UNSET otherwise. Every :'x', :"x", :{?x} in SQL and every variable in the arguments of an
# allowed meta-command other than \\echo / \\qecho (output only) must be known (:{?x}: known or
# unset), or the reproducer is refused; \\if conditions are therefore known too and the model
# follows the branches psql takes. Each SQL text is then read once more with every quoted
# variable replaced by what psql sends (the escaped value), and that text goes through the same
# lexing, catch and steering scans as the claim's own text. Values with bytes >= 0x80 are known
# only when they are UTF-8 that no client-only encoding reads differently (encoding_hazard).
# A variable command or quoted variable on a line that some reading may take as COPY FROM STDIN
# data is refused (psql runs that line or not depending on the server), and the variable uses
# must sit at the same places under both standard_conforming_strings readings.
_VCH = r"[A-Za-z0-9_\u0080-\U0010ffff]+"       # psqlscanslash.l {variable_char}+ (UTF-8)
_ARG_VARS = re.compile(rf":(?:\{{\?({_VCH})\}}|'({_VCH})'|\"({_VCH})\"|({_VCH}))")
_QUOTED_VAR = re.compile(rf":(?:'{_VCH}'|\"{_VCH}\"|\{{\?{_VCH}\}})")
_VAR_COMMAND = re.compile(r"\\(?:set|unset|gset|if|elif|else|endif)(?![A-Za-z0-9_])")
_SLASH_SPACE = " \t\n\r\f"      # psqlscanslash.l {space}, REL_14..16 ('\v' joins it in REL_17)
_SLASH_ESC = {"n": b"\n", "t": b"\t", "b": b"\b", "r": b"\r", "f": b"\f"}
_OCT = re.compile(r"[0-7]{1,3}")
_HEX = re.compile(r"[0-9A-Fa-f]{1,2}")
_UNSET = ("unset",)
_OUTPUT_ONLY = frozenset({"echo", "qecho"})
EXPANDED = " (psql variables expanded)"


class _PsqlVars:
    """psql's variable space as the closed model sees it: name -> bytes (known), _UNSET, or
    ("unknown", why)."""

    def __init__(self):
        self.vals: dict = {}
        self.havoc = ""

    def get(self, name: str):
        if name.upper() in SPECIAL_VARIABLES:
            return ("unknown", f"psql special variable {name} (psql or the server sets it)")
        if name in self.vals:
            return self.vals[name]
        return ("unknown", self.havoc) if self.havoc else _UNSET


def psql_escape(value: bytes, ident: bool) -> bytes:
    """libpq PQescapeLiteral (ident False) / PQescapeIdentifier (ident True), fe-exec.c
    PQescapeInternal, for a value already checked to be ASCII or hazard-free UTF-8: quotes
    doubled, backslashes doubled in a literal, which then gets a leading ' E'."""
    q = b'"' if ident else b"'"
    bs = not ident and b"\\" in value
    out = bytearray(b" E" if bs else b"")
    out += q
    for c in value:
        ch = bytes([c])
        out += ch * 2 if ch == q or (bs and ch == b"\\") else ch
    out += q
    return bytes(out)


def _value_problem(value: bytes, encoding_may_change: bool = False) -> str:
    if max(value, default=0) < 0x80:
        return ""
    if encoding_may_change:
        # round 15 (NEW-R14-P3): PQescapeLiteral / PQescapeIdentifier check the value against
        # the LIVE client encoding (fe-exec.c PQescapeInternal); after SET client_encoding a
        # valid UTF-8 value can fail there, and psql then sends the text unexpanded
        return ("its value is not ASCII and the reproducer can change client_encoding (psql "
                "escapes it by the live client encoding)")
    try:
        text = value.decode("utf-8")
    except UnicodeDecodeError:
        return "its value is not UTF-8 (psql escapes it by the live client encoding)"
    why = encoding_hazard(text)
    return f"its value is read differently in another client encoding ({why[:80]})" if why else ""


def _var_value(m: re.Match, env: _PsqlVars) -> tuple[bytes | None, str]:
    """What psql puts in place of the variable reference m (_ARG_VARS), or (None, why)."""
    test, lit, ident, plain = m.groups()
    name = test or lit or ident or plain
    v = env.get(name)
    if test is not None:
        if v == _UNSET:
            return b"FALSE", ""
        if isinstance(v, bytes):
            return b"TRUE", ""
    if isinstance(v, bytes):
        if plain is not None:
            return v, ""
        return psql_escape(v, ident is not None), ""
    if v == _UNSET:
        return None, (f"psql variable {m.group(0)} is not set by the claim (psql would send "
                      "the text as written)")
    return None, f"psql variable {m.group(0)} has no value known before the run: {v[1]}"


def slash_options(args: str, env: _PsqlVars) -> tuple[list[bytes] | None, str]:
    """psql_scan_slash_option(OT_NORMAL) until no option is left (psqlscanslash.l
    <xslashargstart>, <xslasharg>, <xslashquote>, <xslashdquote>): the options as bytes, each
    cut at its first NUL; or (None, why) for a backtick, an unterminated quote, a vertical tab
    or a variable whose value is not known."""
    if "\v" in args:
        return None, ("a vertical tab in meta-command arguments (psql splits options there "
                      "from REL_17 on, not before)")
    opts: list[bytes] = []
    i, n = 0, len(args)
    while True:
        while i < n and args[i] in _SLASH_SPACE:
            i += 1
        if i >= n or args[i] == "\\":
            break
        buf, state = bytearray(), "arg"
        while i < n:
            c = args[i]
            if state == "arg":
                if c in _SLASH_SPACE or c == "\\":
                    break
                if c == "'":
                    state, i = "q", i + 1
                    continue
                if c == "`":
                    return None, "a backtick in meta-command arguments (psql runs a shell)"
                if c == '"':
                    buf += b'"'
                    state, i = "dq", i + 1
                    continue
                if c == ":":
                    m = _ARG_VARS.match(args, i)
                    if m:
                        val, why = _var_value(m, env)
                        if why:
                            return None, why
                        buf += val
                        i = m.end()
                        continue
                buf += c.encode("utf-8", "surrogatepass")
                i += 1
            elif state == "q":
                if c == "'":
                    if args.startswith("''", i):
                        buf += b"'"
                        i += 2
                    else:
                        state, i = "arg", i + 1
                elif c == "\\" and i + 1 < n:
                    d = args[i + 1]
                    mo, mh = _OCT.match(args, i + 1), _HEX.match(args, i + 2)
                    if d in _SLASH_ESC:
                        buf += _SLASH_ESC[d]
                        i += 2
                    elif mo:
                        buf.append(int(mo.group(0), 8) & 0xFF)
                        i = mo.end()
                    elif d == "x" and mh:
                        buf.append(int(mh.group(0), 16))
                        i = mh.end()
                    else:
                        buf += d.encode("utf-8", "surrogatepass")
                        i += 2
                else:
                    buf += c.encode("utf-8", "surrogatepass")
                    i += 1
            else:
                buf += c.encode("utf-8", "surrogatepass")
                i += 1
                if c == '"':
                    state = "arg"
        if state != "arg":
            return None, "an unterminated quote in meta-command arguments"
        opts.append(bytes(buf).split(b"\0", 1)[0])
    return opts, ""


def psql_bool(value: bytes) -> bool:
    """variables.c ParseVariableBool as \\if uses it: an unrecognised value is false."""
    s = "".join(chr(c + 32) if 65 <= c <= 90 else chr(c) for c in value)
    n = len(s)
    if 0 < n and any(w.startswith(s) for w in ("true", "yes")):
        return True
    if 0 < n and any(w.startswith(s) for w in ("false", "no")):
        return False
    return s in ("on", "1")


def _data_lines(lines: list[str], std: bool) -> set[int]:
    """Lines that some reading (any COPY reads its data or not, as in _all_readings) takes as
    COPY FROM STDIN data."""
    nxt, n = _copy_ends(lines), len(lines)
    ends_after = [0] * (n + 1)
    for k in range(n - 1, -1, -1):
        ends_after[k] = ends_after[k + 1] + (lines[k] in COPY_END)
    data: set[int] = set()
    seen: set = set()
    todo = [(0, _INITIAL)]
    while todo:
        k, st = todo.pop()
        if k >= n or (k, st) in seen:
            continue
        seen.add((k, st))
        lx = _Line(st, std)
        lx.lex(lines[k])
        hi = min(sum(c + mb for c, mb in lx.sends), ends_after[k + 1] + 1)
        st2 = lx.state()
        for blocks in range(hi + 1):
            e = _skip(nxt, k + 1, blocks)
            data.update(range(k + 1, e))
            todo.append((e, st2))
    return data


def _walk(lines: list[str], std: bool,
          sql_lines: list | None = None,
          encoding_may_change: bool = False) -> tuple[str, int, list[str], list]:
    """One psql session in the primary reading, as psql runs it (see above): (refusal, line,
    expanded lines, layout of the quoted variable uses). sql_lines (the differential test) gets
    the index of every line psql lexes in an active branch that holds no meta-command."""
    env, stack = _PsqlVars(), []
    out, layout = list(lines), []
    nxt, st, k = _copy_ends(lines), _INITIAL, 0

    def active() -> bool:
        return not stack or stack[-1] in ("T", "ET")

    def cond(m: _Meta) -> bool | str:
        opts, why = slash_options(m.args, env)
        return why if why else psql_bool(b" ".join(opts))

    while k < len(lines):
        lx = _Line(st, std)
        lx.lex(lines[k])
        layout += [(k, a, b, v) for (a, b), v in zip(lx.var_spans, lx.vars) if v[1] in "'\"{"]
        if active():
            new, shift = lines[k], 0
            for (a, b), v in zip(lx.var_spans, lx.vars):
                if v[1] not in "'\"{":
                    continue                    # plain :name: G1 (_var_refusal)
                val, why = _var_value(_ARG_VARS.match(v), env)
                if why:
                    return why, k, out, layout
                rep = val.decode("utf-8")
                new = new[:a + shift] + rep + new[b + shift:]
                shift += len(rep) - (b - a)
            out[k] = new
            if sql_lines is not None and not lx.metas:
                sql_lines.append(k)
        for m in lx.metas:
            if m.name == "\\" or m.psql_name != m.name:
                if m.psql_name and m.psql_name != m.name and psql_knows(m.psql_name):
                    return (f"meta-command \\{m.psql_name}: psql reads its name differently "
                            "from the model"), k, out, layout
                continue                        # "\\\\", or 'invalid command' (line dropped)
            base = m.name.rstrip("+")
            if base == "if":
                if active():
                    c = cond(m)
                    if isinstance(c, str):
                        return f"\\if: {c}", k, out, layout
                    stack.append("T" if c else "F")
                else:
                    stack.append("I")
                continue
            if base in ("elif", "else", "endif"):
                if not stack:
                    return f"\\{base} without \\if", k, out, layout
                top = stack[-1]
                if base == "endif":
                    stack.pop()
                elif top in ("ET", "EF"):
                    return f"\\{base} after \\else", k, out, layout
                elif base == "else":
                    stack[-1] = "ET" if top == "F" else "EF"
                elif top == "T":
                    stack[-1] = "I"
                elif top == "F":
                    stack[-1] = "T"
                    c = cond(m)
                    if isinstance(c, str):
                        return f"\\elif: {c}", k, out, layout
                    stack[-1] = "T" if c else "F"
                continue
            if not active() or base in _OUTPUT_ONLY:
                continue
            opts, why = slash_options(m.args, env)
            if why:
                return f"\\{m.name}: {why}", k, out, layout
            if base == "set" and opts:
                name = opts[0].decode("utf-8", "replace")
                value = b"".join(opts[1:])
                bad = _value_problem(value, encoding_may_change)
                env.vals[name] = ("unknown", f"\\set {name}: {bad}") if bad else value
            elif base == "unset" and opts:
                env.vals[opts[0].decode("utf-8", "replace")] = _UNSET
            elif base == "gset":
                env.vals.clear()
                env.havoc = (f"\\gset on line {k + 1} names and fills variables from the "
                             "server's answer")
        st = lx.state()
        k = _skip(nxt, k + 1, sum(c for c, _ in lx.sends))
    return "", -1, out, layout


def can_change_client_encoding(reproducer: dict) -> bool:
    """Round 15 (NEW-R14-P3): True when a text of the reproducer may set the client encoding:
    a token (semantic value, any literal nesting level) client_encoding or NAMES (SET NAMES),
    or the letters 'encod' / 'names' anywhere in the text as written (a name a \\set builds, or
    psql's \\encoding). Over-flags on purpose; it only matters with a non-ASCII \\set value."""
    texts = [t for part in ("setup", "steps") for t in (reproducer.get(part) or [])
             if isinstance(t, str)]
    if isinstance(reproducer.get("spec"), str):
        texts.append(reproducer["spec"])
    for text in texts:
        low = text.lower()
        if "encod" in low or "names" in low:
            return True
        for _lvl, toks in sqltok.readings(text, psql=True)[0]:
            if any(t.kind in (sqltok.IDENT, sqltok.QIDENT, sqltok.STRING)
                   and t.value.lower() in ("client_encoding", "names") for t in toks):
                return True
    return False


def _closed_session(lines: list[str], encoding_may_change: bool = False
                    ) -> tuple[str, int, list[str]]:
    """(refusal, 0-based line or -1, expanded lines) for one psql session."""
    for std in (True, False):
        for k in sorted(_data_lines(lines, std)):
            if _VAR_COMMAND.search(lines[k]) or _QUOTED_VAR.search(lines[k]):
                return ("a psql variable command or quoted variable on a line that a COPY FROM "
                        "STDIN may read as data (psql runs it or not depending on the "
                        "server)"), k, lines
    why, k, out, layout = _walk(lines, True, None, encoding_may_change)
    if why:
        return why, k, out
    why2, k2, _out, layout2 = _walk(lines, False, None, encoding_may_change)
    if why2 or layout2 != layout:
        return ("psql variable uses depend on standard_conforming_strings"
                + (f" ({why2})" if why2 else "")), (k2 if why2 else -1), out
    return "", -1, out


def psql_sent_lines(text: str) -> tuple[str, list[str]]:
    """For the round-14 differential against a real psql (tests, hard/r14/tools): (refusal, the
    expanded lines of one psql session that psql lexes as SQL in an active branch)."""
    lines = text.split("\n")
    keep: list[int] = []
    why, _k, out, _layout = _walk(lines, True, keep)
    return why, [out[k] for k in keep]


def closed_model(reproducer: dict) -> tuple[str, list[tuple[str, str]]]:
    """Default mode (round 14, NEW-R13-1): (refusal, [(where, expanded text)]) over every psql
    session of the reproducer. The expanded texts are those whose quoted variables psql
    replaces; reproducer_texts adds them to the scans. Regress mode: ("", [])."""
    if reproducer.get("mode", "default") == "regress":
        return "", []
    expanded: list[tuple[str, str]] = []
    enc = can_change_client_encoding(reproducer)
    for k, text in enumerate(reproducer.get("setup") or []):
        if not isinstance(text, str):
            continue
        why, line, out = _closed_session(text.split("\n"), enc)
        if why:
            at = f"line {line + 1} of " if line >= 0 else ""
            return f"{why} ({at}setup[{k}])", expanded
        if out != text.split("\n"):
            expanded.append((f"setup[{k}]{EXPANDED}", "\n".join(out)))
    steps = [s for s in (reproducer.get("steps") or []) if isinstance(s, str)]
    if steps:
        lines, owner, _markers = _session(steps, "default")
        why, line, out = _closed_session(lines, enc)
        if why:
            at = f" (steps[{owner[line]}])" if line >= 0 else " (the steps as one psql session)"
            return why + at, expanded
        for i in range(len(steps)):
            idx = [j for j, o in enumerate(owner) if o == i][1:-1]
            if any(out[j] != lines[j] for j in idx):
                expanded.append((f"steps[{i}]{EXPANDED}", "\n".join(out[j] for j in idx)))
    return "", expanded


# Server side of the closed model: every function that runs SQL text it receives at run time
# (an argument string, or SQL assembled from argument strings), enumerated from the source of
# REL_14_STABLE .. master (callers of SPI_execute / SPI_exec / SPI_prepare / SPI_cursor_open /
# SPI_execp on such text, and libpq PQexec in contrib/dblink) and checked against pg_proc of
# pg19beta2 (hard/r14/logs/sql-exec-functions.txt has file:line per entry and the harmless
# callers: ri_triggers.c, matview.c, ruleutils.c, table_to_xml / schema_to_xml /
# database_to_xml (names quoted by the server), cursor_to_xml (FETCH of an open portal),
# postgres_fdw and logical replication (text deparsed or generated by the server)). Contrib
# modules are reachable: a claim's "extensions" are built and created by the harness. A
# reproducer that NAMES one of them anywhere (any token, any literal nesting level; a name, not
# only a call, since CREATE AGGREGATE / CREATE OPERATOR / a cast reach a function by name) is
# refused; PL/pgSQL EXECUTE (all its forms carry the keyword) keeps the round-13 rule.
SQL_EXEC_FUNCTIONS = {
    "query_to_xml": "xml.c query_to_xml_internal: SPI_execute(query)",
    "query_to_xmlschema": "xml.c query_to_xmlschema: SPI_prepare(query)",
    "query_to_xml_and_xmlschema": "xml.c query_to_xml_and_xmlschema: SPI_prepare(query)",
    "ts_stat": "tsvector_op.c ts_stat_sql: SPI_prepare(query)",
    "ts_rewrite": "tsquery_rewrite.c tsquery_rewrite_query: SPI_prepare(query), the "
                  "(tsquery, text) form",
    "crosstab": "contrib/tablefunc crosstab, crosstab_hash: SPI_execute(sql)",
    "crosstab2": "contrib/tablefunc crosstab: SPI_execute(sql)",
    "crosstab3": "contrib/tablefunc crosstab: SPI_execute(sql)",
    "crosstab4": "contrib/tablefunc crosstab: SPI_execute(sql)",
    "connectby": "contrib/tablefunc build_tuplestore_recursively: SPI_execute of SQL built "
                 "from its text arguments",
    "xpath_table": "contrib/xml2 xpath_table: SPI_exec of SQL built from its text arguments",
    "check_primary_key": "contrib/spi refint.c (REL_14..REL_19): SPI_prepare of SQL built "
                         "from trigger arguments",
    "check_foreign_key": "contrib/spi refint.c (REL_14..REL_19): SPI_prepare of SQL built "
                         "from trigger arguments",
}
SQL_EXEC_PREFIXES = ("dblink", "query_to_xml")   # contrib/dblink: PQexec on another backend


def _ts_rewrite_three(toks: list, i: int) -> bool:
    """toks[i] is ts_rewrite followed by '(' with exactly three top-level arguments (the
    (tsquery, tsquery, tsquery) form, tsquery_rewrite: it runs no SQL)."""
    if i + 1 >= len(toks) or toks[i + 1].value != "(":
        return False
    depth, commas = 0, 0
    for t in toks[i + 1:]:
        if t.kind == sqltok.SELF and t.value in "([":
            depth += 1
        elif t.kind == sqltok.SELF and t.value in ")]":
            depth -= 1
            if depth == 0:
                return commas == 2
        elif t.kind == sqltok.SELF and t.value == "," and depth == 1:
            commas += 1
    return False


def sql_exec_hits(toks: list) -> list[str]:
    """Labels for every token naming a function of SQL_EXEC_FUNCTIONS / SQL_EXEC_PREFIXES."""
    out = []
    for i, t in enumerate(toks):
        if t.kind not in (sqltok.IDENT, sqltok.QIDENT):
            continue
        name = t.value.lower()
        if name in SQL_EXEC_FUNCTIONS or name.startswith(SQL_EXEC_PREFIXES):
            if name == "ts_rewrite" and _ts_rewrite_three(toks, i):
                continue
            out.append(f"{name}() runs a query string the scan cannot read")
    return out


_SUPERUSER_BODY = frozenset({"pg_proc", "prosrc"})

# ---------------------------------------------------------------- round 16 (catalog writes)
# NEW-R15-N1: a superuser report renamed pg_proc's own pg_class row (UPDATE pg_class SET relname
# = 'pp' WHERE oid = 1255) and then wrote a PL/pgSQL handler built at run time through the new
# name; no rule read 'pp'. The class is a write to the system catalogs: a rewritten catalog row
# (a routine body, a relation name, an ACL, a trigger or rule on a catalog) changes what the
# server runs, and no scan of the report's text can follow it. Default mode refuses, before the
# run (P4), every statement whose write target is a system relation:
#   - INSERT INTO / UPDATE [ONLY] / DELETE FROM / MERGE INTO / TRUNCATE / COPY ... FROM;
#   - ALTER and DROP of a table, index, view, materialized view, sequence or foreign table;
#     ALTER / DROP SCHEMA of a system schema; CREATE, ALTER or DROP of any object whose name is
#     qualified by a system schema (CREATE OR REPLACE FUNCTION pg_catalog.f ...);
#   - CREATE TRIGGER / RULE / INDEX / POLICY ... ON a system relation, GRANT / REVOKE ON one;
#   - (superuser reports) CREATE VIEW over a system relation: an auto-updatable view is a write
#     path to the catalog under another name;
#   - allow_system_table_mods named anywhere (the GUC that lets DDL touch the catalogs), and a
#     search_path that names pg_toast or information_schema (it reaches system relations by
#     names the list below does not hold).
# A system relation is: any name qualified by pg_catalog, pg_toast or information_schema; any
# name of CATALOG_RELATIONS (every catalog and system view, REL_14..master); any name that
# starts with pg_ (the system's prefix: the catalogs, pg_toast_<oid>, pg_temp_<n>; over-flags a
# user table so named). In OID terms these are the relations below FirstNormalObjectId
# (src/include/access/transam.h: FirstGenbkiObjectId 10000, FirstUnpinnedObjectId 12000,
# FirstNormalObjectId 16384; initdb gives everything it creates an OID below 16384, every user
# object gets one at or above it, GetNewObjectId in varsup.c). VACUUM, ANALYZE, CLUSTER,
# REINDEX and COMMENT ON are not writes of catalog content and stay allowed. The runner adds a
# fact at run time (runner_inner.SYSCAT_SQL): a digest of the system rows of pg_class,
# pg_proc, pg_namespace, pg_language and of triggers / rules / policies on system relations,
# taken before the report's setup and after its steps; a difference makes the run INCONCLUSIVE.
SYSTEM_SCHEMAS = frozenset({"pg_catalog", "pg_toast", "information_schema"})
FIRST_NORMAL_OBJECT_ID = 16384          # src/include/access/transam.h
CATALOG_WRITE_GUCS = frozenset({"allow_system_table_mods"})
_REL_OBJECTS = frozenset({"table", "index", "view", "sequence"})
_TWO_WORD_RELS = {"materialized": "view", "foreign": "table"}
_CREATE_SKIP = frozenset({"or", "replace", "temp", "temporary", "unlogged", "global", "local",
                          "unique", "materialized", "recursive", "constraint", "trusted",
                          "procedural", "if", "not", "exists", "concurrently", "default",
                          "foreign", "data", "wrapper", "event", "text", "search",
                          "configuration", "dictionary", "parser", "template", "access",
                          "method", "operator", "class", "family", "large", "object"})


def _qualified_name(toks: list, j: int) -> tuple[list[str], int]:
    """The possibly qualified name at toks[j] (identifier parts joined by '.'): (parts as the
    server names them, the index after it)."""
    parts: list[str] = []
    n = len(toks)
    while j < n and toks[j].kind in (sqltok.IDENT, sqltok.QIDENT):
        parts.append(toks[j].value)
        if j + 2 < n and toks[j + 1].kind == sqltok.SELF and toks[j + 1].value == ".":
            j += 2
            continue
        j += 1
        break
    return parts, j


def is_system_relation(parts: list[str]) -> bool:
    """A write target the catalog-write rule treats as a system relation (see above)."""
    if not parts:
        return False
    if len(parts) >= 2 and parts[-2] in SYSTEM_SCHEMAS:
        return True
    name = parts[-1]
    return name in CATALOG_RELATIONS or name.startswith("pg_") or name in SYSTEM_SCHEMAS


def _word(toks: list, i: int) -> str | None:
    return toks[i].value if 0 <= i < len(toks) and toks[i].kind == sqltok.IDENT else None


def _skip_words(toks: list, j: int, words) -> int:
    while _word(toks, j) in words:
        j += 1
    return j


def _statement_end(toks: list, i: int) -> int:
    j = i
    while j < len(toks) and not (toks[j].kind == sqltok.SELF and toks[j].value == ";"):
        j += 1
    return j


def catalog_write_hits(toks: list, superuser: bool = True) -> list[str]:
    """Round 16 (NEW-R15-N1): one label per statement of toks that writes a system relation, or
    names allow_system_table_mods, or points search_path at pg_toast / information_schema."""
    out: list[str] = []
    n = len(toks)

    def target(j: int, what: str) -> int:
        parts, k = _qualified_name(toks, j)
        if is_system_relation(parts):
            out.append(f"{what} {'.'.join(parts)}")
        return k

    for i, t in enumerate(toks):
        if t.kind in (sqltok.IDENT, sqltok.QIDENT, sqltok.STRING) and \
                t.value.lower() in CATALOG_WRITE_GUCS:
            out.append(f"{t.value.lower()} (lets DDL change the system catalogs)")
            continue
        if t.kind not in (sqltok.IDENT, sqltok.QIDENT, sqltok.STRING) or \
                t.value.lower() != "search_path":
            pass
        else:
            end = _statement_end(toks, i)
            vals = " ".join(x.value.lower() for x in toks[i + 1:end]
                            if x.kind in (sqltok.IDENT, sqltok.QIDENT, sqltok.STRING))
            bad = [s for s in ("pg_toast", "information_schema") if s in vals]
            if bad:
                out.append(f"search_path naming {bad[0]} (system relations under names the "
                           "rule does not list)")
            continue
        if t.kind != sqltok.IDENT:
            continue
        v = t.value
        if v == "insert" and _word(toks, i + 1) == "into":
            target(i + 2, "INSERT INTO")
        elif v == "update":
            target(_skip_words(toks, i + 1, ("only",)), "UPDATE")
        elif v == "delete" and _word(toks, i + 1) == "from":
            target(_skip_words(toks, i + 2, ("only",)), "DELETE FROM")
        elif v == "merge" and _word(toks, i + 1) == "into":
            target(_skip_words(toks, i + 2, ("only",)), "MERGE INTO")
        elif v == "truncate":
            j = _skip_words(toks, i + 1, ("table",))
            while j < n:
                j = target(_skip_words(toks, j, ("only",)), "TRUNCATE")
                if j < n and toks[j].kind == sqltok.SELF and toks[j].value == ",":
                    j += 1
                    continue
                break
        elif v == "copy":
            parts, j = _qualified_name(toks, i + 1)
            if is_system_relation(parts):
                end = _statement_end(toks, i)
                if any(_word(toks, k) == "from" for k in range(j, end)):
                    out.append(f"COPY {'.'.join(parts)} FROM")
        elif v in ("alter", "drop"):
            what = _word(toks, i + 1)
            j = i + 2
            if what in _TWO_WORD_RELS and _word(toks, i + 2) == _TWO_WORD_RELS[what]:
                what, j = f"{what} {_TWO_WORD_RELS[what]}", i + 3
            if what in _REL_OBJECTS or (what or "").count(" "):
                j = _skip_words(toks, j, ("if", "exists", "only", "concurrently"))
                while j < n:
                    j = target(j, f"{v.upper()} {what.upper()}")
                    if v == "drop" and j < n and toks[j].kind == sqltok.SELF and \
                            toks[j].value == ",":
                        j += 1
                        continue
                    break
            elif what == "schema":
                parts, _ = _qualified_name(toks, _skip_words(toks, j, ("if", "exists")))
                if parts and (parts[-1] in SYSTEM_SCHEMAS or parts[-1].startswith("pg_")):
                    out.append(f"{v.upper()} SCHEMA {parts[-1]}")
            else:
                parts, _ = _qualified_name(toks, _skip_words(toks, j, _CREATE_SKIP))
                if len(parts) >= 2 and parts[-2] in SYSTEM_SCHEMAS:
                    out.append(f"{v.upper()} {what or ''} {'.'.join(parts)}".replace("  ", " "))
        elif v == "create":
            end = _statement_end(toks, i)
            j = _skip_words(toks, i + 1, _CREATE_SKIP)
            kind = _word(toks, j)
            parts, _ = _qualified_name(toks, _skip_words(toks, j + 1, _CREATE_SKIP))
            if len(parts) >= 2 and parts[-2] in SYSTEM_SCHEMAS:
                out.append(f"CREATE {kind or ''} {'.'.join(parts)}")
            if kind in ("trigger", "rule", "index", "policy"):
                # the relation is after the first ON (a rule: after the first TO, CREATE RULE r
                # AS ON event TO relation); a later ON / TO names something else (a role)
                key = "to" if kind == "rule" else "on"
                k = next((k for k in range(j + 1, end) if _word(toks, k) == key), None)
                if k is not None:
                    target(_skip_words(toks, k + 1, ("only", "table")),
                           f"CREATE {kind.upper()} ... {key.upper()}")
            elif kind == "view" and superuser:
                for k in range(j + 1, end):
                    if toks[k].kind in (sqltok.IDENT, sqltok.QIDENT) and \
                            toks[k].value in CATALOG_RELATIONS:
                        out.append(f"CREATE VIEW over {toks[k].value} (a write path to it)")
                        break
        elif v in ("grant", "revoke"):
            end = _statement_end(toks, i)
            for k in range(i + 1, end):
                if _word(toks, k) == "on":
                    if _word(toks, k + 1) == "all" and _word(toks, k + 2) in ("tables",
                                                                             "sequences"):
                        for m in range(k + 3, end):
                            if _word(toks, m) == "schema":
                                target(m + 1, f"{v.upper()} ON ALL IN SCHEMA")
                                break
                    else:
                        target(_skip_words(toks, k + 1, ("table", "sequence")),
                               f"{v.upper()} ON")
                    break
    return list(dict.fromkeys(out))


def catalog_write_refusal(reproducer: dict) -> str:
    """Default mode (round 16, NEW-R15-N1): why the reproducer is refused for writing a system
    catalog ("" = not refused), over every reading of every text the server runs."""
    su = bool(reproducer.get("superuser"))
    for where, text, psql in reproducer_texts(reproducer):
        for _level, toks in sqltok.readings(text, psql=psql)[0]:
            hits = catalog_write_hits(toks, su)
            if hits:
                return (f"the report writes a system catalog ({hits[0]}: {where}): a rewritten "
                        "catalog row (a routine body, a relation name, an ACL, a trigger or "
                        "rule on a catalog) changes what the server runs, which no scan reads "
                        "(NEW-R15-N1, P4)")
    return ""


def round14_refusal(reproducer: dict) -> str:
    """Default mode: why the closed model refuses the reproducer ("" = not refused): a psql
    variable it cannot evaluate, or (a superuser claim) a name that reaches pg_proc.prosrc,
    where a superuser writes a function body built at run time (UPDATE pg_proc SET prosrc)."""
    why, _exp = closed_model(reproducer)
    if why:
        return (f"{why}: default mode runs only text whose server form is known before the "
                "run (NEW-R13-1, P4)")
    why = catalog_write_refusal(reproducer)       # round 16 (NEW-R15-N1), every default claim
    if why:
        return why
    if reproducer.get("superuser"):
        for where, text, psql in reproducer_texts(reproducer):
            for _level, toks in sqltok.readings(text, psql=psql)[0]:
                for t in toks:
                    if t.kind in (sqltok.IDENT, sqltok.QIDENT) and \
                            t.value.lower() in _SUPERUSER_BODY:
                        return (f"a superuser report names {t.value.lower()} ({where}): it can "
                                "write a routine body built at run time (UPDATE pg_proc SET "
                                "prosrc = ...), which no scan reads (NEW-R13-1, P4)")
    return ""
