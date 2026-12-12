#!/usr/bin/env python3
# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""K1 calibration set: claims extracted from PostgreSQL fix commits (pre-registered sample).

K1 truth: a fix commit F that carries ``Reported-by:`` and a regression test added by the
committer. The claim is the added test; the truth is "fails at F^, passes at F".

Everything here is static: it reads git objects only (diff, message, files at F and F^) and
never runs PostgreSQL. The order is fixed so that no execution outcome can leak into the
selection:

1. ``select``: universe -> static exclusions (with reasons) -> stratified sample of 56 ->
   ``calib/k1/selection.json``; its sha256 is printed before anything else happens.
2. ``cases``: one claim per sampled commit in ``calib/cases/k1/<sha12>.json``, each validated
   against ``claim.schema.json`` by the small validator below.

Usage::

    python3 -I calib/k1_build.py select [--src DIR] [--ref SHA]
    python3 -I calib/k1_build.py cases
    python3 -I calib/k1_build.py all
    python3 -I calib/k1_build.py k1e2 --reason TEXT   calib/k1e2/ (claim layout v2)

Regress-mode claims mirror what pg_regress does with the F version of the test file: the
reproducer is the file itself, split with psql's rules (quotes, dollar quotes, comments,
backslash commands, COPY FROM STDIN data, CREATE FUNCTION ... BEGIN ATOMIC bodies), and the
expected output of each step is the block of ``expected/<test>.out`` that pg_regress would
compare (the echoed input lines plus the output that follows them). pg_regress runs a test
file in one psql session, so every statement from the top of the file up to the last added
one is a step (the runner runs all steps in one session); only the added ones are judged.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from pg_claim_gate import psqlguard  # noqa: E402  (the runner's meta-command guard)
SCHEMA_PATH = os.path.join(ROOT, "claim.schema.json")
SELECTION_PATH = os.path.join(HERE, "k1", "selection.json")
REGISTRATIONS_PATH = os.path.join(HERE, "k1", "registrations.log")
CASES_DIR = os.path.join(HERE, "cases", "k1")

DEFAULT_SRC = os.environ.get("PCG_PG_SRC", os.path.expanduser("~/Proyectos/postgresql"))
# origin/master when the sample was pre-registered (2026-11-05). Pinned so the universe
# does not move when the clone is refreshed; pass --ref to rebuild on another tip.
DEFAULT_REF = "31f89191ff7b22b6c69ae5f3c6ab48c5d8bb0f2b"
SINCE = "2024-11-01T00:00:00+00:00"
UNIVERSE_PATHS = ["src/test/regress/sql", "src/test/isolation/specs",
                  ":(glob)contrib/*/sql/**"]
SAMPLE_SIZE = 56


# ===================================================================== git access
class GitError(RuntimeError):
    pass


def git(src: str, *args: str, check: bool = True) -> str:
    p = subprocess.run(["git", "-C", src, "-c", "core.quotepath=off", *args],
                       capture_output=True, timeout=300)
    if check and p.returncode != 0:
        raise GitError(f"git {' '.join(args[:3])}: {p.stderr.decode(errors='replace')[:300]}")
    return p.stdout.decode("utf-8", "surrogateescape")


def git_bytes(src: str, *args: str) -> bytes | None:
    p = subprocess.run(["git", "-C", src, *args], capture_output=True, timeout=300)
    return p.stdout if p.returncode == 0 else None


def file_at(src: str, rev: str, path: str) -> str | None:
    """Text of path at rev; None if absent. Raises UnicodeDecodeError if not UTF-8."""
    b = git_bytes(src, "show", f"{rev}:{path}")
    return None if b is None else b.decode("utf-8")


def ls_dir(src: str, rev: str, path: str) -> list[str]:
    out = git(src, "ls-tree", "--name-only", f"{rev}:{path}", check=False)
    return [x for x in out.splitlines() if x]


# ===================================================================== psql lexer
_IDENT = re.compile(r"[A-Za-z\x80-\U0010ffff_][A-Za-z\x80-\U0010ffff_0-9$]*")
_DOLQ = re.compile(r"\$(?:[A-Za-z\x80-\U0010ffff_][A-Za-z\x80-\U0010ffff_0-9]*)?\$")
_NUM = re.compile(r"(?:\d[\d_]*(?:\.(?!\.)[\d_]*)?|\.\d[\d_]*)(?:[eE][+-]?\d+)?"
                  r"[A-Za-z_\d]*")
_SLASH_NAME = re.compile(r"[^\s\\]+")
# backslash commands that send the current query buffer (and so end a statement)
SEND_META = {"g", "gx", "gset", "gexec", "gdesc", "crosstabview", "sendpipeline"}


@dataclass
class Unit:
    """One psql command: an SQL statement or a backslash command."""
    kind: str                 # "sql" | "meta"
    first: int                # 1-based line of its first token
    last: int                 # 1-based line where it ends (COPY data included)
    start_col: int = 0
    end_col: int = 0
    meta: list = field(default_factory=list)   # [(name, args)]
    copy_stdin: bool = False
    incomplete: bool = False  # SQL left in the buffer at EOF (psql sends it)
    stmt_last: int = 0        # COPY FROM STDIN: line where the statement itself ends


@dataclass
class LineInfo:
    echoed: bool              # psql -a prints this input line
    code: bool                # carries something besides whitespace and comments
    may_output: bool          # a command completes or a backslash command runs here
    copy_data: bool = False


@dataclass
class Script:
    lines: list
    info: list                # LineInfo per line (index 0 = line 1)
    units: list
    groups: list = field(default_factory=list)   # [(span_first, first, last)]


class _Lexer:
    """Line-at-a-time port of the parts of src/fe_utils/psqlscan.l (master) and
    src/bin/psql/mainloop.c that decide where a command ends and what gets echoed."""

    def __init__(self) -> None:
        self.state = "INITIAL"
        self.xcdepth = 0
        self.dolq = ""
        self.paren = 0
        self.begin = 0
        self.idents: list[str] = []
        self.ident_count = 0
        self.buf = False
        self.first = (0, 0)
        self.std = True

    def in_quote(self) -> bool:
        # psql_scan_in_quote(): any exclusive state except "quote stop"
        return self.state != "INITIAL"

    # psqlscan_track_identifier / record_initial_keyword / is_create_routine / is_copy
    def _track(self, word: str) -> None:
        if self.paren != 0:
            return
        if self.ident_count == 0:
            self.idents = []
        if self.ident_count < 8:
            w = word.lower()
            if w in ("create", "function", "procedure", "or", "replace"):
                self.idents.append(w[0])
            elif w in ("copy", "from", "stdin", "stdout"):
                self.idents.append(w[0].upper())
            else:
                self.idents.append("")
            self.ident_count += 1
        i = self.idents + [""] * 8
        if i[0] == "c" and (i[1] in ("f", "p") or (i[1] == "o" and i[2] == "r"
                                                    and i[3] in ("f", "p"))):
            w = word.lower()
            if w == "begin":
                self.begin += 1
            elif w == "case":
                if self.begin >= 1:
                    self.begin += 1
            elif w == "end":
                if self.begin > 0:
                    self.begin -= 1

    def _is_copy_stdin(self) -> bool:
        i = self.idents + [""] * 8
        if i[0] != "C":
            return False
        for k in range(1, 7):
            if i[k] == "F":
                return i[k + 1] == "S"
        return False

    def _reset_stmt(self) -> None:
        self.buf = False
        self.ident_count = 0
        self.paren = 0
        self.begin = 0

    def _start(self, n: int, col: int) -> None:
        if not self.buf:
            self.buf = True
            self.first = (n, col)

    def feed(self, line: str, n: int) -> tuple[list, bool]:
        """Scan one input line. Returns (completed units, line carries code)."""
        out: list[Unit] = []
        code = False
        i, L = 0, len(line)
        while i < L:
            st = self.state
            if st == "xc":
                a, b = line.find("/*", i), line.find("*/", i)
                if b < 0 and a < 0:
                    i = L
                elif a >= 0 and (b < 0 or a < b):
                    self.xcdepth += 1
                    i = a + 2
                else:
                    self.xcdepth -= 1
                    i = b + 2
                    if self.xcdepth == 0:
                        self.state = "INITIAL"
                continue
            if st in ("xq", "xus", "xb", "xh", "xe"):
                code = True
                j = i
                while j < L:
                    c = line[j]
                    if c == "\\" and st == "xe":
                        j += 2
                        continue
                    if c == "'":
                        if j + 1 < L and line[j + 1] == "'":
                            j += 2
                            continue
                        break
                    j += 1
                if j >= L:
                    i = L
                else:
                    self.state = "INITIAL"
                    i = j + 1
                continue
            if st in ("xd", "xui"):
                code = True
                j = i
                while j < L:
                    if line[j] == '"':
                        if j + 1 < L and line[j + 1] == '"':
                            j += 2
                            continue
                        break
                    j += 1
                if j >= L:
                    i = L
                else:
                    self.state = "INITIAL"
                    i = j + 1
                continue
            if st == "xdolq":
                code = True
                j = line.find(self.dolq, i)
                if j < 0:
                    i = L
                else:
                    self.state = "INITIAL"
                    i = j + len(self.dolq)
                continue
            # ---------------- INITIAL
            c = line[i]
            if c in " \t\r\f\v":
                i += 1
                continue
            if line.startswith("--", i):
                break
            if line.startswith("/*", i):
                self._start(n, i)          # psqlscan ECHOes xcstart: buffer not empty
                self.state, self.xcdepth = "xc", 1
                i += 2
                continue
            if c == "\\":
                nx = line[i + 1] if i + 1 < L else ""
                if nx in (";", ":"):
                    code = True
                    self._start(n, i)
                    if nx == ";" and self.paren == 0 and self.begin == 0:
                        self.ident_count = 0
                    i += 2
                    continue
                metas, i, resume = self._slash(line, i)
                code = True
                for name, args in metas:
                    out.extend(self._meta(n, i, name, args))
                if not resume:
                    break
                continue
            code = True
            self._start(n, i)
            if c == "'":
                self.state = "xq" if self.std else "xe"
                i += 1
            elif c == '"':
                self.state = "xd"
                i += 1
            elif c == "$":
                m = _DOLQ.match(line, i)
                if m:
                    self.state, self.dolq = "xdolq", m.group(0)
                    i = m.end()
                else:
                    i += 1
                    while i < L and line[i].isdigit():
                        i += 1
            elif c.isdigit() or (c == "." and i + 1 < L and line[i + 1].isdigit()):
                i = _NUM.match(line, i).end()
            elif _IDENT.match(line, i):
                m = _IDENT.match(line, i)
                w = m.group(0)
                nx = line[m.end()] if m.end() < L else ""
                if len(w) == 1 and nx == "'" and w in "eEbBxXnN":
                    self.state = {"e": "xe", "b": "xb", "x": "xh",
                                  "n": "xq" if self.std else "xe"}[w.lower()]
                    i = m.end() + 1
                elif w in ("u", "U") and line.startswith("&'", m.end()):
                    self.state, i = "xus", m.end() + 2
                elif w in ("u", "U") and line.startswith('&"', m.end()):
                    self.state, i = "xui", m.end() + 2
                else:
                    self._track(w)
                    i = m.end()
            elif c == "(":
                self.paren += 1
                i += 1
            elif c == ")":
                if self.paren > 0:
                    self.paren -= 1
                i += 1
            elif c == ";":
                i += 1
                if self.paren == 0 and self.begin == 0:
                    u = Unit("sql", self.first[0], n, self.first[1], i,
                             copy_stdin=self._is_copy_stdin())
                    out.append(u)
                    self._reset_stmt()
            else:
                i += 1
        return out, code

    def _slash(self, line: str, i: int) -> tuple[list, int, bool]:
        """Backslash command(s) starting at line[i] == '\\'. Arguments run to the end of
        the line (quotes respected); an unquoted backslash starts the next command and
        '\\\\' ends the command list so that SQL scanning resumes."""
        metas = []
        L = len(line)
        while True:
            m = _SLASH_NAME.match(line, i + 1)
            name = m.group(0) if m else ""
            j = m.end() if m else i + 1
            a0 = j
            nxt = None
            while j < L:
                c = line[j]
                if c in "'\"`":
                    k = j + 1
                    while k < L:
                        if c == "'" and line[k] == "\\":
                            k += 2
                            continue
                        if line[k] == c:
                            if k + 1 < L and line[k + 1] == c and c != "`":
                                k += 2
                                continue
                            break
                        k += 1
                    j = k + 1
                    continue
                if c == "\\":
                    nxt = j
                    break
                j += 1
            metas.append((name, line[a0:j if nxt is None else nxt].strip()))
            if nxt is None:
                return metas, L, False
            if line.startswith("\\\\", nxt):
                return metas, nxt + 2, True
            i = nxt

    def _meta(self, n: int, col: int, name: str, args: str) -> list:
        base = name.rstrip("+")
        if self.buf and base in SEND_META:
            u = Unit("sql", self.first[0], n, self.first[1], col, meta=[(name, args)])
            self._reset_stmt()
            return [u]
        if base == "r":
            self._reset_stmt()
        return [Unit("meta", n, n, col, col, meta=[(name, args)])]


_SCS = re.compile(r"(?is)^\s*set\s+(?:session\s+|local\s+)?standard_conforming_strings"
                  r"\s*(?:=|to)\s*'?(\w+)'?\s*;?\s*$")
_SCS_RESET = re.compile(r"(?is)^\s*reset\s+(?:standard_conforming_strings|all)\s*;?\s*$")
_ECHO_SET = re.compile(r"(?i)^ECHO\s+(\w+)")


def unit_text(lines: list, u: Unit) -> str:
    if u.first == u.last:
        return lines[u.first - 1][u.start_col:u.end_col]
    parts = [lines[u.first - 1][u.start_col:]]
    parts += lines[u.first:u.last - 1]
    parts.append(lines[u.last - 1][:u.end_col])
    return "\n".join(parts)


def split_lines(text: str) -> list:
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def scan(text: str, nodata: frozenset = frozenset()) -> Script:
    """Split a psql script the way psql -a reads it (non-interactive).

    A COPY ... FROM STDIN (or \\copy ... from stdin) reads the following lines up to
    ``\\.`` as data only when the server accepts it (CopyInResponse). A COPY that fails at
    parse/analysis time reads nothing and psql goes on reading those lines as commands.
    That cannot be decided from the text alone: ``nodata`` holds the (first line, column)
    of each COPY unit known to read no data (see scan_resolved)."""
    lines = split_lines(text)
    lx = _Lexer()
    info: list[LineInfo] = []
    units: list[Unit] = []
    copy_wait: list[Unit] = []
    echo = True
    for n, line in enumerate(lines, 1):
        if copy_wait:
            end = line == "\\."
            info.append(LineInfo(False, True, end, copy_data=True))
            copy_wait[0].last = n
            if end:
                copy_wait.pop(0)
            continue
        if line == "" and not lx.in_quote():
            info.append(LineInfo(False, False, False))
            continue
        done, code = lx.feed(line, n)
        info.append(LineInfo(echo, code, bool(done)))
        for u in done:
            units.append(u)
            if u.kind == "sql":
                t = unit_text(lines, u)
                m = _SCS.match(t)
                if m:
                    lx.std = m.group(1).lower() not in ("off", "false", "no", "0")
                elif _SCS_RESET.match(t):
                    lx.std = True
                if u.copy_stdin and not u.meta:
                    u.stmt_last = u.last
                    if (u.first, u.start_col) not in nodata:
                        copy_wait.append(u)
            elif u.meta and u.meta[0][0].lower() == "copy" and re.search(
                    r"(?i)\bfrom\s+stdin\b", u.meta[0][1]):
                u.stmt_last = u.last
                if (u.first, u.start_col) not in nodata:
                    copy_wait.append(u)      # \copy ... from stdin reads the script too
            for name, args in u.meta:
                if name == "set":
                    m = _ECHO_SET.match(args)
                    if m:
                        echo = m.group(1).lower() == "all"
                elif name == "unset" and args.split()[:1] == ["ECHO"]:
                    echo = False
    if lx.buf:
        units.append(Unit("sql", lx.first[0], len(lines), lx.first[1],
                          len(lines[-1]), incomplete=True))
    sc = Script(lines, info, units)
    sc.groups = group_units(units)
    return sc


def group_units(units: list) -> list:
    """Merge units that share an input line (psql echoes whole lines, so they cannot be
    told apart in the expected file). Returns [(span_first, first, last)] where the span
    starts right after the previous group, so leading comments belong to the next group."""
    groups = []
    for u in sorted(units, key=lambda u: (u.first, u.last)):
        if groups and u.first <= groups[-1][1]:
            groups[-1][1] = max(groups[-1][1], u.last)
        else:
            groups.append([u.first, u.last])
    res, prev = [], 0
    for a, b in groups:
        res.append((prev + 1, a, b))
        prev = b
    return res


# ===================================================================== expected .out alignment
def _eq(a: str, b: str) -> bool:
    return a == b or a.rstrip() == b.rstrip()


def align(sc: Script, out: list) -> dict | None:
    """Map each echoed input line to its index in the expected output. Output may only
    appear after a line where a command completed; elsewhere the next expected line must
    be the next echoed input line. Returns {line_no: out_index} or None."""
    pos: dict[int, int] = {}
    p = 0
    may = False
    for n, li in enumerate(sc.info, 1):
        if not li.echoed:
            may = may or li.may_output
            continue
        want = sc.lines[n - 1]
        if p < len(out) and _eq(out[p], want):
            q = p
        elif may:
            q = next((k for k in range(p + 1, len(out)) if _eq(out[k], want)), None)
            if q is None:
                return None
        else:
            return None
        pos[n] = q
        p = q + 1
        may = li.may_output
    return pos


def scan_resolved(text: str, out: list) -> tuple:
    """scan() + align() with the COPY FROM STDIN data question answered from the expected
    file (a git object at F, not an execution): a COPY whose expected output starts with an
    ERROR and whose following input lines are then echoed in the .out read no data, so
    those lines are commands. Decided COPY by COPY in file order (a decision changes how
    the rest of the file lexes). Returns (Script, pos or None, sorted nodata keys)."""
    nodata: set = set()
    checked: set = set()
    while True:
        sc = scan(text, frozenset(nodata))
        pos = align(sc, out)
        if pos is None:
            return sc, None, sorted(nodata)
        echoed = sorted(pos)
        flip = None
        for u in sc.units:
            key = (u.first, u.start_col)
            if not u.stmt_last or u.last <= u.stmt_last or key in checked:
                continue
            checked.add(key)
            before = [n for n in echoed if n <= u.stmt_last]
            if not before:
                continue
            e = pos[before[-1]]
            if not (e + 1 < len(out) and out[e + 1].startswith("ERROR:")):
                continue
            after = [n for n in echoed if n > u.last]
            limit = pos[after[0]] if after else len(out)
            pos2 = align(scan(text, frozenset(nodata | {key})), out)
            if pos2 is None:
                continue
            first2 = [n for n in sorted(pos2) if n > u.stmt_last]
            # the line after the COPY is echoed inside what the data hypothesis took as
            # the COPY's own output: psql read it as a command
            if first2 and pos2[first2[0]] < limit:
                flip = key
                break
        if flip is None:
            return sc, pos, sorted(nodata)
        nodata.add(flip)
        checked = {k for k in checked if k < flip}


def group_blocks(sc: Script, pos: dict, out: list) -> list:
    """Expected block of each group: from its first echoed line to the next echoed line
    after it (or the end of the file)."""
    echoed = sorted(pos)
    blocks = []
    for (s, _f, e) in sc.groups:
        mine = [n for n in echoed if s <= n <= e]
        if not mine:
            blocks.append(None)
            continue
        a = pos[mine[0]]
        nxt = [n for n in echoed if n > e]
        b = pos[nxt[0]] if nxt else len(out)
        blocks.append("".join(x + "\n" for x in out[a:b]))
    return blocks


# ===================================================================== JSON Schema subset
def validate(inst, schema: dict, path: str = "$") -> list:
    """Validator for the subset of JSON Schema that claim.schema.json uses: type, enum,
    const, required, properties, additionalProperties, items, minItems, minimum,
    maximum, pattern. Annotations ($schema, $id, title, description) are ignored."""
    errs: list[str] = []
    t = schema.get("type")
    if t is not None:
        types = t if isinstance(t, list) else [t]
        if not any(_is_type(inst, x) for x in types):
            return [f"{path}: expected {t}, got {type(inst).__name__}"]
    if "const" in schema and not _same(inst, schema["const"]):
        errs.append(f"{path}: must be {schema['const']!r}")
    if "enum" in schema and not any(_same(inst, v) for v in schema["enum"]):
        errs.append(f"{path}: {inst!r} not in {schema['enum']}")
    if isinstance(inst, str) and "pattern" in schema:
        if not re.search(schema["pattern"], inst):
            errs.append(f"{path}: does not match {schema['pattern']}")
    if _is_type(inst, "number"):
        if "minimum" in schema and inst < schema["minimum"]:
            errs.append(f"{path}: < minimum {schema['minimum']}")
        if "maximum" in schema and inst > schema["maximum"]:
            errs.append(f"{path}: > maximum {schema['maximum']}")
    if isinstance(inst, list):
        if "minItems" in schema and len(inst) < schema["minItems"]:
            errs.append(f"{path}: fewer than {schema['minItems']} items")
        if "items" in schema:
            for k, v in enumerate(inst):
                errs += validate(v, schema["items"], f"{path}[{k}]")
    if isinstance(inst, dict):
        for r in schema.get("required", []):
            if r not in inst:
                errs.append(f"{path}: missing {r}")
        props = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        for k, v in inst.items():
            if k in props:
                errs += validate(v, props[k], f"{path}.{k}")
            elif extra is False:
                errs.append(f"{path}: unexpected property {k}")
            elif isinstance(extra, dict):
                errs += validate(v, extra, f"{path}.{k}")
    known = {"type", "const", "enum", "pattern", "minimum", "maximum", "minItems", "items",
             "required", "properties", "additionalProperties", "$schema", "$id", "title",
             "description"}
    unknown = set(schema) - known
    if unknown:
        errs.append(f"{path}: validator does not support {sorted(unknown)}")
    return errs


def _is_type(v, t: str) -> bool:
    if t == "object":
        return isinstance(v, dict)
    if t == "array":
        return isinstance(v, list)
    if t == "string":
        return isinstance(v, str)
    if t == "boolean":
        return isinstance(v, bool)
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    if t == "null":
        return v is None
    raise ValueError(f"unsupported type {t}")


def _same(a, b) -> bool:
    return type(a) is type(b) and a == b


# ===================================================================== commit analysis
CORE_SQL = re.compile(r"^src/test/regress/sql/([^/]+)\.sql$")
CONTRIB_SQL = re.compile(r"^contrib/([^/]+)/sql/(.+)\.sql$")
ISOLATION = re.compile(r"^(src/test/isolation/specs/|contrib/[^/]+/specs/|"
                       r"src/test/modules/[^/]+/specs/)")
TAP = re.compile(r"(^|/)t/[^/]+\.pl$|^src/test/perl/")
MODULE_SQL = re.compile(r"^src/test/modules/[^/]+/sql/")
TEST_PATH = re.compile(r"^(src/test/|contrib/[^/]+/(sql|expected|specs|t|data|input|output)/"
                       r"|src/bin/[^/]+/t/|src/interfaces/[^/]+/t/|doc/)")
DATA_PATH = re.compile(r"^(src/test/regress/(regress\.c|data/|input/|output/)"
                       r"|contrib/[^/]+/data/)")
FEATURE_FILE = re.compile(r"^(src/include/catalog/[^/]+\.(h|dat)|src/backend/parser/gram\.y"
                          r"|src/include/parser/kwlist\.h|src/backend/utils/misc/guc_tables\.c"
                          r"|src/backend/utils/misc/guc_parameters\.dat)$")
TEST_ONLY_SUBJECT = re.compile(r"(?i)^revert\b|\b(stabili[sz]\w*|flak\w*|unstable|"
                               r"instability)\b.*\btests?\b|\btests?\b.*\b(stabili[sz]\w*|"
                               r"flak\w*|unstable|instability)\b")
LOCALE_ONLY_TESTS = {"collate.icu.utf8", "collate.linux.utf8", "collate.windows.win1252"}
# The matrix builds are configured without these libraries (builds.py: cassert flavour has
# no --with-openssl/--with-libxml/--with-libxslt/--with-uuid/--with-lz4/--with-perl/...).
EXTERNAL_LIB_CONTRIB = {
    "pgcrypto": "openssl", "uuid-ossp": "uuid", "xml2": "libxml2/libxslt",
    "sepgsql": "selinux", "sslinfo": "openssl", "hstore_plperl": "perl",
    "hstore_plpython": "python", "jsonb_plperl": "perl", "jsonb_plpython": "python",
    "bool_plperl": "perl", "ltree_plpython": "python",
}
EXTERNAL_LIB_CORE = {"xml": "libxml2", "xmlmap": "libxml2", "compression_lz4": "lz4"}
# Expected-file alternatives that do not agree on the judged blocks and must be chosen
# from the environment (C locale, UTF8 server encoding, no ICU, default GUCs) rather than
# from the output. Filled only after inspecting a real disagreement; empty means "exclude".
ALT_RULES: dict[str, str] = {}

EXCLUSION_ORDER = [
    "test_only_commit", "isolation_only", "tap_only", "zero_added_test_lines",
    "non_utf8_test_file", "regress_c_or_data_files", "locale_or_icu_only",
    "external_library", "needs_test_module", "new_feature", "disallowed_meta_command",
    "runner_guard_rejects", "expected_unalignable", "ambiguous_expected_alternative",
    "no_added_statement",
]


def meta_allowed(name: str, args: str) -> bool:
    """One source of truth: the runner's own guard (pg_claim_gate/psqlguard.py) in regress
    mode decides which backslash commands a K1 case may contain."""
    text = "\\" + name + (" " + args if args else "")
    return psqlguard.check(text, mode="regress").ok


def guard_digest() -> str:
    with open(psqlguard.__file__, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _added_lines(diff: str) -> dict:
    """path -> sorted list of added line numbers (new side) from a -U0 diff."""
    res: dict[str, list] = {}
    path = None
    ln = 0
    for line in diff.split("\n"):
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else None
            if path is not None:
                res.setdefault(path, [])
            continue
        if line.startswith("@@"):
            m = re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@", line)
            ln = int(m.group(1))
            continue
        if path is None:
            continue
        if line.startswith("+"):
            res[path].append((ln, line[1:]))
            ln += 1
        elif line.startswith(" "):
            ln += 1
    return res


def _code_line(s: str) -> bool:
    t = s.strip()
    return bool(t) and not t.startswith("--")


def family(test_path: str) -> str:
    m = CONTRIB_SQL.match(test_path)
    if m:
        mod = m.group(1)
        for fam, mods in CONTRIB_FAMILIES.items():
            if mod in mods:
                return fam
        return "contrib-other"
    name = CORE_SQL.match(test_path).group(1)
    for fam, rx in CORE_FAMILIES:
        if re.fullmatch(rx, name):
            return fam
    return "core-other"


CORE_FAMILIES = [
    ("partition", r"partition_\w+|inherit|indexing"),
    ("json", r"json\w*|sqljson\w*"),
    ("planner-join", r"join|join_hash|memoize|eager_aggregate|predicate"),
    ("planner-query", r"subselect|union|with|limit|groupingsets|aggregates|window|tsrf|"
                      r"explain|plancache|tidscan|tidrangescan|bitmapops|portals|select\w*"),
    ("foreign_key", r"foreign_key"),
    ("generated", r"generated_\w+"),
    ("ddl", r"alter_\w+|create_\w+|constraints|fast_default|index_including|hash_index|"
            r"spgist|brin\w*|gin|gist|btree_index|object_address|cluster|domain|temp|"
            r"database|maintain_every|type_sanity|opr_sanity|misc_sanity|vacuum\w*"),
    ("rules-triggers", r"triggers|event_trigger|rules|updatable_views"),
    ("dml", r"merge|returning|insert\w*|update|delete|for_portion_of|without_overlaps|"
            r"copy\w*"),
    ("security", r"privileges|rowsecurity|password"),
    ("graph", r"graph_table\w*|create_property_graph"),
    ("stats", r"stats\w*"),
    ("replication", r"subscription|publication"),
    ("collate", r"collate\w*(\.\w+)*"),
    ("psql", r"psql\w*"),
    ("types", r"int\d|oid|tid|money|uuid|date|time\w*|horology|strings|arrays|rangetypes|"
              r"multirangetypes|encoding|tsearch|polymorphism|numeric\w*|float\d|text|"
              r"char|varchar|bit|enum|boolean|interval|guc"),
]
CONTRIB_FAMILIES = {
    "contrib-fdw": {"postgres_fdw", "file_fdw", "dblink"},
    "contrib-decoding": {"test_decoding", "pg_logicalinspect"},
    "contrib-planner": {"pg_plan_advice", "pg_stat_statements", "auto_explain",
                        "pg_overexplain"},
    "contrib-index-types": {"btree_gist", "btree_gin", "intarray", "pg_trgm", "ltree", "isn",
                            "fuzzystrmatch", "hstore", "citext", "cube", "seg", "bloom"},
    "contrib-inspect": {"amcheck", "pg_visibility", "pageinspect", "pg_buffercache",
                        "pg_surgery", "pg_walinspect"},
}


@dataclass
class Analysis:
    sha: str
    subject: str
    date: str
    excluded: list = field(default_factory=list)    # [(reason, detail)]
    test_path: str = ""
    other_tests: list = field(default_factory=list)
    case: dict | None = None                         # extraction result when eligible


def _contrib_info(src: str, sha: str, mod: str) -> dict:
    mk = file_at(src, sha, f"contrib/{mod}/Makefile") or ""
    mk = re.sub(r"\\\n", " ", mk)
    def var(name):
        m = re.search(rf"(?m)^{name}\s*[+:]?=\s*(.*)$", mk)
        return m.group(1).split() if m else []
    settings: dict = {}
    # only REGRESS_OPTS applies to sql/ tests (ISOLATION_OPTS is for specs)
    m = re.search(r"--temp-config[= ]\s*\$\(top_srcdir\)/(\S+)", " ".join(var("REGRESS_OPTS")))
    if m:
        conf = file_at(src, sha, m.group(1)) or ""
        for line in conf.splitlines():
            line = line.split("#", 1)[0].strip()
            mm = re.match(r"(\w+)\s*=\s*(.*)$", line)
            if mm:
                settings[mm.group(1)] = mm.group(2).strip().strip("'")
    loads = [o.split("=", 1)[1] for o in var("REGRESS_OPTS")
             if o.startswith("--load-extension=")]
    extra = var("EXTRA_INSTALL")
    return {"settings": settings, "load_extension": loads, "extra_install": extra,
            "no_installcheck": var("NO_INSTALLCHECK") == ["1"], "regress": var("REGRESS")}


def _new_feature_idents(src: str, sha: str, files: list, steps_text: str) -> list:
    if not files:
        return []
    diff = git(src, "show", "-U0", "--format=", "--no-renames", "--no-ext-diff", sha, "--",
               *files)
    added = _added_lines(diff)
    used = []
    words_rx = re.compile(r"[A-Za-z_][A-Za-z0-9_]{3,}")
    for path, lines in added.items():
        old = file_at(src, sha + "^", path) or ""
        text = "\n".join(x for _, x in lines)
        idents: set[str] = set()
        if path.endswith(".dat"):
            new_oids = [o for o in re.findall(r"oid => '(\d+)'", text)
                        if f"oid => '{o}'" not in old]
            if new_oids:
                idents |= set(re.findall(r"\w*name => '([^']+)'", text))
            idents |= {w for w in re.findall(r"name => '([^']+)'", text)
                       if f"'{w}'" not in old}
        elif path.endswith("kwlist.h"):
            idents |= {w for w in re.findall(r'PG_KEYWORD\("(\w+)"', text)
                       if f'PG_KEYWORD("{w}"' not in old}
        elif path.endswith(".h") and not re.search(r"/pg_\w+\.h$", path):
            continue                 # only catalog table headers (pg_*.h) define catalog
        else:
            def strip(t):
                return re.sub(r"(?s)/\*.*?\*/", " ", re.sub(r"//.*", "", t))
            oldw = set(words_rx.findall(strip(old)))
            idents |= {w for w in words_rx.findall(strip(text)) if w not in oldw}
        for w in sorted(idents):
            if re.search(rf"(?i)(?<![A-Za-z0-9_]){re.escape(w)}(?![A-Za-z0-9_])", steps_text):
                used.append(f"{path}:{w}")
    return used


def analyse(src: str, sha: str) -> Analysis:
    head = git(src, "show", "-s", "--format=%H%n%cI%n%s", sha).split("\n")
    a = Analysis(head[0], head[2], head[1])
    numstat = git(src, "show", "--numstat", "--format=", "--no-renames", sha)
    paths, added_count = [], {}
    for line in numstat.splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        paths.append(parts[2])
        added_count[parts[2]] = int(parts[0]) if parts[0] != "-" else 0
    ex = a.excluded
    if all(TEST_PATH.match(p) for p in paths):
        ex.append(("test_only_commit", "only test/doc paths changed"))
    elif TEST_ONLY_SUBJECT.search(a.subject):
        ex.append(("test_only_commit", f"subject: {a.subject}"))
    sql_paths = [p for p in paths if (CORE_SQL.match(p) or CONTRIB_SQL.match(p))]
    diff = git(src, "show", "-U0", "--format=", "--no-renames", "--no-ext-diff", sha, "--",
               *sql_paths) if sql_paths else ""
    added = _added_lines(diff)
    with_code = {p: [x for x in v if _code_line(x[1])] for p, v in added.items()}
    with_code = {p: v for p, v in with_code.items() if v}
    if not with_code:
        if any(ISOLATION.match(p) and added_count.get(p) for p in paths):
            ex.append(("isolation_only", "added tests are isolation specs (E2)"))
        elif any(TAP.search(p) and added_count.get(p) for p in paths):
            ex.append(("tap_only", "added tests are TAP only"))
        elif any(MODULE_SQL.match(p) and added_count.get(p) for p in paths):
            ex.append(("needs_test_module", "added tests are in src/test/modules"))
        else:
            ex.append(("zero_added_test_lines", "no added SQL lines in regress/contrib sql"))
        return a
    # primary test file: most added code lines, ties by path
    ranked = sorted(with_code, key=lambda p: (-len(with_code[p]), p))
    a.test_path = ranked[0]
    a.other_tests = ranked[1:]
    tp = a.test_path
    cm = CONTRIB_SQL.match(tp)
    name = cm.group(2) if cm else CORE_SQL.match(tp).group(1)
    if any(DATA_PATH.match(p) for p in paths):
        ex.append(("regress_c_or_data_files",
                   ",".join(p for p in paths if DATA_PATH.match(p))))
    if not cm and name in LOCALE_ONLY_TESTS:
        ex.append(("locale_or_icu_only", name))
    if cm and cm.group(1) in EXTERNAL_LIB_CONTRIB:
        ex.append(("external_library", f"{cm.group(1)} needs "
                   f"{EXTERNAL_LIB_CONTRIB[cm.group(1)]}"))
    if not cm and name in EXTERNAL_LIB_CORE:
        ex.append(("external_library", f"{name} needs {EXTERNAL_LIB_CORE[name]}"))
    try:
        text = file_at(src, sha, tp)
    except UnicodeDecodeError:
        ex.append(("non_utf8_test_file", tp))
        return a
    cinfo = None
    if cm:
        cinfo = _contrib_info(src, sha, cm.group(1))
        bad = [e for e in cinfo["extra_install"] if not e.startswith("contrib/")]
        if bad:
            ex.append(("needs_test_module", "EXTRA_INSTALL " + " ".join(bad)))
        if re.search(r"PG_ABS_SRCDIR|PG_ABS_BUILDDIR|abs_srcdir|abs_builddir", text):
            ex.append(("regress_c_or_data_files", f"{tp} reads files of its source dir"))
    res = extract(src, sha, tp, text, {ln for ln, _ in added[tp]}, cinfo)
    for r in res.get("exclusions", []):
        ex.append(r)
    if "steps_text" in res:
        feats = [p for p in paths if FEATURE_FILE.match(p)]
        used = _new_feature_idents(src, sha, feats, res["steps_text"])
        if used:
            ex.append(("new_feature", " ".join(used[:6])))
    if not res.get("exclusions"):
        # defence in depth: the runner's guard over the raw text of setup + steps, with only
        # the COPY FROM STDIN data lines (as decided above) blanked out
        g = psqlguard.check_reproducer(reproducer(src, sha, tp, _blank_copy_data(res)),
                                       mode="regress")
        if not g.ok:
            ex.append(("runner_guard_rejects", g.reason))
            res["exclusions"] = [("runner_guard_rejects", g.reason)]
        else:
            # the guard exactly as the runner will apply it today (COPY data included)
            g = psqlguard.check_reproducer(reproducer(src, sha, tp, res), mode="regress")
            res["runner_guard"] = "ok" if g.ok else g.reason
    a.case = res if not res.get("exclusions") else None
    return a


def _blank_copy_data(res: dict) -> dict:
    """The extraction with every COPY FROM STDIN data line replaced by an empty line."""
    sc = res["scan"]
    lines = ["" if li.copy_data else x for x, li in zip(sc.lines, sc.info)]
    c = dict(res)
    c["steps"] = []
    off = 1
    for st in res["steps"]:
        k = st.count("\n")
        c["steps"].append("".join(x + "\n" for x in lines[off - 1:off - 1 + k]))
        off += k
    return c


def extract(src: str, sha: str, tp: str, text: str, added_lns: set, cinfo) -> dict:
    """Statement split + expected blocks for the F version of the test file."""
    cm = CONTRIB_SQL.match(tp)
    if cm:
        exp_dir = f"contrib/{cm.group(1)}/expected"
        name = cm.group(2)
    else:
        exp_dir = "src/test/regress/expected"
        name = CORE_SQL.match(tp).group(1)
    files = ls_dir(src, sha, exp_dir)
    cands = [f for f in files if f == f"{name}.out" or re.fullmatch(
        re.escape(name) + r"_\d\.out", f)]
    cands.sort(key=lambda f: (f != f"{name}.out", f))
    # each candidate is aligned with its own COPY-data decisions (scan_resolved)
    resolved = {}
    for f in cands:
        out = split_lines(file_at(src, sha, f"{exp_dir}/{f}") or "")
        sc_f, pos, nodata = scan_resolved(text, out)
        if pos is not None:
            resolved[f] = (sc_f, pos, out, nodata)
    exclusions = []
    if resolved:
        first_f = next(iter(resolved))
        sc, _p, _o, nodata = resolved[first_f]
        if any(v[3] != nodata for v in resolved.values()):
            exclusions.append(("ambiguous_expected_alternative",
                               f"{','.join(resolved)} disagree on which COPY reads data"))
            resolved = {first_f: resolved[first_f]}
    else:
        sc, nodata = scan(text), []
    added_groups = []
    for gi, (s, f, e) in enumerate(sc.groups):
        if any(n in added_lns and sc.info[n - 1].code for n in range(s, e + 1)):
            added_groups.append(gi)
    if not added_groups:
        return {"exclusions": [("no_added_statement", "added lines carry no statement")]}
    g0, g1 = added_groups[0], added_groups[-1]
    run_first = sc.groups[g0][0]
    run_last = sc.groups[g1][2]
    bad = []
    for u in sc.units:
        if u.first > run_last:
            break
        for mname, args in u.meta:
            if not meta_allowed(mname, args):
                bad.append("\\" + mname)
    if bad:
        exclusions.append(("disallowed_meta_command", " ".join(sorted(set(bad)))))
    aligned = {f: group_blocks(v[0], v[1], v[2]) for f, v in resolved.items()}
    choice, why = None, ""
    if not aligned:
        exclusions.append(("expected_unalignable", ",".join(cands) or "no expected file"))
    else:
        judged = {f: [b[g] for g in added_groups] for f, b in aligned.items()}
        first = next(iter(judged))
        if all(v == judged[first] for v in judged.values()):
            choice = first
            if len(cands) == 1:
                why = "only expected file"
            else:
                dropped = [f for f in cands if f not in aligned]
                why = (f"alternatives {','.join(cands)}: "
                       + (f"{','.join(dropped)} do not align with the test file (they stop "
                          f"early, e.g. \\quit on an environment guard); " if dropped else "")
                       + "all aligned ones give identical judged blocks")
        elif name in ALT_RULES and ALT_RULES[name] in judged:
            choice = ALT_RULES[name]
            why = f"rule for {name}"
        else:
            exclusions.append(("ambiguous_expected_alternative",
                               f"{','.join(judged)} disagree on judged blocks"))
    if exclusions:
        return {"exclusions": exclusions}
    blocks = aligned[choice]
    missing = [gi for gi in added_groups if blocks[gi] is None]
    if missing:
        return {"exclusions": [("expected_unalignable", "judged statement at line(s) "
                                + ",".join(str(sc.groups[gi][1]) for gi in missing)
                                + " is not echoed (\\set ECHO)")]}
    # pg_regress runs the whole test file in ONE psql session, so the steps are every
    # statement of the file from its first line up to the last added one: whatever session
    # state the earlier statements leave (SET, temp tables, \set variables, PREPARE,
    # cursors, an open transaction) is there when the added statements run. Only the
    # added statements are judged; the other blocks are context (never compared).
    steps, provenance, oracle_blocks = [], [], []
    for gi in range(0, g1 + 1):
        s, _f, e = sc.groups[gi]
        steps.append("".join(x + "\n" for x in sc.lines[s - 1:e]))
        provenance.append({"part": "steps", "index": gi, "span": steps[-1], "offset": s})
        if blocks[gi] is not None:      # a statement under \set ECHO none echoes nothing
            oracle_blocks.append({"step": gi, "expected": blocks[gi],
                                  "judged": gi in added_groups})
    return {
        "scan": sc, "steps": steps, "provenance": provenance, "blocks": oracle_blocks,
        "expected_file": f"{exp_dir}/{choice}", "expected_why": why,
        "added_groups": list(added_groups), "run_first": run_first,
        "run_last": run_last, "contrib": cinfo, "steps_text": "".join(
            steps[g] for g in added_groups),
        "flags": session_flags(sc, run_first, steps),
        "copy_without_data": [ln for ln, _col in nodata],
        "unechoed_steps": [gi for gi in range(0, g1 + 1) if blocks[gi] is None],
    }


_SESSION_RX = [
    ("set", re.compile(r"(?is)^\s*(set|reset)\s+(?!local\b|constraints\b|transaction\b)")),
    ("temp_object", re.compile(r"(?is)^\s*create\s+(or\s+replace\s+)?(local\s+|global\s+)?"
                               r"temp(orary)?\b")),
    ("prepare", re.compile(r"(?is)^\s*prepare\b")),
    ("load", re.compile(r"(?is)^\s*load\b")),
    ("listen", re.compile(r"(?is)^\s*listen\b")),
    ("cursor", re.compile(r"(?is)^\s*declare\b")),
]


def session_flags(sc: Script, run_first: int, steps: list) -> list:
    """Static hints that the statements before the first added one leave session state.
    They are steps in the same psql session as the judged ones (as in pg_regress), so the
    state is kept; the flags are recorded so this can be checked."""
    flags = set()
    depth = 0
    for u in sc.units:
        if u.last >= run_first:
            break
        if u.kind == "meta":
            for name, args in u.meta:
                if name in ("set", "getenv") and args and not args.startswith("ECHO"):
                    flags.add("psql_variable")
            continue
        t = unit_text(sc.lines, u)
        t = re.sub(r"(?s)/\*.*?\*/", " ", re.sub(r"(?m)--.*$", "", t))
        for tag, rx in _SESSION_RX:
            if rx.search(t):
                flags.add(tag)
        if re.match(r"(?is)^\s*(begin|start\s+transaction)\b(?!\s+atomic)", t):
            depth = 1
        elif re.match(r"(?is)^\s*(commit|rollback|end|abort)\b", t):
            depth = 0
        if u.meta and any(n == "gset" for n, _ in u.meta):
            flags.add("psql_variable")
    if depth:
        flags.add("open_transaction")
    return sorted(flags)


# ===================================================================== schedule setup (v2)
SCHEDULE_PATH = "src/test/regress/parallel_schedule"
CORE_SQL_DIR = "src/test/regress/sql"
TEST_SETUP = CORE_SQL_DIR + "/test_setup.sql"
_DEPENDS = re.compile(r"^#\s*(\S+)\s+depends on\s+(.+)$")
_DEPENDS_CUT = re.compile(r"\band cannot\b|;|\bbecause\b")
_TEST_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]*$")


def _depends_rhs(rhs: str) -> list:
    """The test names of a 'depends on' right-hand side: cut at 'and cannot', ';' or
    'because', split on commas and 'and'."""
    rhs = _DEPENDS_CUT.split(rhs, 1)[0]
    out = []
    for part in re.split(r",|\band\b", rhs):
        name = part.strip().rstrip(".")
        if name:
            out.append(name)
    return out


def parse_schedule(text: str) -> tuple:
    """(groups, deps): groups = [[test, ...], ...] in schedule order (one per 'test:' line);
    deps = {test: [test, ...]} from the schedule's own '# X depends on ...' comments."""
    groups, deps = [], {}
    for line in text.splitlines():
        line = line.strip()
        m = _DEPENDS.match(line)
        if m:
            deps.setdefault(m.group(1), [])
            for d in _depends_rhs(m.group(2)):
                if d not in deps[m.group(1)]:
                    deps[m.group(1)].append(d)
            continue
        if line.startswith("test:"):
            groups.append(line[len("test:"):].split())
    return groups, deps


def _meson_regress(text: str) -> list | None:
    """The 'regress': {'sql': [...]} list of a contrib meson.build, or None."""
    m = re.search(r"'regress'\s*:\s*\{(.*?)\}", text, re.S)
    if not m:
        return None
    mm = re.search(r"'sql'\s*:\s*\[(.*?)\]", m.group(1), re.S)
    return re.findall(r"'([^']+)'", mm.group(1)) if mm else None


def contrib_regress_order(src: str, sha: str, mod: str) -> list:
    """REGRESS of contrib/<mod>/Makefile intersected with the meson regress order (meson
    order; the Makefile order when there is no meson list)."""
    mk = _contrib_info(src, sha, mod)["regress"]
    meson = _meson_regress(file_at(src, sha, f"contrib/{mod}/meson.build") or "")
    if meson is None:
        return list(mk)
    return [t for t in meson if t in mk]


def _strip_sql_comments(text: str) -> str:
    return re.sub(r"(?s)/\*.*?\*/", " ", re.sub(r"--[^\n]*", "", text))


def _ext_rx(mod: str, verbs: str) -> re.Pattern:
    return re.compile(rf"(?i)\b({verbs})\s+extension\s+(?:if\s+(?:not\s+)?exists\s+)?"
                      rf"\"?{re.escape(mod)}\"?(?![A-Za-z0-9_])")


def creates_extension_first(text: str, mod: str) -> bool:
    """The first CREATE/ALTER/DROP EXTENSION <mod> of the text (comments stripped) is a
    CREATE."""
    m = _ext_rx(mod, "create|alter|drop").search(_strip_sql_comments(text))
    return bool(m) and m.group(1).lower() == "create"


def schedule_setup(src: str, sha: str, test: str) -> list | None:
    """The setup files (repo paths, run order) that pg_regress runs before ``test`` at
    ``sha`` and the test depends on; None = NOT_EXPRESSIBLE (a named dependency has no file).

    Core (src/test/regress/sql/<t>.sql): test_setup.sql + the transitive closure of
    parallel_schedule's own 'depends on' comments, only from groups strictly earlier than the
    dependent test's group, in schedule order, one item per file (never the full prefix).
    Contrib (contrib/<mod>/sql/<t>.sql): when <mod>.control exists and the test does not
    create the extension first, the earliest earlier REGRESS file with CREATE EXTENSION <mod>
    (REGRESS order = Makefile intersected with meson); else []."""
    cm = CONTRIB_SQL.match(test)
    if cm:
        mod, name = cm.group(1), cm.group(2)
        if file_at(src, sha, f"contrib/{mod}/{mod}.control") is None:
            return []
        text = file_at(src, sha, test) or ""
        if creates_extension_first(text, mod):
            return []
        order = contrib_regress_order(src, sha, mod)
        if name not in order:
            return []
        rx = _ext_rx(mod, "create")
        for t in order[:order.index(name)]:
            path = f"contrib/{mod}/sql/{t}.sql"
            body = file_at(src, sha, path)
            if body is None:
                return None
            if rx.search(_strip_sql_comments(body)):
                return [path]
        return []
    m = CORE_SQL.match(test)
    if not m:
        raise ValueError(f"not a core or contrib sql test: {test}")
    name = m.group(1)
    if name == "test_setup":
        return []
    groups, deps = parse_schedule(file_at(src, sha, SCHEDULE_PATH) or "")
    where = {}
    for gi, g in enumerate(groups):
        for pi, t in enumerate(g):
            where.setdefault(t, (gi, pi))
    if name not in where:
        return [TEST_SETUP]
    need, todo = set(), [name]
    while todo:
        t = todo.pop()
        for d in deps.get(t, []):
            if not _TEST_NAME.match(d):
                return None
            if d not in where:
                return None              # named dependency absent from the schedule
            if where[d][0] < where[t][0] and d not in need and d != "test_setup":
                need.add(d)
                todo.append(d)
    files = [TEST_SETUP]
    for d in sorted(need, key=lambda x: where[x]):
        path = f"{CORE_SQL_DIR}/{d}.sql"
        if file_at(src, sha, path) is None:
            return None                  # e.g. a generated test with no sql/ file
        files.append(path)
    return files


# ===================================================================== selection
def universe(src: str, ref: str) -> tuple:
    tip = git(src, "rev-parse", ref).strip()
    shas = git(src, "log", f"--since={SINCE}", "--grep=Reported-by", "--format=%H", tip,
               "--", *UNIVERSE_PATHS).split()
    return tip, shas


def _rank(sha: str) -> str:
    return hashlib.sha256(sha.encode()).hexdigest()


def sample(eligible: list, k: int = SAMPLE_SIZE) -> list:
    """eligible: [(sha, stratum)]. Within a stratum, order by sha256(full sha hex);
    strata in name order; round-robin until k."""
    strata: dict[str, list] = {}
    for sha, st in eligible:
        strata.setdefault(st, []).append(sha)
    for st in strata:
        strata[st].sort(key=_rank)
    picked, r = [], 0
    names = sorted(strata)
    while len(picked) < k and any(len(strata[n]) > r for n in names):
        for n in names:
            if len(strata[n]) > r and len(picked) < k:
                picked.append((strata[n][r], n))
        r += 1
    return picked


ALGORITHM = {
    "universe": "git log --since=%s --grep=Reported-by --format=%%H <ref> -- %s"
                % (SINCE, " ".join(UNIVERSE_PATHS)),
    "exclusions": "static, from diff/message/files at F and F^ only, before any run; "
                  "every applicable reason is listed, the first in 'order' is counted",
    "order": EXCLUSION_ORDER,
    "primary_test": "the regress/contrib sql file with the most added code lines "
                    "(non-blank, not a -- comment), ties by path",
    "stratum": "family of the primary test file (core_families regexes in order, "
               "contrib_families by module; fallback core-other / contrib-other)",
    "sample": "strata in name order; inside a stratum sha256(full sha hex) ascending; "
              "round-robin across strata until %d" % SAMPLE_SIZE,
    "core_families": CORE_FAMILIES,
    "contrib_families": {k: sorted(v) for k, v in CONTRIB_FAMILIES.items()},
    "meta_commands": "pg_claim_gate/psqlguard.py check(mode='regress') on every backslash "
                     "command up to the last judged step, then check_reproducer(mode='regress')"
                     " on the claim's setup + steps with COPY data lines blanked "
                     "(runner_guard_rejects); sample rows record the guard's verdict on the "
                     "unblanked text as runner_guard (not an exclusion)",
    "psqlguard_sha256": guard_digest(),
    "copy_from_stdin": "a COPY FROM STDIN reads data up to \\. unless the expected file at F "
                       "shows an ERROR right after its echo followed by the next input lines "
                       "echoed (it failed before CopyInResponse); decided COPY by COPY",
    "external_library": {"contrib": EXTERNAL_LIB_CONTRIB, "core": EXTERNAL_LIB_CORE},
    "claim_layout": "v2: setup = schedule_setup(F, test): for core tests test_setup.sql at "
                    "F plus the transitive closure of parallel_schedule's own '# X depends "
                    "on ...' comments (rhs split on commas and 'and', cut at 'and cannot', "
                    "';' or 'because'), only from groups strictly earlier than the dependent "
                    "test's group, in schedule order, one item per file, never the full "
                    "prefix; for contrib tests, when <mod>.control exists at F and the test's "
                    "first CREATE/ALTER/DROP EXTENSION <mod> is not a CREATE, the earliest "
                    "earlier REGRESS file (Makefile REGRESS intersected with the meson "
                    "regress order) with CREATE EXTENSION <mod>, else []; each setup item is "
                    "its own psql session, as pg_regress runs each test file; a setup item "
                    "the runner guard refuses, or a named dependency with no sql file, gives "
                    "NOT_EXPRESSIBLE(schedule_dependency_unexpressible), applied after "
                    "sampling; create_index is not a default dependency; steps = every "
                    "statement group of the F test file from line 1 to the last added "
                    "statement (one psql session, as pg_regress runs a test file); "
                    "oracle.blocks = the expected block of every echoed step, judged only "
                    "for the added statements",
}
CLAIM_LAYOUT_V1 = ("setup = [test_setup.sql at F] for core tests (its own session, as "
                   "pg_regress runs it), [] for contrib; steps = every statement group of "
                   "the F test file from line 1 to the last added statement (one psql "
                   "session, as pg_regress runs a test file); oracle.blocks = the expected "
                   "block of every echoed step, judged only for the added statements")


def sample_row(i: int, sha: str, st: str, a: Analysis) -> dict:
    """One sample row (the k1-selection/v0 shape; k1e2 core_contrib rows keep it)."""
    return {"rank": i, "sha": sha, "sha12": sha[:12], "date": a.date,
            "subject": a.subject, "test_file": a.test_path,
            "other_test_files": a.other_tests, "stratum": st,
            "contrib": bool(CONTRIB_SQL.match(a.test_path)),
            "expected_file": a.case["expected_file"],
            "expected_choice": a.case["expected_why"],
            "steps": len(a.case["steps"]),
            "judged_blocks": sum(b["judged"] for b in a.case["blocks"]),
            "context_blocks": sum(not b["judged"] for b in a.case["blocks"]),
            "unechoed_steps": len(a.case["unechoed_steps"]),
            "session_flags": a.case["flags"],
            "runner_guard": a.case["runner_guard"]}


def first_reason(a: Analysis) -> tuple | None:
    """The counted exclusion (first in EXCLUSION_ORDER), or None when eligible."""
    if not a.excluded:
        return None
    return sorted(a.excluded, key=lambda r: EXCLUSION_ORDER.index(r[0]))[0]


def classify(shas: list, analyses: dict) -> tuple:
    """(counts, excluded cases, eligible [(sha, stratum)]) in universe order."""
    counts: dict[str, int] = {}
    excl = []
    eligible = []
    for sha in shas:
        a = analyses[sha]
        if a.excluded:
            reasons = sorted(a.excluded, key=lambda r: EXCLUSION_ORDER.index(r[0]))
            counts[reasons[0][0]] = counts.get(reasons[0][0], 0) + 1
            excl.append({"sha": sha, "subject": a.subject, "reason": reasons[0][0],
                         "detail": reasons[0][1],
                         "all_reasons": [f"{r}: {d}" for r, d in reasons]})
        else:
            eligible.append((sha, family(a.test_path)))
    return counts, excl, eligible


def build_selection(src: str, ref: str) -> tuple[dict, dict]:
    tip, shas = universe(src, ref)
    analyses = {}
    for sha in shas:
        analyses[sha] = analyse(src, sha)
    counts, excl, eligible = classify(shas, analyses)
    picked = sample(eligible)
    strata_sizes: dict[str, int] = {}
    for _sha, st in eligible:
        strata_sizes[st] = strata_sizes.get(st, 0) + 1
    rows = [sample_row(i, sha, st, analyses[sha]) for i, (sha, st) in enumerate(picked)]
    sel = {
        "schema": "pg_claim_gate/k1-selection/v0",
        "universe": {"src": "postgresql full clone", "ref": tip, "since": SINCE,
                     "paths": UNIVERSE_PATHS, "count": len(shas), "shas": shas},
        "algorithm": ALGORITHM,
        "exclusions": {"counts": {r: counts[r] for r in EXCLUSION_ORDER if r in counts},
                       "total": len(excl), "cases": excl},
        "eligible": {"count": len(eligible), "strata": dict(sorted(strata_sizes.items()))},
        "sample": rows,
        "sample_contrib": sum(r["contrib"] for r in rows),
    }
    return sel, analyses


def dump(obj) -> bytes:
    return (json.dumps(obj, indent=1, ensure_ascii=False, sort_keys=False) + "\n").encode()


def last_registration(path: str | None = None) -> dict | None:
    """The last line of registrations.log: utc, sha256, psqlguard sha256, reason."""
    try:
        with open(path or REGISTRATIONS_PATH, encoding="utf-8") as f:
            rows = [x.rstrip("\n").split("\t") for x in f if x.strip() and x[0] != "#"]
    except FileNotFoundError:
        return None
    if not rows:
        return None
    utc, sha, guard, reason = rows[-1][:3] + ["\t".join(rows[-1][3:])]
    return {"utc": utc, "sha256": sha, "psqlguard_sha256": guard, "reason": reason}


def register(sha256: str, guard_sha256: str, reason: str, path: str | None = None) -> str:
    """Append one registration line (tab-separated) and return it."""
    import datetime
    if not reason or "\n" in reason or "\t" in reason:
        raise ValueError("a registration needs a one-line reason without tabs")
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    line = f"{utc}\t{sha256}\t{guard_sha256}\t{reason}\n"
    path = path or REGISTRATIONS_PATH
    new = not os.path.exists(path)
    with open(path, "a", encoding="utf-8") as f:
        if new:
            f.write("# utc\tselection.json sha256\tpsqlguard.py sha256\treason\n")
        f.write(line)
    return line


# ===================================================================== K1e2 (calib/k1e2/)
K1E2_DIR = os.path.join(HERE, "k1e2")
K1E2_SELECTION = os.path.join(K1E2_DIR, "selection.json")
K1E2_REGISTRATIONS = os.path.join(K1E2_DIR, "registrations.log")
K1E2_CASES = os.path.join(K1E2_DIR, "cases")
PARENT_SHA256 = "de1e8dc7626b21ddf4ffcbe0be7d8bdb0a0ca207091c68d43c1c3b50d514ec05"
PARENT_UTC = "2026-11-05T06:47:02Z"        # its line in calib/k1/registrations.log
PARENT_PREFIX = 56
K1E2_CORE_N = 128                          # D1: N = 128 core/contrib + 17 isolation
K1E2_ISOLATION_N = 17
GRID_SINCE = "2023-01-01T00:00:00+00:00"
GRID_W = 1024
GRID_MIN_LAST = 64
NE_SCHEDULE = "schedule_dependency_unexpressible"
BISECT_PROTOCOL = (
    "inverse bisect from F only (design-e2 7.3): t = idx(F) on the grid; block "
    "k = floor((t - 1) / W), W = 1024; window lo = k*W, hi = min((k+1)*W, last); a last block "
    "shorter than 64 merges with the previous one; the bisect gets the claim with "
    "claimed.fixed_by removed and the two bounds only; F-free bound moves; cap 16 steps; "
    "outcomes EXACT, OFF(signed distance, subject), AMBIGUOUS, BUDGET, STOPPED "
    "(BOUNDS_INVALID and ABORTED outside the denominator); set = cases whose two-point "
    "fixed_by is CONFIRMED under claim layout v2, the rest listed with their two-point status; "
    "Wilson95 over cases, block-bootstrap95 (resample blocks, 10000 draws, seed 0) and a "
    "per-block table; sensitivity: a 16-case subset (sha256 rank) with a per-case window, "
    "offset a = 1 + int(sha256(F)) mod 1023, no sharing; no top-up sampling after results "
    "are seen: if fewer than 100 cases are bisect-decided, the report says so (D1)")


def eligibility_mismatches(parent: dict, analyses: dict) -> list:
    """Every universe commit whose counted exclusion (or eligibility) differs from the parent
    selection, plus a strata entry when the eligible strata sizes differ. [] = none."""
    was = {c["sha"]: c["reason"] for c in parent["exclusions"]["cases"]}
    out = []
    for sha in parent["universe"]["shas"]:
        a = analyses.get(sha)
        if a is None:
            out.append({"sha": sha, "parent": was.get(sha), "now": "not analysed"})
            continue
        r = first_reason(a)
        now = r[0] if r else None
        if now != was.get(sha):
            out.append({"sha": sha, "parent": was.get(sha), "now": now})
    _c, _e, eligible = classify([x for x in parent["universe"]["shas"] if x in analyses],
                                analyses)
    sizes: dict[str, int] = {}
    for _sha, st in eligible:
        sizes[st] = sizes.get(st, 0) + 1
    if dict(sorted(sizes.items())) != parent["eligible"]["strata"]:
        out.append({"strata": {"parent": parent["eligible"]["strata"],
                               "now": dict(sorted(sizes.items()))}})
    return out


def claim_prefix(src: str, a: Analysis) -> tuple:
    """Claim layout v3 (round r18, hard/r18/design-v3.md): (setup_files, prefix, None) or
    (None, None, (reason, detail)). A core test that is in the parallel_schedule at F (and is
    not test_setup) gets no setup and prefix {"schedule": "parallel_schedule", "before": <t>}:
    the runner replays every earlier group as pg_regress runs it. Everything else keeps layout
    v2's setup (claim_setup): contrib tests, test_setup, a core test outside the schedule."""
    m = CORE_SQL.match(a.test_path)
    if m and m.group(1) != "test_setup":
        groups, _deps = parse_schedule(file_at(src, a.sha, SCHEDULE_PATH) or "")
        if any(m.group(1) in g for g in groups):
            return [], {"schedule": "parallel_schedule", "before": m.group(1)}, None
    files, why = claim_setup(src, a)
    return files, None, why


def claim_setup(src: str, a: Analysis) -> tuple:
    """(setup_files, None) or (None, (reason, detail)) for a sampled case under layout v2."""
    files = schedule_setup(src, a.sha, a.test_path)
    if files is None:
        return None, (NE_SCHEDULE, "a named schedule dependency has no sql file at F")
    texts = [file_at(src, a.sha, f) for f in files]
    g = psqlguard.check_reproducer({"setup": texts, "steps": []}, mode="regress")
    if not g.ok:
        return None, (NE_SCHEDULE, f"runner guard refuses a setup file: {g.reason}")
    return files, None


def grid_record(src: str, tip: str) -> tuple:
    """The registered grid: root = first first-parent commit of tip committed on/after
    GRID_SINCE; shas = rev-list --first-parent --reverse root..tip with root prepended."""
    first = git(src, "rev-list", "--first-parent", "--reverse", f"--since={GRID_SINCE}",
                tip).split()
    root = first[0]
    shas = [root] + git(src, "rev-list", "--first-parent", "--reverse",
                        f"{root}..{tip}").split()
    return {"root": root, "tip": tip, "since": GRID_SINCE, "W": GRID_W,
            "min_last": GRID_MIN_LAST, "count": len(shas),
            "sha256": hashlib.sha256(("\n".join(shas) + "\n").encode()).hexdigest(),
            "sha256_of": "the grid shas, oldest first, one 40-hex sha per line, each line "
                         "ending in a newline"}, shas


def harness_digest() -> dict:
    """sha256 over the harness files that decide the claims (pg_claim_gate/*.py and this
    builder): one 'sha256  path' line per file, sorted by path."""
    files = sorted(["calib/k1_build.py"] + [
        "pg_claim_gate/" + f for f in os.listdir(os.path.join(ROOT, "pg_claim_gate"))
        if f.endswith(".py")])
    lines = []
    for f in files:
        with open(os.path.join(ROOT, f), "rb") as fh:
            lines.append(f"{hashlib.sha256(fh.read()).hexdigest()}  {f}\n")
    return {"sha256": hashlib.sha256("".join(lines).encode()).hexdigest(),
            "files": len(files), "of": "pg_claim_gate/*.py + calib/k1_build.py, "
                                       "'sha256  path' lines sorted by path"}


def _isolation_specs(src: str, sha: str) -> list:
    numstat = git(src, "show", "--numstat", "--format=", "--no-renames", sha)
    out = []
    for line in numstat.splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and ISOLATION.match(parts[2]) and parts[0] not in ("-", "0"):
            out.append(parts[2])
    return out


def load_parent(path: str | None = None) -> tuple:
    """(bytes, dict) of calib/k1/selection.json, refused unless its sha256 is PARENT_SHA256."""
    with open(path or SELECTION_PATH, "rb") as f:
        data = f.read()
    got = hashlib.sha256(data).hexdigest()
    if got != PARENT_SHA256:
        raise SystemExit(f"parent selection sha256 {got} != {PARENT_SHA256}: abort")
    return data, json.loads(data)


def build_k1e2(src: str, parent_path: str | None = None) -> tuple:
    """(selection, analyses, setups) for calib/k1e2/. Build-time assertions (SystemExit):
    the parent's sha256, the same universe, 0 eligibility mismatches, core_contrib[0:56] equal
    to the parent sample field by field, and exactly 17 isolation cases."""
    _data, parent = load_parent(parent_path)
    tip, shas = universe(src, parent["universe"]["ref"])
    if tip != parent["universe"]["ref"] or shas != parent["universe"]["shas"]:
        raise SystemExit("universe differs from the parent selection: abort")
    analyses = {sha: analyse(src, sha) for sha in shas}
    mism = eligibility_mismatches(parent, analyses)
    if mism:
        raise SystemExit(f"{len(mism)} eligibility mismatches against the parent: {mism[:3]}")
    counts, excl, eligible = classify(shas, analyses)
    picked = sample(eligible, K1E2_CORE_N)
    core = [sample_row(i, sha, st, analyses[sha]) for i, (sha, st) in enumerate(picked)]
    if core[:PARENT_PREFIX] != parent["sample"]:
        bad = [i for i, (x, y) in enumerate(zip(core, parent["sample"])) if x != y]
        raise SystemExit(f"core_contrib[0:{PARENT_PREFIX}] differs from the parent at rows "
                         f"{bad[:8]}: abort")
    iso_shas = sorted((sha for sha in shas if (first_reason(analyses[sha]) or ("",))[0]
                       == "isolation_only"), key=_rank)
    if len(iso_shas) != K1E2_ISOLATION_N:
        raise SystemExit(f"{len(iso_shas)} isolation_only cases, expected "
                         f"{K1E2_ISOLATION_N}: abort")
    iso = []
    for i, sha in enumerate(iso_shas):
        a = analyses[sha]
        iso.append({"rank": K1E2_CORE_N + i, "sha": sha, "sha12": sha[:12], "date": a.date,
                    "subject": a.subject, "block": "isolation", "rank_sha256": _rank(sha),
                    "spec_files": _isolation_specs(src, sha),
                    "parent_exclusion": "isolation_only"})
    setups, ne = {}, []
    for r in core:
        files, why = claim_setup(src, analyses[r["sha"]])
        setups[r["sha12"]] = files
        if why:
            ne.append({"sha12": r["sha12"], "reason": why[0], "detail": why[1]})
    grid, gshas = grid_record(src, tip)
    on = set(gshas)
    off = [r["sha12"] for r in core + iso if r["sha"] not in on]
    grid["sample_off_grid"] = off
    strata_sizes: dict[str, int] = {}
    for _sha, st in eligible:
        strata_sizes[st] = strata_sizes.get(st, 0) + 1
    algo = dict(ALGORITHM)
    algo["sample"] = ("core_contrib = sample(eligible, %d): strata in name order; inside a "
                      "stratum sha256(full sha hex) ascending; round-robin across strata; "
                      "rows [0:%d] equal the parent sample field by field (build-time "
                      "assertion)" % (K1E2_CORE_N, PARENT_PREFIX))
    algo["isolation"] = ("all %d isolation_only exclusions of the universe, ordered by "
                         "sha256(full sha hex) ascending, appended after core_contrib with "
                         "ranks %d..%d; never a stratum (a stratum would reorder the "
                         "round-robin)" % (K1E2_ISOLATION_N, K1E2_CORE_N,
                                           K1E2_CORE_N + K1E2_ISOLATION_N - 1))
    algo["n"] = ("D1: N = %d core/contrib + %d isolation; no top-up sampling after results "
                 "are seen" % (K1E2_CORE_N, K1E2_ISOLATION_N))
    sel = {
        "schema": "pg_claim_gate/k1-selection/v1",
        "parent": {"path": "calib/k1/selection.json", "sha256": PARENT_SHA256,
                   "utc": PARENT_UTC, "prefix": PARENT_PREFIX,
                   "prefix_assertion": "core_contrib[0:%d] == parent.sample, field by field: "
                                       "held at build time" % PARENT_PREFIX,
                   "psqlguard_sha256": parent["algorithm"]["psqlguard_sha256"]},
        "universe": parent["universe"],
        "algorithm": algo,
        "eligibility_check": {"analysed": len(shas), "mismatches": len(mism),
                              "against": "parent first exclusion reason per commit and "
                                         "eligible strata sizes",
                              "psqlguard_sha256_parent":
                                  parent["algorithm"]["psqlguard_sha256"],
                              "psqlguard_sha256_now": guard_digest()},
        "exclusions": {"counts": {r: counts[r] for r in EXCLUSION_ORDER if r in counts},
                       "total": len(excl), "cases": excl},
        "eligible": {"count": len(eligible), "strata": dict(sorted(strata_sizes.items()))},
        "core_contrib": core,
        "isolation": iso,
        "claim_setup": setups,
        "not_expressible_after_sampling": ne,
        "grid": grid,
        "bisect_protocol": BISECT_PROTOCOL,
        "harness": harness_digest(),
        "psqlguard_sha256": guard_digest(),
    }
    return sel, analyses, setups


def k1e2_rows(sel: dict) -> list:
    """Every registered row of a k1-selection (v0: sample; v1: core_contrib + isolation)."""
    if "sample" in sel:
        return list(sel["sample"])
    return list(sel["core_contrib"]) + list(sel["isolation"])


def write_cases_k1e2(src: str, sel: dict, analyses: dict | None, selection_sha256: str,
                     cases_dir: str | None = None) -> list:
    """Layout v2 claims for every expressible core_contrib row; isolation claims are not
    written here (kind isolation, a later writer)."""
    d = cases_dir or K1E2_CASES
    schema = load_schema()
    os.makedirs(d, exist_ok=True)
    ne = {x["sha12"] for x in sel["not_expressible_after_sampling"]}
    keep = {r["sha12"] + ".json" for r in sel["core_contrib"] if r["sha12"] not in ne}
    for f in sorted(os.listdir(d)):
        if f.endswith(".json") and f not in keep:
            os.remove(os.path.join(d, f))
    written = []
    for row in sel["core_contrib"]:
        if row["sha12"] in ne:
            continue
        a = analyses[row["sha"]] if analyses else analyse(src, row["sha"])
        if a.case is None or a.excluded:
            raise SystemExit(f"{row['sha12']}: no longer eligible: {a.excluded}")
        claim = make_claim(src, a, selection_sha256, sel["claim_setup"][row["sha12"]])
        errs = validate(claim, schema)
        if errs:
            raise SystemExit(f"{row['sha12']}: claim invalid: {errs[:5]}")
        path = os.path.join(d, f"{row['sha12']}.json")
        with open(path, "wb") as f:
            f.write(dump(claim))
        written.append(path)
    return written


def main_k1e2(src: str, reason: str) -> int:
    sel, analyses, _ = build_k1e2(src)
    data = dump(sel)
    digest = hashlib.sha256(data).hexdigest()
    last = last_registration(K1E2_REGISTRATIONS)
    changed = last is None or last["sha256"] != digest
    if changed and not reason:
        print(f"k1e2 selection.json sha256 {digest} differs from the last registration "
              f"({last['sha256'] if last else 'none'}): pass --reason; nothing written",
              file=sys.stderr)
        return 2
    os.makedirs(K1E2_DIR, exist_ok=True)
    with open(K1E2_SELECTION, "wb") as f:
        f.write(data)
    if changed:
        if last is None:
            reason = (f"parent calib/k1/selection.json sha256 {PARENT_SHA256} ({PARENT_UTC}); "
                      f"prefix assertion core_contrib[0:{PARENT_PREFIX}] == parent sample "
                      f"field by field held; {reason}")
        sys.stdout.write("registered " + register(digest, sel["psqlguard_sha256"], reason,
                                                  K1E2_REGISTRATIONS))
    written = write_cases_k1e2(src, sel, analyses, digest)
    print(f"k1e2 selection.json sha256 {digest}")
    print(f"core_contrib {len(sel['core_contrib'])} isolation {len(sel['isolation'])} "
          f"not_expressible_after_sampling {len(sel['not_expressible_after_sampling'])} "
          f"claims {len(written)} grid {sel['grid']['count']} "
          f"off_grid {len(sel['grid']['sample_off_grid'])}")
    return 0


# ===================================================================== claims
def reproducer(src: str, sha: str, test_path: str, c: dict,
               setup_files: list | None = None, prefix: dict | None = None) -> dict:
    """setup_files None: claim layout v1 (test_setup.sql for core, [] for contrib, the
    calib/k1 claims); a list: layout v2, one setup item (its own psql session) per file."""
    cm = CONTRIB_SQL.match(test_path)
    setup = []
    if setup_files is not None:
        setup = [file_at(src, sha, f) for f in setup_files]
    elif not cm:
        # its own psql session, as pg_regress runs test_setup as a test of its own
        setup.append(file_at(src, sha, "src/test/regress/sql/test_setup.sql"))
    rep = {"kind": "sql", "mode": "regress", "setup": setup, "setup_policy": "record",
           "steps": c["steps"]}
    if prefix is not None:
        rep["prefix"] = dict(prefix)
    if cm:
        info = c["contrib"]
        exts = [cm.group(1)] + [e.split("/", 1)[1] for e in info["extra_install"]
                                if e.startswith("contrib/")]
        rep["extensions"] = list(dict.fromkeys(exts))
        if info["settings"]:
            rep["settings"] = info["settings"]
    return rep


def make_claim(src: str, a: Analysis, selection_sha256: str = "",
               setup_files: list | None = None, layout: str = "",
               prefix: dict | None = None) -> dict:
    """layout "" = v1 (setup_files None) or v2 (a list); "v3" with setup_files and prefix
    from claim_prefix."""
    c = a.case
    cm = CONTRIB_SQL.match(a.test_path)
    rep = reproducer(src, a.sha, a.test_path, c, setup_files, prefix)
    lay = layout or ("v2" if setup_files is not None else "v1")
    prov = []
    if setup_files is not None:
        for k, f in enumerate(setup_files):
            prov.append({"part": "setup", "index": k, "extractor_added": True,
                         "reason": f"regress harness (claim layout {lay}): {f} at F "
                                   "(pg_regress runs it before the test, which depends on "
                                   "it)"})
    elif not cm:
        prov.append({"part": "setup", "index": 0, "extractor_added": True,
                     "reason": "regress harness: src/test/regress/sql/test_setup.sql at F "
                               "(the parallel schedule runs it before every test)"})
    for p in c["provenance"]:
        prov.append(p)
    notes = {"test_file": a.test_path, "expected_file": c["expected_file"],
             "expected_choice": c["expected_why"],
             "database": "contrib_regression" if cm else "regression",
             "steps_lines": [1, c["run_last"]], "first_judged_line": c["run_first"],
             "judged_steps": c["added_groups"], "session_flags": c["flags"],
             "unechoed_steps": c["unechoed_steps"],
             "other_test_files": a.other_tests,
             "copy_without_data": c["copy_without_data"],
             "runner_guard": c["runner_guard"]}
    if selection_sha256:
        notes["selection_sha256"] = selection_sha256
    if setup_files is not None:
        notes["claim_layout"] = lay
        notes["setup_files"] = list(setup_files)
    if cm and c["contrib"]["load_extension"]:
        notes["load_extension"] = c["contrib"]["load_extension"]
    return {
        "schema": "pg_claim_gate/claim/v0",
        "id": f"k1-{a.sha[:12]}",
        "source": {"kind": "git", "commit": a.sha, "date": a.date},
        "disclosed_ai": "unknown",
        "title": a.subject,
        "reproducer": rep,
        "oracle": {"kind": "output", "match": "correct", "compare": "regress",
                   "blocks": c["blocks"]},
        "claimed": {"fixed_by": a.sha, "affected_branches": []},
        "provenance": prov,
        "notes": json.dumps(notes, sort_keys=True),
    }


def load_schema() -> dict:
    with open(SCHEMA_PATH, encoding="utf-8") as f:
        return json.load(f)


def write_cases(src: str, sel: dict, analyses: dict | None = None,
                selection_sha256: str = "") -> list:
    schema = load_schema()
    os.makedirs(CASES_DIR, exist_ok=True)
    keep = {r["sha12"] + ".json" for r in sel["sample"]}
    for f in sorted(os.listdir(CASES_DIR)):
        if f.endswith(".json") and f not in keep:
            os.remove(os.path.join(CASES_DIR, f))     # a claim of an older registration
    written = []
    for row in sel["sample"]:
        a = analyses[row["sha"]] if analyses else analyse(src, row["sha"])
        if a.case is None or a.excluded:
            raise SystemExit(f"{row['sha12']}: no longer eligible: {a.excluded}")
        claim = make_claim(src, a, selection_sha256)
        errs = validate(claim, schema)
        if errs:
            raise SystemExit(f"{row['sha12']}: claim invalid: {errs[:5]}")
        path = os.path.join(CASES_DIR, f"{row['sha12']}.json")
        with open(path, "wb") as f:
            f.write(dump(claim))
        written.append(path)
    return written


# ===================================================================== k1e2v3 (round r18)
# The K1e2 rows under claim layout v3 (hard/r18/design-v3.md): the SAME registered selection
# (calib/k1e2/selection.json, its last registration), claims re-extracted with claim_prefix.
# No row is added, dropped or re-chosen; a row v3 cannot express is listed with its reason.
K1E2V3_DIR = os.path.join(HERE, "k1e2v3")
K1E2V3_CASES = os.path.join(K1E2V3_DIR, "cases")
K1E2V3_REGISTRATION = os.path.join(K1E2V3_DIR, "registration.json")
K1E2V3_REGISTRATIONS = os.path.join(K1E2V3_DIR, "registrations.log")
CLAIM_LAYOUT_V3 = ("v3: for a core test in the parallel_schedule at F (not test_setup): setup = "
                   "[] and reproducer.prefix = {schedule: parallel_schedule, before: <test>}, "
                   "the runner replays every earlier group of the build's own schedule as "
                   "pg_regress runs it; every other row (contrib, test_setup, a core test "
                   "outside the schedule) keeps layout v2's setup (claim_setup); steps and "
                   "oracle are layout v2's")


def build_k1e2v3(src: str) -> tuple:
    """(registration dict, {sha12: claim bytes}) from the registered K1e2 selection."""
    with open(K1E2_SELECTION, "rb") as f:
        raw = f.read()
    digest = hashlib.sha256(raw).hexdigest()
    last = last_registration(K1E2_REGISTRATIONS)
    if last is None or last["sha256"] != digest:
        raise SystemExit(f"calib/k1e2/selection.json sha256 {digest} is not the last K1e2 "
                         f"registration ({last['sha256'] if last else 'none'})")
    sel = json.loads(raw)
    schema = load_schema()
    ne_v2 = {x["sha12"] for x in sel["not_expressible_after_sampling"]}
    claims, rows, ne = {}, [], []
    for row in sel["core_contrib"]:
        if row["sha12"] in ne_v2:
            ne.append({"sha12": row["sha12"], "rank": row["rank"],
                       "reason": "not_expressible_after_sampling under v2"})
            continue
        a = analyse(src, row["sha"])
        if a.case is None or a.excluded:
            raise SystemExit(f"{row['sha12']}: no longer eligible: {a.excluded}")
        files, prefix, why = claim_prefix(src, a)
        if why is not None:
            ne.append({"sha12": row["sha12"], "rank": row["rank"], "reason": why[0],
                       "detail": why[1]})
            continue
        claim = make_claim(src, a, digest, files, layout="v3", prefix=prefix)
        errs = validate(claim, schema)
        if errs:
            raise SystemExit(f"{row['sha12']}: claim invalid: {errs[:5]}")
        data = dump(claim)
        claims[row["sha12"]] = data
        rows.append({"rank": row["rank"], "sha12": row["sha12"],
                     "prefix_before": prefix["before"] if prefix else None,
                     "setup_files": list(files or []),
                     "sha256": hashlib.sha256(data).hexdigest()})
    reg = {"schema": "pg_claim_gate/k1e2v3-registration/v1",
           "selection": {"path": "calib/k1e2/selection.json", "sha256": digest},
           "claim_layout": CLAIM_LAYOUT_V3, "harness": harness_digest(),
           "psqlguard_sha256": guard_digest(), "claims": rows, "not_expressible": ne,
           "counts": {"rows": len(sel["core_contrib"]), "claims": len(rows),
                      "with_prefix": sum(1 for r in rows if r["prefix_before"]),
                      "not_expressible": len(ne)}}
    return reg, claims


def main_k1e2v3(src: str, reason: str) -> int:
    reg, claims = build_k1e2v3(src)
    data = dump(reg)
    digest = hashlib.sha256(data).hexdigest()
    last = last_registration(K1E2V3_REGISTRATIONS)
    changed = last is None or last["sha256"] != digest
    if changed and not reason:
        print(f"k1e2v3 registration.json sha256 {digest} differs from the last registration "
              f"({last['sha256'] if last else 'none'}): pass --reason; nothing written",
              file=sys.stderr)
        return 2
    os.makedirs(K1E2V3_CASES, exist_ok=True)
    for f in sorted(os.listdir(K1E2V3_CASES)):
        if f.endswith(".json") and f[:-5] not in claims:
            os.remove(os.path.join(K1E2V3_CASES, f))
    for s12, body in claims.items():
        with open(os.path.join(K1E2V3_CASES, f"{s12}.json"), "wb") as f:
            f.write(body)
    with open(K1E2V3_REGISTRATION, "wb") as f:
        f.write(data)
    if changed:
        sys.stdout.write("registered " + register(digest, reg["psqlguard_sha256"], reason,
                                                  K1E2V3_REGISTRATIONS))
    print(f"k1e2v3 registration.json sha256 {digest}: {json.dumps(reg['counts'])}")
    return 0


# ===================================================================== K1e2b (calib/k1e2b/)
# Round r29b (hard/r29/diseno-r29.md D, decided by Manu 2026-12-07): the D1 shortfall. The
# registered K1e2 universe gave 269 eligible fixes, 128 sampled into calib/k1e2; set B is ALL
# the other 141, so no choice is left. Same universe, eligibility and claim layout (v3) as
# k1e2v3; reported apart, never pooled with the 128. Registered before any of its runs.
K1E2B_DIR = os.path.join(HERE, "k1e2b")
K1E2B_SELECTION = os.path.join(K1E2B_DIR, "selection.json")
K1E2B_REGISTRATIONS = os.path.join(K1E2B_DIR, "registrations.log")
K1E2B_CASES = os.path.join(K1E2B_DIR, "cases")
K1E2B_REGISTRATION = os.path.join(K1E2B_DIR, "registration.json")


def build_k1e2b(src: str) -> tuple:
    """(selection, analyses) for calib/k1e2b/. Build-time assertions (SystemExit): the K1e2
    selection is its last registration; the universe is the registered one; the eligible
    count and strata equal the registered ones; every sampled row is eligible."""
    with open(K1E2_SELECTION, "rb") as f:
        raw = f.read()
    k1e2_sha = hashlib.sha256(raw).hexdigest()
    last = last_registration(K1E2_REGISTRATIONS)
    if last is None or last["sha256"] != k1e2_sha:
        raise SystemExit("calib/k1e2/selection.json is not its last registration: abort")
    k1e2 = json.loads(raw)
    tip, shas = universe(src, k1e2["universe"]["ref"])
    if tip != k1e2["universe"]["ref"] or shas != k1e2["universe"]["shas"]:
        raise SystemExit("universe differs from the registered K1e2 one: abort")
    analyses = {sha: analyse(src, sha) for sha in shas}
    _counts, _excl, eligible = classify(shas, analyses)
    strata: dict[str, int] = {}
    for _sha, st in eligible:
        strata[st] = strata.get(st, 0) + 1
    if len(eligible) != k1e2["eligible"]["count"] or \
            dict(sorted(strata.items())) != k1e2["eligible"]["strata"]:
        raise SystemExit(f"eligible {len(eligible)} {strata} differs from the registered "
                         f"K1e2 {k1e2['eligible']}: abort")
    sampled = {r["sha"] for r in k1e2["core_contrib"]}
    if not sampled <= {sha for sha, _ in eligible}:
        raise SystemExit("a sampled K1e2 row is not eligible now: abort")
    rest = [(sha, st) for sha, st in eligible if sha not in sampled]
    picked = sample(rest, len(rest))
    # not expressible as a v3 claim (claim_prefix's static rule): listed apart, before the
    # selection's digest exists, so core_contrib holds only rows that have a claim
    rows, ne, prefixes = [], [], {}
    for sha, st in picked:
        files, prefix, why = claim_prefix(src, analyses[sha])
        if why is not None:
            ne.append({"sha12": sha[:12], "reason": why[0], "detail": why[1]})
            continue
        prefixes[sha] = (files, prefix)
        rows.append(sample_row(len(rows), sha, st, analyses[sha]))
    grid, gshas = grid_record(src, tip)
    on = set(gshas)
    grid["sample_off_grid"] = [r["sha12"] for r in rows if r["sha"] not in on]
    sel = {
        "schema": "pg_claim_gate/k1-selection/v1",
        "parent": {"path": "calib/k1e2/selection.json", "sha256": k1e2_sha,
                   "relation": "set B: every eligible fix of the same universe that K1e2 did "
                               "not sample (round r29b); reported apart, never pooled"},
        "universe": k1e2["universe"],
        "algorithm": {**k1e2["algorithm"],
                      "sample": "core_contrib = every eligible commit not in "
                                "calib/k1e2 core_contrib, ordered by the K1e2 sample rule "
                                "(strata in name order, sha256 ascending, round-robin)",
                      "n": "N = %d eligible not sampled; %d not expressible as a v3 claim "
                           "listed apart; no top-up" % (len(picked), len(ne))},
        "eligible": k1e2["eligible"],
        "core_contrib": rows,
        "isolation": [],
        "claim_setup": {},
        "not_expressible_after_sampling": ne,
        "grid": grid,
        "bisect_protocol": k1e2["bisect_protocol"],
        "harness": harness_digest(),
        "psqlguard_sha256": guard_digest(),
    }
    return sel, analyses, prefixes


def build_k1e2b_claims(src: str, sel: dict, digest: str, analyses: dict,
                       prefixes: dict) -> tuple:
    """(registration dict, {sha12: claim bytes}): layout v3 claims, as build_k1e2v3."""
    schema = load_schema()
    claims, rows, ne = {}, [], list(sel["not_expressible_after_sampling"])
    for row in sel["core_contrib"]:
        a = analyses[row["sha"]]
        files, prefix = prefixes[row["sha"]]
        claim = make_claim(src, a, digest, files, layout="v3", prefix=prefix)
        errs = validate(claim, schema)
        if errs:
            raise SystemExit(f"{row['sha12']}: claim invalid: {errs[:5]}")
        data = dump(claim)
        claims[row["sha12"]] = data
        rows.append({"rank": row["rank"], "sha12": row["sha12"],
                     "prefix_before": prefix["before"] if prefix else None,
                     "setup_files": list(files or []),
                     "sha256": hashlib.sha256(data).hexdigest()})
    reg = {"schema": "pg_claim_gate/k1e2v3-registration/v1",
           "selection": {"path": "calib/k1e2b/selection.json", "sha256": digest},
           "claim_layout": CLAIM_LAYOUT_V3, "harness": harness_digest(),
           "psqlguard_sha256": guard_digest(), "claims": rows, "not_expressible": ne,
           "counts": {"rows": len(sel["core_contrib"]), "claims": len(rows),
                      "with_prefix": sum(1 for r in rows if r["prefix_before"]),
                      "not_expressible": len(ne)}}
    return reg, claims


def main_k1e2b(src: str, reason: str) -> int:
    """Registers calib/k1e2b once: refused when the directory has a selection or any run."""
    if os.path.exists(K1E2B_SELECTION) or os.path.exists(K1E2B_REGISTRATIONS):
        print("calib/k1e2b is registered already (a set is registered once)", file=sys.stderr)
        return 2
    if not reason:
        print("pass --reason (a registration needs one)", file=sys.stderr)
        return 2
    sel, analyses, prefixes = build_k1e2b(src)
    data = dump(sel)
    digest = hashlib.sha256(data).hexdigest()
    reg, claims = build_k1e2b_claims(src, sel, digest, analyses, prefixes)
    os.makedirs(K1E2B_CASES)
    with open(K1E2B_SELECTION, "wb") as f:
        f.write(data)
    for s12, body in claims.items():
        with open(os.path.join(K1E2B_CASES, f"{s12}.json"), "wb") as f:
            f.write(body)
    rdata = dump(reg)
    with open(K1E2B_REGISTRATION, "wb") as f:
        f.write(rdata)
    sys.stdout.write("registered " + register(digest, sel["psqlguard_sha256"], reason,
                                              K1E2B_REGISTRATIONS))
    sys.stdout.write("registered " + register(hashlib.sha256(rdata).hexdigest(),
                                              reg["psqlguard_sha256"],
                                              "claims of " + digest[:12] + ": " + reason,
                                              K1E2B_REGISTRATIONS))
    print(f"k1e2b: {json.dumps(reg['counts'])}; off grid {len(sel['grid']['sample_off_grid'])}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=["select", "cases", "all", "k1e2", "k1e2v3", "k1e2b"])
    ap.add_argument("--src", default=DEFAULT_SRC)
    ap.add_argument("--ref", default=DEFAULT_REF)
    ap.add_argument("--reason", default="",
                    help="why a new registration is made (required when the selection "
                         "differs from the last one in registrations.log)")
    args = ap.parse_args(argv)
    if args.cmd == "k1e2":
        return main_k1e2(args.src, args.reason)
    if args.cmd == "k1e2v3":
        return main_k1e2v3(args.src, args.reason)
    if args.cmd == "k1e2b":
        return main_k1e2b(args.src, args.reason)
    analyses = None
    if args.cmd in ("select", "all"):
        sel, analyses = build_selection(args.src, args.ref)
        data = dump(sel)
        digest = hashlib.sha256(data).hexdigest()
        last = last_registration()
        changed = last is None or last["sha256"] != digest
        if changed and not args.reason:
            print(f"selection.json sha256 {digest} differs from the last registration "
                  f"({last['sha256'] if last else 'none'}): pass --reason; nothing written",
                  file=sys.stderr)
            return 2
        os.makedirs(os.path.dirname(SELECTION_PATH), exist_ok=True)
        with open(SELECTION_PATH, "wb") as f:
            f.write(data)
        if changed:
            sys.stdout.write("registered " + register(
                digest, sel["algorithm"]["psqlguard_sha256"], args.reason))
        print(f"selection.json sha256 {digest}", flush=True)
        print(f"universe {sel['universe']['count']} excluded {sel['exclusions']['total']} "
              f"eligible {sel['eligible']['count']} sample {len(sel['sample'])} "
              f"(contrib {sel['sample_contrib']})")
        for r, n in sel["exclusions"]["counts"].items():
            print(f"  {r:34s} {n}")
    if args.cmd in ("cases", "all"):
        with open(SELECTION_PATH, "rb") as f:
            data = f.read()
        print(f"using selection.json sha256 {hashlib.sha256(data).hexdigest()}")
        sel = json.loads(data)
        written = write_cases(args.src, sel, analyses, hashlib.sha256(data).hexdigest())
        print(f"wrote {len(written)} claims to {CASES_DIR}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
