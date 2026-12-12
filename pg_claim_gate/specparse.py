# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Isolation specs on the host: parse, check, render with a nonce, split and judge the output.

Pure (stdlib only, no subprocess, no files). A port of src/test/isolation/specscanner.l,
specparse.y and the post-parse checks of isolationtester.c (check_testspec), read at
31f89191ff7b:

- Tokens (specscanner.l): the keywords notices, permutation, session, setup, step, teardown
  (exact lower case; flex's longest match makes "setupx" an identifier); identifiers
  [A-Za-z\\200-\\377_][A-Za-z\\200-\\377_0-9$]*; quoted identifiers "..." with "" for a quote
  and no newline; '#' comments to the end of the line; SQL blocks '{' ... '}' with
  [ \\t\\r\\f] trimmed after '{' and before '}' and nothing else processed: the FIRST '}' ends
  the block, so a '}' cannot be written in SQL (no escape exists); integers; , ( ) *.
- Grammar (specparse.y): setup* [teardown] session+ permutation*; session = session NAME
  [setup] step+ [teardown]; step = step NAME {sql}; permutation = permutation pstep+;
  pstep = NAME ['(' blocker {',' blocker} ')']; blocker = NAME | NAME notices INT | '*'.
- check_testspec: step names unique over all sessions; permutation steps defined; a blocker
  names a step of the same permutation in another session. These make isolationtester exit 1,
  so parse() raises SpecError for them too.

Characters >= U+0080 count as identifier characters (UTF-8 bytes are all >= 0x80). A NUL
anywhere is refused (the C scanner would cut the text there).

Output trust (design-e2 5.3). render(spec, nonce) renames every step to <name>__<nonce>. In
isolationtester's output only these lines are structure: "starting permutation: <names>"
whose every name is a renamed step, "step <renamed>: <the step's exact sql>" (optionally
followed by " <waiting ...>") and "step <renamed>: <... completed>". Every other line is data
of the current block, so NOTICE or result text that spells a structure line cannot open,
close or complete anything: a data line never equals a structure line because each line keeps
its kind. The nonce is then stripped and lines are compared after rstrip.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

from . import psqlguard

# steps: 512 by the lead decision of 2026-11-08 (vueltas-e2.md item 7, e2-nights.md G4), made
# before any night A result: the K1e2 isolation spec eval-plan-qual-trigger.spec of 8e0c252753ba
# executes 469 steps over its 39 permutations and was refused at 400. Counted as before: steps
# executed over all permutations (steps_executed), not step definitions.
LIMITS = {"sessions": 30, "permutations": 64, "steps": 512, "bytes": 256 << 10}

KEYWORDS = frozenset({"notices", "permutation", "session", "setup", "step", "teardown"})
_IDENT = re.compile(r"[A-Za-z\u0080-\U0010ffff_][A-Za-z\u0080-\U0010ffff_0-9$]*")
_SPACE = " \t\r\f"
_NONCE = re.compile(r"[A-Za-z0-9]*")
WAITING = " <waiting ...>"
COMPLETED = "<... completed>"
# Names a default-mode spec may not mention (design-e2 5.1): they reach into the server's
# test-only machinery. Matched case-insensitively anywhere in any SQL block.
DEFAULT_MODE_FORBIDDEN = ("injection_point", "pg_isolation_test_session_is_blocked")


class SpecError(ValueError):
    """The text is not a spec isolationtester would run."""


@dataclass(frozen=True)
class Step:
    session: str
    name: str
    sql: str


@dataclass(frozen=True)
class Session:
    name: str
    setup: str | None
    steps: tuple[Step, ...]
    teardown: str | None


@dataclass(frozen=True)
class Blocker:
    """'(name)': wait while that step runs; '(name notices N)': until its session got N
    notices; '(*)': PSB_ONCE."""
    step: str | None            # None for '*'
    notices: int | None = None


@dataclass(frozen=True)
class PermStep:
    name: str
    blockers: tuple[Blocker, ...] = ()


@dataclass(frozen=True)
class Spec:
    setup: tuple[str, ...]
    teardown: tuple[str, ...]           # zero or one block (opt_teardown)
    sessions: tuple[Session, ...]
    permutations: tuple[tuple[PermStep, ...], ...] | None
    source_bytes: int = field(default=0, compare=False)

    def steps(self) -> list[Step]:
        return [st for s in self.sessions for st in s.steps]


@dataclass(frozen=True)
class PermBlock:
    """One 'starting permutation' block of output (index -1: text before the first block).
    lines: (kind, text) with kind 'start', 'step' or 'data'; nonce stripped, rstripped."""
    index: int
    steps: tuple[str, ...]
    lines: tuple[tuple[str, str], ...]


# ---------------------------------------------------------------- scanner (specscanner.l)
def _tokens(text: str) -> list[tuple[str, object, int]]:
    """(kind, value, line): kind is a keyword, 'ident', 'sql', 'int' or one of , ( ) *."""
    out: list[tuple[str, object, int]] = []
    i, n, line = 0, len(text), 1
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c in _SPACE:
            i += 1
        elif c == "#":
            while i < n and text[i] not in "\n\r":
                i += 1
        elif c == '"':
            i += 1
            buf = []
            while True:
                if i >= n:
                    raise SpecError(f"unterminated quoted identifier at line {line}")
                d = text[i]
                if d == '"':
                    if text.startswith('""', i):
                        buf.append('"')
                        i += 2
                        continue
                    i += 1
                    break
                if d == "\n":
                    raise SpecError(f"unexpected newline in quoted identifier at line {line}")
                buf.append(d)
                i += 1
            out.append(("ident", "".join(buf), line))
        elif c == "{":
            i += 1
            while i < n and text[i] in _SPACE:
                i += 1
            j = text.find("}", i)
            if j < 0:
                raise SpecError(f"unterminated sql block at line {line}")
            sql = text[i:j].rstrip(_SPACE)
            out.append(("sql", sql, line))
            line += text.count("\n", i, j)
            i = j + 1
        elif c.isascii() and c.isdigit():
            m = re.compile(r"[0-9]+").match(text, i)
            v = int(m.group(0))
            if v > 2**31 - 1:
                raise SpecError(f"integer out of range at line {line}")
            out.append(("int", v, line))
            i = m.end()
        elif c in ",()*":
            out.append((c, c, line))
            i += 1
        else:
            m = _IDENT.match(text, i)
            if not m:
                raise SpecError(f"syntax error at line {line}: unexpected character {c!r}")
            w = m.group(0)
            out.append((w, w, line) if w in KEYWORDS else ("ident", w, line))
            i = m.end()
    return out


# ---------------------------------------------------------------- grammar (specparse.y)
class _P:
    def __init__(self, toks):
        self.t, self.k = toks, 0

    def peek(self) -> str:
        return self.t[self.k][0] if self.k < len(self.t) else "$end"

    def take(self, kind: str):
        if self.peek() != kind:
            where = f"line {self.t[self.k][2]}" if self.k < len(self.t) else "end of input"
            raise SpecError(f"syntax error at {where}: expected {kind}, got {self.peek()}")
        v = self.t[self.k][1]
        self.k += 1
        return v


def parse(text: str) -> Spec:
    """Parse a spec as isolationtester would (SpecError on anything it would not run)."""
    if not isinstance(text, str):
        raise SpecError("spec must be text")
    if "\0" in text:
        raise SpecError("NUL character in spec")
    p = _P(_tokens(text))
    setup = []
    while p.peek() == "setup":
        p.take("setup")
        setup.append(p.take("sql"))
    teardown = []
    if p.peek() == "teardown":
        p.take("teardown")
        teardown.append(p.take("sql"))
    sessions = []
    while True:
        p.take("session")
        name = p.take("ident")
        ssetup = steardown = None
        if p.peek() == "setup":
            p.take("setup")
            ssetup = p.take("sql")
        steps = []
        while True:
            p.take("step")
            sname = p.take("ident")
            steps.append(Step(name, sname, p.take("sql")))
            if p.peek() != "step":
                break
        if p.peek() == "teardown":
            p.take("teardown")
            steardown = p.take("sql")
        sessions.append(Session(name, ssetup, tuple(steps), steardown))
        if p.peek() != "session":
            break
    perms = []
    while p.peek() == "permutation":
        p.take("permutation")
        psteps = []
        while True:
            pname = p.take("ident")
            blockers = []
            if p.peek() == "(":
                p.take("(")
                while True:
                    if p.peek() == "*":
                        p.take("*")
                        blockers.append(Blocker(None))
                    else:
                        bname = p.take("ident")
                        if p.peek() == "notices":
                            p.take("notices")
                            blockers.append(Blocker(bname, p.take("int")))
                        else:
                            blockers.append(Blocker(bname))
                    if p.peek() != ",":
                        break
                    p.take(",")
                p.take(")")
            psteps.append(PermStep(pname, tuple(blockers)))
            if p.peek() != "ident":
                break
        perms.append(tuple(psteps))
    if p.peek() != "$end":
        p.take("$end")
    spec = Spec(tuple(setup), tuple(teardown), tuple(sessions),
                tuple(perms) if perms else None, len(text.encode("utf-8", "surrogatepass")))
    _check_testspec(spec)
    return spec


def _check_testspec(spec: Spec) -> None:
    """isolationtester.c check_testspec: every failure there is exit(1)."""
    owner: dict[str, str] = {}
    for st in spec.steps():
        if st.name in owner:
            raise SpecError(f"duplicate step name: {st.name}")
        owner[st.name] = st.session
    for perm in spec.permutations or ():
        names = {ps.name for ps in perm}
        for ps in perm:
            if ps.name not in owner:
                raise SpecError(f'undefined step "{ps.name}" specified in permutation')
        for ps in perm:
            for b in ps.blockers:
                if b.step is None:
                    continue
                if b.step not in names:
                    raise SpecError(f'undefined blocking step "{b.step}" referenced in '
                                    f'permutation step "{ps.name}"')
                if owner[b.step] == owner[ps.name]:
                    raise SpecError(f'permutation step "{ps.name}" cannot block on its own '
                                    "session")


# ---------------------------------------------------------------- render
def _name(s: str) -> str:
    m = _IDENT.fullmatch(s)
    if m and s not in KEYWORDS:
        return s
    return '"' + s.replace('"', '""') + '"'


def _block(sql: str) -> str:
    return "{" + sql + "}"


def _nonced(name: str, nonce: str) -> str:
    return f"{name}__{nonce}" if nonce else name


def _check_nonce(nonce: str) -> None:
    if not isinstance(nonce, str) or not _NONCE.fullmatch(nonce):
        raise ValueError("nonce must be [A-Za-z0-9]*")


def render(spec: Spec, nonce: str) -> str:
    """Spec text with every step renamed <name>__<nonce> (nonce "" keeps the names).
    parse(render(spec, "")) == spec."""
    _check_nonce(nonce)
    out = []
    for sql in spec.setup:
        out.append("setup " + _block(sql))
    for sql in spec.teardown:
        out.append("teardown " + _block(sql))
    for s in spec.sessions:
        out.append("session " + _name(s.name))
        if s.setup is not None:
            out.append("setup " + _block(s.setup))
        for st in s.steps:
            out.append("step " + _name(_nonced(st.name, nonce)) + " " + _block(st.sql))
        if s.teardown is not None:
            out.append("teardown " + _block(s.teardown))
    for perm in spec.permutations or ():
        items = []
        for ps in perm:
            item = _name(_nonced(ps.name, nonce))
            if ps.blockers:
                bs = []
                for b in ps.blockers:
                    if b.step is None:
                        bs.append("*")
                    elif b.notices is None:
                        bs.append(_name(_nonced(b.step, nonce)))
                    else:
                        bs.append(f"{_name(_nonced(b.step, nonce))} notices {b.notices}")
                item += "(" + ", ".join(bs) + ")"
            items.append(item)
        out.append("permutation " + " ".join(items))
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- counts and limits
def permutation_count(spec: Spec) -> int:
    """Permutations isolationtester runs: the named ones, else every interleaving of the
    sessions' step lists (multinomial)."""
    if spec.permutations is not None:
        return len(spec.permutations)
    sizes = [len(s.steps) for s in spec.sessions]
    c = math.factorial(sum(sizes))
    for k in sizes:
        c //= math.factorial(k)
    return c


def steps_executed(spec: Spec) -> int:
    """Steps isolationtester sends over the whole run (sum of permutation lengths)."""
    if spec.permutations is not None:
        return sum(len(p) for p in spec.permutations)
    return permutation_count(spec) * len(spec.steps())


def permutations(spec: Spec, cap: int = LIMITS["permutations"]) -> list[tuple[str, ...]]:
    """Step names of each permutation in run order (run_all_permutations_recurse for an
    implicit list). ValueError past `cap`."""
    if spec.permutations is not None:
        return [tuple(ps.name for ps in p) for p in spec.permutations]
    if permutation_count(spec) > cap:
        raise ValueError("too many permutations")
    out: list[tuple[str, ...]] = []
    piles = [0] * len(spec.sessions)

    def rec(acc: list[str]) -> None:
        found = False
        for i, s in enumerate(spec.sessions):
            if piles[i] < len(s.steps):
                acc.append(s.steps[piles[i]].name)
                piles[i] += 1
                rec(acc)
                piles[i] -= 1
                acc.pop()
                found = True
        if not found:
            out.append(tuple(acc))
    rec([])
    return out


def _sql_blocks(spec: Spec) -> list[tuple[str, str]]:
    out = [(f"setup[{k}]", s) for k, s in enumerate(spec.setup)]
    out += [("teardown", s) for s in spec.teardown]
    for s in spec.sessions:
        if s.setup is not None:
            out.append((f"session {s.name} setup", s.setup))
        out += [(f"step {st.name}", st.sql) for st in s.steps]
        if s.teardown is not None:
            out.append((f"session {s.name} teardown", s.teardown))
    return out




_LEX_NAMES = {"/* comment": "comment", "quoted string": "string literal",
              "quoted identifier": "quoted identifier", "dollar-quoted string": "dollar quote"}


def _sql_scan(sql: str, std: bool) -> tuple[str, int, int]:
    """Lex one SQL block as the server would (libpq sends it as is: no psql meta-commands,
    no variables). Returns (open construct at the end or "", COPY FROM STDIN statements,
    other COPY statements naming STDIN/STDOUT). Round 13 (NEW-R12-2): the tokens are the
    guard's sqltok (scan.l rules: nested comments, quote continuation, E'' / U&'' / dollar
    quotes); statement classification reuses psqlguard's lexer state (_Line._word /
    _end_statement, hence _is_copy_from_stdin)."""
    lx = psqlguard._Line(psqlguard._INITIAL, std)
    try:
        toks = psqlguard.sqltok.tokenize(sql, std=std, psql=False)
    except psqlguard.sqltok.LexError as e:
        return _LEX_NAMES.get(e.what, e.what), 0, 0
    depth = 0
    for t in toks:
        if t.kind == psqlguard.sqltok.IDENT:
            lx.paren = depth
            lx._word(t.raw)
        elif t.value == "(":
            depth += 1
        elif t.value == ")":
            depth = max(0, depth - 1)
        elif t.value == ";" and depth == 0 and lx.begin == 0:
            lx.paren = 0
            lx._end_statement()
    lx._end_statement()
    return "", lx.ncopy, lx.nmaybe


def check(spec: Spec, *, mode: str) -> psqlguard.GuardResult:
    """Refusals before running (design-e2 5.1). mode is "default" or "regress"."""
    if mode not in ("default", "regress"):
        raise ValueError(f"unknown mode {mode!r}")
    G = psqlguard.GuardResult
    if spec.source_bytes > LIMITS["bytes"]:
        return G(False, f"spec is {spec.source_bytes} bytes (limit {LIMITS['bytes']})")
    if len(spec.sessions) > LIMITS["sessions"]:
        return G(False, f"{len(spec.sessions)} sessions (limit {LIMITS['sessions']})")
    npc = permutation_count(spec)
    if npc > LIMITS["permutations"]:
        return G(False, f"{npc} permutations (limit {LIMITS['permutations']})")
    nst = steps_executed(spec)
    if nst > LIMITS["steps"]:
        return G(False, f"{nst} steps over all permutations (limit {LIMITS['steps']})")
    for where, sql in _sql_blocks(spec):
        bad = psqlguard.input_layer_problem(sql)        # round 15, before the other rules
        if bad:
            return G(False, f"{where}: SQL block {bad}: the input layer (P4)")
    for where, sql in _sql_blocks(spec):
        for std in (True, False):
            open_ctx, ncopy, nmaybe = _sql_scan(sql, std)
            if open_ctx:
                return G(False, f"{where}: SQL block ends inside an unterminated {open_ctx}"
                                " (a '}' in SQL closes the block; no escape exists)")
            if ncopy or nmaybe:
                return G(False, f"{where}: COPY FROM STDIN / TO STDOUT is not expressible in"
                                " an isolation step")
        if mode == "default":
            low = sql.lower()
            for word in DEFAULT_MODE_FORBIDDEN:
                if word in low:
                    return G(False, f"{where}: {word} is refused in default mode")
            # round 15: the same names as the server reads them (quoted, U&"..." UESCAPE,
            # E'' strings re-read), not only as written
            for _lvl, toks in psqlguard.sqltok.readings(sql)[0]:
                for t in toks:
                    if t.kind in (psqlguard.sqltok.IDENT, psqlguard.sqltok.QIDENT) and any(
                            w in t.value.lower() for w in DEFAULT_MODE_FORBIDDEN):
                        return G(False, f"{where}: {t.value[:60]!r} is refused in default mode")
    if mode == "default":
        # round 13 (NEW-R12-1): a block that can catch an error inside the server
        hits = psqlguard.catch_scan({"spec": "".join("{" + sql + "}\n"
                                                     for _w, sql in _sql_blocks(spec))})
        if hits:
            return G(False, f"the spec can catch an error inside the server ({hits[0]}): an "
                            "error a gate limit raises there is never logged (NEW-R12-1, P4)")
    return G(True, "")


def check_judge(judge, spec: Spec) -> psqlguard.GuardResult:
    """reproducer.judge_permutations: None (judge every block) or distinct indexes of
    permutations, 0-based in run order."""
    G = psqlguard.GuardResult
    if judge is None:
        return G(True, "")
    npc = permutation_count(spec)
    if (not isinstance(judge, (list, tuple)) or not judge
            or any(type(j) is not int or j < 0 or j >= npc for j in judge)
            or len(set(judge)) != len(judge)):
        return G(False, f"judge_permutations must be distinct indexes in [0, {npc})")
    return G(True, "")


# JSON Schema of the claim field (claim.schema.json reproducer.properties).
JUDGE_PERMUTATIONS_SCHEMA = {
    "type": "array", "minItems": 1, "items": {"type": "integer", "minimum": 0},
    "description": "isolation: 0-based permutation indexes judged; absent = all"}


# ---------------------------------------------------------------- output
def _lines(text: str) -> list[str]:
    ls = text.split("\n")
    if ls and ls[-1] == "":
        ls.pop()
    return ls


def split_blocks(output: str, spec: Spec, nonce: str) -> list[PermBlock]:
    """Cut isolationtester output into permutation blocks. Only nonce-carrying structure
    lines count (module docstring); the first item is the preamble (index -1)."""
    _check_nonce(nonce)
    known = {_nonced(st.name, nonce): st for st in spec.steps()}
    strip = (lambda s: s.replace("__" + nonce, "")) if nonce else (lambda s: s)
    lines = _lines(output)
    blocks: list[PermBlock] = []
    cur_steps: tuple[str, ...] = ()
    cur: list[tuple[str, str]] = []
    idx = -1
    k = 0

    def flush() -> None:
        blocks.append(PermBlock(idx, cur_steps, tuple(cur)))

    while k < len(lines):
        line = lines[k]
        if line.startswith("starting permutation:"):
            names = line[len("starting permutation:"):].split(" ")
            if (names and names[0] == "" and len(names) > 1
                    and all(nm in known for nm in names[1:])
                    and line == "starting permutation:" + "".join(" " + x for x in names[1:])):
                flush()
                idx += 1
                cur_steps = tuple(known[nm].name for nm in names[1:])
                cur = [("start", "starting permutation: " + " ".join(cur_steps))]
                k += 1
                continue
        if line.startswith("step "):
            hit = None
            if True:
                for nm, st in known.items():
                    pre = f"step {nm}: "
                    if not line.startswith(pre):
                        continue
                    if line.rstrip() == pre + COMPLETED:
                        hit = (1, [f"step {st.name}: {COMPLETED}"])
                        break
                    want = (pre + st.sql).split("\n")
                    got = [x.rstrip() for x in lines[k:k + len(want)]]
                    if len(got) != len(want):
                        continue
                    plain = [x.rstrip() for x in want]
                    wait = plain[:-1] + [(want[-1] + WAITING).rstrip()]
                    if got == plain or got == wait:
                        txt = [f"step {st.name}: " + got[0][len(pre):]] + got[1:]
                        hit = (len(want), txt)
                        break
            if hit:
                cur += [("step", t) for t in hit[1]]
                k += hit[0]
                continue
        cur.append(("data", strip(line).rstrip()))
        k += 1
    flush()
    return blocks


def _alt_key(fname: str) -> tuple:
    m = re.search(r"_(\d+)\.out$", fname)
    return (1, int(m.group(1)), fname) if m else (0, 0, fname)


JUDGE_STATES = ("match", "mismatch", "not_run", "undecided")
_ERROR_RE = re.compile(r"^(?:ERROR|FATAL|PANIC):  ")


def judge_blocks(blocks: list[PermBlock], expected: dict[str, str], *, spec: Spec,
                 judge=None) -> tuple[str, str]:
    """(state, file) for the isolation output oracle (design 5.4), state in JUDGE_STATES:
      match      the blocks equal those of expected <t>.out or of any <t>_N.out (pg_regress
                 alternatives); file is the first matching one in that order
      not_run    a judged permutation is missing from the output (isolationtester stopped
                 early); never a behaviour mismatch (E1 sql _regress keeps it not_run)
      undecided  a judged block differs and carries an ERROR/FATAL/PANIC data line that no
                 expected alternative has in that block: a step that raised (e.g. a function
                 or syntax the build lacks) is not the behaviour the claim describes, the way
                 sql _output treats an unexpected error; never REPRODUCED by mismatch
      mismatch   every judged block ran, and the difference is data alone
    judge (reproducer.judge_permutations) limits the comparison to those permutation
    indexes, else every block, preamble included, is judged (lens finding r4/e2)."""
    alts = [(f, split_blocks(expected[f], spec, "")) for f in sorted(expected, key=_alt_key)]
    got = {b.index: b for b in blocks}
    for fname, eb in alts:
        if judge is None:
            ok = [(b.index, b.steps, b.lines) for b in blocks] == \
                 [(b.index, b.steps, b.lines) for b in eb]
        else:
            want = {b.index: b for b in eb}
            ok = all(j in got and j in want and got[j].steps == want[j].steps
                     and got[j].lines == want[j].lines for j in judge)
        if ok:
            return "match", fname
    if not alts:
        return "undecided", ""
    idxs = list(judge) if judge is not None else sorted(
        {b.index for _f, eb in alts for b in eb})
    if any(j not in got for j in idxs):
        return "not_run", ""
    for j in idxs:
        err = {t for k, t in got[j].lines if k == "data" and _ERROR_RE.match(t)}
        for _f, eb in alts:
            w = {b.index: b for b in eb}.get(j)
            if w is not None:
                err -= {t for k, t in w.lines if k == "data"}
        if err:
            return "undecided", ""
    return "mismatch", ""


def compare(blocks: list[PermBlock], expected: dict[str, str], *, spec: Spec,
            judge=None) -> tuple[bool, str]:
    """(match, file): judge_blocks reduced to a bool. A caller that maps a mismatch to a
    verdict must use judge_blocks: (False, "") also covers not_run and undecided."""
    state, fname = judge_blocks(blocks, expected, spec=spec, judge=judge)
    return state == "match", fname


# ---------------------------------------------------------------- environment
def timeout_env(pg_major: int, timeout_s: float) -> dict[str, str]:
    """Step-timeout environment for isolationtester. REL_14/15 read PGISOLATIONTIMEOUT as the
    max step wait; 16+ read PG_TEST_TIMEOUT_DEFAULT and wait twice that, so it gets
    ceil(timeout_s / 2) (isolationtester.c main(), getenv)."""
    if type(pg_major) is not int or pg_major < 14:
        raise ValueError(f"isolation needs PostgreSQL 14 or later, got {pg_major!r}")
    if not (isinstance(timeout_s, (int, float)) and timeout_s > 0):
        raise ValueError("timeout_s must be > 0")
    if pg_major <= 15:
        return {"PGISOLATIONTIMEOUT": str(max(1, math.ceil(timeout_s)))}
    return {"PG_TEST_TIMEOUT_DEFAULT": str(max(1, math.ceil(timeout_s / 2)))}
