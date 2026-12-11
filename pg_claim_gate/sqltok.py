# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""A tokenizer for report SQL that follows PostgreSQL's own lexers (round 13, NEW-R12-2).

Every rule that reads report SQL for a word sequence (the steering scan, the in-server catch
scan, the oracles' equivalence rules, the isolation-spec checks) reads the TOKENS this module
returns, never text with comments or strings stripped by a regular expression: a regular
expression cannot count nested comments ('EXCEPTION /* a /* b */ */ WHEN' is one handler to
the server). The rules follow src/backend/parser/scan.l (REL_19_BETA2, line numbers of that
file below) and, with psql=True, the psql additions of src/fe_utils/psqlscan.l:

- whitespace: space [ \\t\\n\\r\\f\\v] (scan.l 204); '--' comments run to a newline [\\n\\r]
  (207, 209), so a lone carriage return ends one.
- block comments nest: xcstart \\/\\*{op_chars}* opens (and, inside one, deepens) with yyless(2)
  (324, 445-458); xcstop \\*+\\/ closes one level (325, 460-465); anything else is inside;
  EOF inside is 'unterminated /* comment' (479-481).
- operators: {op_chars}+ stop before an embedded '/*' or '--' and drop trailing '+'/'-'
  unless the operator holds one of ~!@#^&|`?% (365-366, 868-931).
- strings: '...' with '' for a quote (268-270); E'...' with backslash escapes (257-263); with
  standard_conforming_strings off a plain '...' is read like E'...' (543-560); B'..' and X'..'
  (246-251); N'..' (254); U&'...' (300) with an optional UESCAPE '<c>' after it (parser.c
  base_yylex); after the closing quote, whitespace that holds a newline (comments allowed)
  then a quote continues the same literal (quotecontinue, 220-235, 561-602). EOF inside a
  literal is an error (501, 515, 719).
- dollar quotes: dolqdelim \\$({dolq_start}{dolq_cont}*)?\\$ (281-283); the body ends at the
  same delimiter (734-756); a '$' not starting a delimiter or a parameter $n (400) is a single
  character (dolqfailed, 727-732); EOF inside is an error (764).
- identifiers: {ident_start}{ident_cont}* with '$' allowed after the first character (328-331),
  so 'a$$b' is ONE identifier, not a dollar quote; "..." with "" for a quote (291-294, 766-787);
  U&"..." (297, 788); unquoted identifiers fold ASCII upper case (scansup.c
  downcase_identifier). Bytes >= 0x80 are identifier characters, so a non-ASCII space glued to
  a word is part of the word.
- semantic values (round 15, NEW-R14-S1): a token's value is the name the server uses, never
  the text as written. U&'...' and U&"..." are decoded by parser.c base_yylex with the escape
  character of a following UESCAPE '<c>' (any simple string literal: '..', E'..' or a dollar
  quote; comments allowed between the three tokens, which this module drops) or a backslash
  (str_udeescape: <c>XXXX, <c>+XXXXXX, <c><c>, UTF-16 surrogate pairs joined). Every
  identifier (unquoted, "..." and U&"...") is cut to NAMEDATALEN-1 = 63 bytes at a character
  boundary (scansup.c truncate_identifier, pg_mbcliplen; UIDENT after decoding, parser.c).
- numbers (384-397): read as one token; digits followed by letters are a number then a word
  that takes in any '$' (integer_junk 419-421 from PG 16 on, a number then an identifier
  before): '1x$$' never opens a dollar quote, '1$$' does.
- psql only (psqlscan.l): backslash-semicolon and backslash-colon put the character in the
  query buffer (698-706); any other backslash starts a meta-command, whose arguments run to the
  end of the line (psqlscanslash.l); ':name', ":'name'", ':"name"', ':{?name}' are variables
  (714-800); '::' is a cast (628).

Anything that ends inside a comment, literal, quoted identifier or dollar quote raises
LexError when strict (P4: the caller refuses it); strict=False returns the open construct as a
last token marked open, which is what a scan of everything the server could still run needs.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

SCAN_L = "src/backend/parser/scan.l (REL_19_BETA2)"

_SPACE = " \t\n\r\f\v"
_OP_CHARS = "~!@#^&|`?+-*/%<>="
_SELF = ",()[].;:|+-*/%^<>="
_IDENT = re.compile(r"[A-Za-z_\u0080-\U0010ffff][A-Za-z0-9_$\u0080-\U0010ffff]*")
_DOLQ = re.compile(r"\$(?:[A-Za-z_\u0080-\U0010ffff][A-Za-z0-9_\u0080-\U0010ffff]*)?\$")
_DOLQFAILED = re.compile(r"\$[A-Za-z_\u0080-\U0010ffff][A-Za-z0-9_\u0080-\U0010ffff]*")
_PARAM = re.compile(r"\$[0-9]+")
_DEC = r"[0-9](?:_?[0-9])*"
# decimal numbers only: 0x1f / 0o17 / 0b1 read as 0 then a word, which is also what flex's
# longest match does with a word glued to a number (integer_junk, 419-421: "0x1f$$" is one
# junk token, never 0x1f then a dollar quote)
_NUMBER = re.compile(rf"(?:{_DEC}(?:\.(?!\.)(?:{_DEC})?)?|\.{_DEC})(?:[Ee][-+]?{_DEC})?")
_SPACES = re.compile(r"[ \t\n\r\f\v]+")
# quotecontinue (scan.l 220-226): {non_newline_whitespace}*{newline}{special_whitespace}*{quote}
_QCONT = re.compile(r"(?:[ \t\f\v]|--[^\n\r]*)*[\n\r](?:[ \t\n\r\f\v]|--[^\n\r]*[\n\r])*'")
_XCSTOP = re.compile(r"\*+/")
_PSQL_VAR = re.compile(r":(?:[A-Za-z0-9_\u0080-\U0010ffff]+|'[A-Za-z0-9_\u0080-\U0010ffff]+'|"
                       r"\"[A-Za-z0-9_\u0080-\U0010ffff]+\"|\{\?[A-Za-z0-9_\u0080-\U0010ffff]+\})")
_E_ESC = re.compile(r"x([0-9A-Fa-f]{1,2})|([0-7]{1,3})|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})")
_E_UFAIL = re.compile(r"\\(?:u[0-9A-Fa-f]{0,3}(?![0-9A-Fa-f])|U[0-9A-Fa-f]{0,7}(?![0-9A-Fa-f]))")
_U_ESC = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}

# token kinds
IDENT, QIDENT, STRING, BITS, NUMBER, PARAM, OP, SELF, PSQLVAR, META, OTHER = (
    "ident", "qident", "string", "bits", "number", "param", "op", "self", "psqlvar", "meta",
    "other")


class LexError(ValueError):
    """The text ends inside a construct the server's lexer reports as an error."""

    def __init__(self, what: str, pos: int):
        super().__init__(f"ends inside an unterminated {what} (from offset {pos})")
        self.what, self.pos = what, pos


@dataclass(frozen=True)
class Tok:
    kind: str
    value: str          # ident: folded name; qident: the name; string: the decoded value
    pos: int
    raw: str = ""       # string kind: "'" "e" "u" "n" "$<tag>"; meta: the whole line
    open: bool = False  # strict=False: the construct runs to the end of the text
    err: str = ""       # E'' literal: the error the server raises inside it (xeunicodefail)
    body: str = ""      # U& tokens: the text between the quotes (quotes undoubled), undecoded

    def show(self) -> str:
        """The token as the word rules read it: names bare, every literal as '<value>'."""
        if self.kind in (STRING, BITS):
            return "'" + self.value + "'"
        return self.value


def _fold(name: str) -> str:
    """scansup.c downcase_identifier for ASCII (the rest is kept as is)."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in name)


NAMEDATALEN = 64


def truncate_identifier(name: str) -> str:
    """scansup.c truncate_identifier: at most NAMEDATALEN-1 bytes of the server encoding (UTF-8
    under the gate), cut at a character boundary (pg_mbcliplen)."""
    b = name.encode("utf-8", "surrogatepass")
    if len(b) < NAMEDATALEN:
        return name
    cut = NAMEDATALEN - 1
    while cut > 0 and (b[cut] & 0xC0) == 0x80:
        cut -= 1
    return b[:cut].decode("utf-8", "surrogatepass")


def uescape_char_problem(esc: str) -> str:
    """parser.c base_yylex / check_uescapechar: "" when esc may follow UESCAPE."""
    if len(esc.encode("utf-8", "surrogatepass")) != 1:
        return "UESCAPE must be followed by a one-byte string"
    if esc in "0123456789abcdefABCDEF+'\" \t\n\r\f\v":
        return "invalid Unicode escape character"
    return ""


def _decode_e(body: str) -> str:
    """E'..' body (as written, '' included) -> its value (scan.l 257-263, xqdouble 269)."""
    out, i, n = [], 0, len(body)
    while i < n:
        c = body[i]
        if c == "'" and body.startswith("''", i):
            out.append("'")
            i += 2
            continue
        if c != "\\" or i + 1 >= n:
            out.append(c)
            i += 1
            continue
        m = _E_ESC.match(body, i + 1)
        if m:
            g = m.groups()
            val = (int(g[0], 16) if g[0] else int(g[1], 8) if g[1] else int(g[2] or g[3], 16))
            try:
                out.append(chr(val))
            except (ValueError, OverflowError):
                out.append("?")
            i = m.end()
            continue
        out.append(_U_ESC.get(body[i + 1], body[i + 1]))
        i += 2
    return "".join(out)


def unicode_unescape(body: str, esc: str = "\\") -> str:
    """U&'..' / U&".." escapes (parser.c str_udeescape: <esc>XXXX, <esc>+XXXXXX, <esc><esc>, a
    UTF-16 surrogate pair joined into one character); bad ones (the server raises an error
    there) kept as text."""
    out, i, n = [], 0, len(body)
    while i < n:
        c = body[i]
        if c == esc:
            if body[i + 1:i + 2] == esc:
                out.append(esc)
                i += 2
                continue
            m = _U_HEX.match(body, i + 1)
            if m:
                val = int(m.group(1) or m.group(2), 16)
                if 0xD800 <= val <= 0xDBFF and m.group(2):
                    m2 = _U_HEX.match(body, m.end() + 1) if body[m.end():m.end() + 1] == esc \
                        else None
                    v2 = int(m2.group(2), 16) if m2 and m2.group(2) else -1
                    if 0xDC00 <= v2 <= 0xDFFF:
                        out.append(chr(0x10000 + ((val - 0xD800) << 10) + (v2 - 0xDC00)))
                        i = m2.end()
                        continue
                try:
                    out.append(chr(val) if 0 < val <= 0x10FFFF and not 0xD800 <= val <= 0xDFFF
                               else "?")
                except (ValueError, OverflowError):
                    out.append("?")
                i = m.end()
                continue
        out.append(c)
        i += 1
    return "".join(out)


_U_HEX = re.compile(r"\+([0-9A-Fa-f]{6})|([0-9A-Fa-f]{4})")


def unicode_escape_problem(body: str, esc: str = "\\") -> str:
    """parser.c str_udeescape: "" when every escape of body is valid, else the error the
    server raises (invalid Unicode escape, invalid Unicode escape value or surrogate pair)."""
    i, n, first = 0, len(body), False
    while i < n:
        if body[i] != esc:
            if first:
                return "invalid Unicode surrogate pair"
            i += 1
            continue
        if body[i + 1:i + 2] == esc:
            if first:
                return "invalid Unicode surrogate pair"
            i += 2
            continue
        m = _U_HEX.match(body, i + 1)
        if not m:
            return "invalid Unicode escape"
        val = int(m.group(1) or m.group(2), 16)
        if val == 0 or val > 0x10FFFF:
            return "invalid Unicode escape value"
        if first:
            if not 0xDC00 <= val <= 0xDFFF:
                return "invalid Unicode surrogate pair"
            first = False
        elif 0xDC00 <= val <= 0xDFFF:
            return "invalid Unicode surrogate pair"
        elif 0xD800 <= val <= 0xDBFF:
            first = True
        i = m.end()
    return "invalid Unicode surrogate pair" if first else ""


class _Lexer:
    def __init__(self, text: str, std: bool, psql: bool, strict: bool):
        self.t, self.n, self.std, self.psql, self.strict = text, len(text), std, psql, strict
        self.out: list[Tok] = []

    def fail(self, what: str, pos: int, kind: str, value: str, raw: str = "") -> int:
        if self.strict:
            raise LexError(what, pos)
        self.out.append(Tok(kind, value, pos, raw, True))
        return self.n

    def comment(self, i: int) -> int:
        """i at '/*': index past the matching close (scan.l 445-481)."""
        t, depth, start = self.t, 0, i
        i += 2
        while i < self.n:
            if t.startswith("/*", i):
                depth, i = depth + 1, i + 2
                continue
            m = _XCSTOP.match(t, i)
            if m:
                i = m.end()
                if depth == 0:
                    return i
                depth -= 1
                continue
            i += 1
        if self.strict:
            raise LexError("/* comment", start)
        return self.n

    def quoted(self, i: int, kind: str, start: int) -> int:
        """i just past the opening quote of a literal of kind "'", "e", "b" (bits/hex) or
        "u"; reads through quote continuations (scan.l 561-602)."""
        t, parts = self.t, []
        while True:
            j = i
            while j < self.n:
                c = t[j]
                if kind == "e" and c == "\\":
                    j += 2
                    continue
                if c == "'":
                    if kind != "b" and t.startswith("''", j):
                        j += 2
                        continue
                    break
                j += 1
            if j >= self.n:
                body = t[i:]
                if not self.strict:
                    self.out.append(Tok(BITS if kind == "b" else STRING, self._value(kind, body),
                                        start, kind, True, self._err(kind, body)))
                    return self.n
                return self.fail("quoted string", start, STRING, "", kind)
            parts.append(t[i:j])
            m = _QCONT.match(t, j + 1)
            if not m:
                body = "".join(parts)
                self.out.append(Tok(BITS if kind == "b" else STRING, self._value(kind, body),
                                    start, kind, False, self._err(kind, body)))
                return j + 1
            i = m.end()

    @staticmethod
    def _err(kind: str, body: str) -> str:
        """scan.l <xe>{xeunicodefail} (263): a \\u / \\U escape without its hex digits is an
        error the server raises when it reaches it (not a lexing failure of this module)."""
        if kind != "e":
            return ""
        i = 0
        while i < len(body):
            if body[i] == "\\":
                if _E_UFAIL.match(body, i):
                    return "invalid Unicode escape"
                i += 2
                continue
            i += 1
        return ""

    @staticmethod
    def _value(kind: str, body: str) -> str:
        if kind == "e":
            return _decode_e(body)
        if kind == "b":
            return body
        return body.replace("''", "'")

    def dquoted(self, i: int, start: int, uni: bool) -> int:
        t, j = self.t, i
        while j < self.n:
            if t[j] == '"':
                if t.startswith('""', j):
                    j += 2
                    continue
                name = t[i:j].replace('""', '"')
                if uni:
                    self.out.append(Tok(QIDENT, truncate_identifier(unicode_unescape(name)),
                                        start, "u", err=unicode_escape_problem(name), body=name))
                else:
                    self.out.append(Tok(QIDENT, truncate_identifier(name), start, '"'))
                return j + 1
            j += 1
        return self.fail("quoted identifier", start, QIDENT, t[i:].replace('""', '"'))

    def run(self) -> list[Tok]:
        t, i = self.t, 0
        while i < self.n:
            c = t[i]
            if c in _SPACE:
                i = _SPACES.match(t, i).end()
                continue
            if t.startswith("--", i):
                j = i
                while j < self.n and t[j] not in "\n\r":
                    j += 1
                i = j
                continue
            if t.startswith("/*", i):
                i = self.comment(i)
                continue
            if self.psql and c == "\\":
                if t[i + 1:i + 2] in (";", ":") and i + 1 < self.n:
                    self.out.append(Tok(SELF, t[i + 1], i))
                    i += 2
                    continue
                j = t.find("\n", i)
                j = self.n if j < 0 else j
                self.out.append(Tok(META, t[i:j], i, t[i:j]))
                i = j
                continue
            if c == "'":
                i = self.quoted(i + 1, "'" if self.std else "e", i)
                continue
            if c == '"':
                i = self.dquoted(i + 1, i, False)
                continue
            if c in "eEbBxXnNuU" and i + 1 < self.n:
                nxt = t[i + 1]
                if nxt == "'":
                    kind = ("e" if c in "eE" else "b" if c in "bBxX"
                            else ("'" if self.std else "e"))
                    i = self.quoted(i + 2, kind, i)
                    continue
                if c in "uU" and nxt == "&" and t[i + 2:i + 3] in ("'", '"'):
                    if t[i + 2] == "'":
                        i = self.quoted(i + 3, "u", i)
                        self._ubody()
                    else:
                        i = self.dquoted(i + 3, i, True)
                    continue
            if c == "$":
                m = _DOLQ.match(t, i)
                if m:
                    tag = m.group(0)
                    j = t.find(tag, m.end())
                    if j < 0:
                        i = self.fail("dollar-quoted string", i, STRING, t[m.end():], tag)
                        continue
                    self.out.append(Tok(STRING, t[m.end():j], i, tag))
                    i = j + len(tag)
                    continue
                m = _PARAM.match(t, i)
                if m:
                    self.out.append(Tok(PARAM, m.group(0), i))
                    i = m.end()
                    continue
                self.out.append(Tok(OTHER, "$", i))       # dolqfailed: yyless(1)
                i += 1
                continue
            if c.isascii() and c.isdigit() or (c == "." and t[i + 1:i + 2].isdigit()
                                                  and t[i + 1].isascii()):
                m = _NUMBER.match(t, i)
                self.out.append(Tok(NUMBER, m.group(0), i))
                i = m.end()
                continue
            m = _IDENT.match(t, i)
            if m:
                self.out.append(Tok(IDENT, truncate_identifier(_fold(m.group(0))), i,
                                    m.group(0)))
                i = m.end()
                continue
            if self.psql and c == ":" and not t.startswith("::", i):
                m = _PSQL_VAR.match(t, i)
                if m:
                    self.out.append(Tok(PSQLVAR, m.group(0), i))
                    i = m.end()
                    continue
            if c in _OP_CHARS:
                i = self.operator(i)
                continue
            if t.startswith("::", i) or t.startswith("..", i) or t.startswith(":=", i):
                self.out.append(Tok(OP, t[i:i + 2], i))
                i += 2
                continue
            self.out.append(Tok(SELF if c in _SELF else OTHER, c, i))
            i += 1
        return self.out

    def operator(self, i: int) -> int:
        """scan.l {operator} (868-931)."""
        t, j = self.t, i
        while j < self.n and t[j] in _OP_CHARS:
            j += 1
        text = t[i:j]
        cut = [k for k in (text.find("/*", 1), text.find("--", 1)) if k > 0]
        if cut:
            text = text[:min(cut)]
        if len(text) > 1 and text[-1] in "+-" and not any(ch in "~!@#^&|`?%" for ch in text[:-1]):
            text = text.rstrip("+-") or text[0]
            if not text:
                text = t[i]
        if text == "":
            text = t[i]
        self.out.append(Tok(SELF if len(text) == 1 and text in _SELF else OP, text, i))
        return i + len(text)

    def _ubody(self) -> None:
        """Keep the undecoded body of the U&'..' literal just read; uescape() decodes it."""
        last = self.out[-1] if self.out else None
        if last is not None and last.kind == STRING and last.raw == "u":
            self.out[-1] = Tok(STRING, unicode_unescape(last.value), last.pos, "u", last.open,
                               unicode_escape_problem(last.value), last.value)


def _sconst(t: Tok) -> bool:
    """A simple string literal (scan.l SCONST): '..', E'..' or a dollar quote."""
    return t.kind == STRING and (t.raw in ("'", "e") or t.raw.startswith("$")) and not t.open


def uescape(toks: list[Tok]) -> list[Tok]:
    """parser.c base_yylex for UIDENT / USCONST: a U& token followed by the tokens UESCAPE and
    a simple string literal is decoded with that literal as the escape character (comments
    between them are already gone); otherwise with a backslash. An invalid escape character is
    a syntax error the server raises (Tok.err); the value is then decoded with a backslash.
    Round 16 (NEW-R15-N2): a valid UESCAPE clause is consumed, as base_yylex consumes it (it
    reads the two lookahead tokens and returns one UIDENT / SCONST), so the token after the
    name is what the grammar sees next: 'U&"v!0065rsion" UESCAPE '!' (' reads 'version ('."""
    out = list(toks)
    drop: set[int] = set()
    for i, t in enumerate(out):
        if t.raw != "u" or t.kind not in (STRING, QIDENT):
            continue
        nxt = out[i + 1] if i + 1 < len(out) else None
        lit = out[i + 2] if i + 2 < len(out) else None
        if nxt is None or nxt.kind != IDENT or nxt.value != "uescape":
            continue
        if lit is not None and lit.open:
            continue                # the literal never ends: the server's lexing error
        if lit is None or not _sconst(lit):
            out[i] = Tok(t.kind, t.value, t.pos, t.raw, t.open,
                         "UESCAPE must be followed by a simple string literal", t.body)
            continue
        bad = uescape_char_problem(lit.value)
        if bad:
            out[i] = Tok(t.kind, t.value, t.pos, t.raw, t.open, bad, t.body)
            continue
        val = unicode_unescape(t.body, lit.value)
        if t.kind == QIDENT:
            val = truncate_identifier(val)
        out[i] = Tok(t.kind, val, t.pos, t.raw, t.open,
                     unicode_escape_problem(t.body, lit.value), t.body)
        drop.update((i + 1, i + 2))
    return [t for k, t in enumerate(out) if k not in drop]


def tokenize(text: str, *, std: bool = True, psql: bool = False,
             strict: bool = True) -> list[Tok]:
    """The tokens of text as the server (psql=False) or psql (psql=True) reads them, with
    standard_conforming_strings on (std) or off. Comments and whitespace are dropped."""
    return uescape(_Lexer(text, std, psql, strict).run())


def words(toks: list[Tok]) -> str:
    """The tokens as one lower-case line, a single space between tokens: the form the word
    rules search. No comment or whitespace can sit between two words any more."""
    return " ".join(t.show() for t in toks if t.kind != META).lower()


def nested_texts(toks: list[Tok]) -> list[str]:
    """The bodies of the string literals of toks (dollar-quoted bodies included): a DO block,
    a function body or an EXECUTE string is SQL the server lexes again when it runs it."""
    return [t.value for t in toks if t.kind == STRING]


def readings(text: str, *, psql: bool = False, depth: int = 6,
             budget: int = 1 << 22) -> tuple[list[tuple[int, list[Tok]]], list[str]]:
    """Every token list the server could lex from text: the text itself under both
    standard_conforming_strings readings, then, recursively up to depth, the bodies of its
    string literals (strict=False: what a body would run up to its own lexing error). Returns
    ([(level, tokens)], problems); a problem is set when the depth or the size budget runs out
    (the caller over-flags on it)."""
    out: list[tuple[int, list[Tok]]] = []
    problems: list[str] = []
    seen: set = set()
    todo = [(0, text, psql)]
    spent = 0
    while todo:
        level, t, ps = todo.pop()
        if (t, ps) in seen:
            continue
        seen.add((t, ps))
        spent += len(t)
        if spent > budget:
            problems.append("text too large to read every nested literal")
            break
        for std in (True, False):
            toks = tokenize(t, std=std, psql=ps, strict=False)
            out.append((level, toks))
            for body in nested_texts(toks):
                if level + 1 > depth:
                    if body.strip():
                        problems.append("literals nested deeper than the scan reads")
                    continue
                if body.strip():
                    todo.append((level + 1, body, False))
    return out, problems
