# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Error probes for generated claims that PostgreSQL cannot fold at plan time (round r25).

A constant subexpression is evaluated by the planner, so `CASE WHEN cond THEN 1/0 ELSE 1 END`
raises division by zero whatever cond says (doc/src/sgml/syntax.sgml, "CASE is not a cure-all";
func-conditional.sgml: "a constant 1/0 subexpression will usually result in a division-by-zero
failure at planning time"). Night C 20261125T035357Z measured it: all 48 checks of the twelve
K3e2 steering mutants raised 22012, on every major from 16beta1 to 20devel. The divisor below
depends on cond, so nothing is constant and the error runs only when cond holds.

folded_error_arms() is the static half of the check (the live half is the flip check,
calib/e2_flipcheck.py): a literal division by zero in a CASE arm outside a dollar-quoted body.
A PL/pgSQL body is planned statement by statement when it runs, so `PERFORM 1/0` inside an
exception handler is not folded early and is not flagged."""

import re

_DOLLAR = re.compile(r"\$([A-Za-z_][A-Za-z_0-9]*)?\$")
_ARM = re.compile(r"\b(THEN|ELSE)\s*\(?\s*[+-]?\d+(?:\.\d*)?\s*/\s*\(?\s*[+-]?0+(?:\.0*)?"
                  r"(?![\d.])", re.I)
_CASE = re.compile(r"\bCASE\b", re.I)


def div_zero_when(cond: str) -> str:
    """An int expression that raises 22012 exactly when cond is true (1 otherwise)."""
    return f"1/(CASE WHEN {cond} THEN 0 ELSE 1 END)"


def outside_dollar_quotes(sql: str) -> str:
    """sql with every $tag$...$tag$ body blanked (an unclosed body runs to the end)."""
    out, i = [], 0
    while True:
        m = _DOLLAR.search(sql, i)
        if not m:
            out.append(sql[i:])
            return "".join(out)
        out.append(sql[i:m.start()])
        end = sql.find(m.group(0), m.end())
        if end < 0:
            return "".join(out)
        out.append(" ")
        i = end + len(m.group(0))


def folded_error_arms(sql: str) -> list[str]:
    """The literal divisions by zero in a CASE arm of sql, outside dollar-quoted bodies."""
    text = outside_dollar_quotes(sql)
    if not _CASE.search(text):
        return []
    return [m.group(0) for m in _ARM.finditer(text)]


def claim_folded_arms(claim: dict) -> list[str]:
    """'part[i]: arm' for every folded error arm in a claim's reproducer (setup, then steps)."""
    rep = claim.get("reproducer") or {}
    out = []
    for part in ("setup", "steps"):
        for i, s in enumerate(rep.get(part) or []):
            if isinstance(s, str):
                out += [f"{part}[{i}]: {a}" for a in folded_error_arms(s)]
    return out
