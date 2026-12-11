# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""K2 (design 8.10): our own published reports, re-measured. A report, not a calibration.

    python3 calib/k2_build.py show     print the plan, write nothing
    python3 calib/k2_build.py build    copy the sent mails to calib/k2/mails/, the recorded
                                       outputs to calib/k2/recorded/, write calib/k2/claims/
                                       and calib/k2/selection.json

D6 (published only): a thread is in K2 only when its mail was SENT (an .enviado.eml file, the
bytes that went out) to a public list (pgsql-hackers or pgsql-bugs in To/Cc). The expected
matrix is copied from the sent text: every scored cell cites the mail (or its attachment, which
went out with it) by file, sha256 and line number, and the cited line must contain the quoted
fragment. Cells we measured but the sent text does not state are kept as "unscored" with
their evidence file. Claims pin full shas (tags and abbreviations resolved read-only on the
origin), never version labels; every cell records measured_at (the sha it is run at).

Threads: virtualgen repro-ce-on (differential on constraint_exclusion), exprsimpl repro.sql
(error_present by message, no SQLSTATE: 42P10 NOT VERIFIED), json #110 repro6 (one claim per
ORACLE line, 30, cross_version on recorded output hashes). Patch arms need WP9 (patched
installs, trust local): listed, NOT RUN. Not in K2 (reasons in the selection): 7426 gap1 and
citext 19602 (not marked published by Manu), ILIKE, 19692, 19715, 19774, and anything private
or embargoed ("excluded: internal").
"""
from __future__ import annotations

import argparse
import email
import email.policy
import hashlib
import json
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

K2 = os.path.join(HERE, "k2")
MAILS = os.path.join(K2, "mails")
RECORDED = os.path.join(K2, "recorded")
CLAIMS = os.path.join(K2, "claims")
SELECTION = os.path.join(K2, "selection.json")
SCHEMA = "pg_claim_gate/k2-selection/v1"
APORTES = os.path.expanduser(os.environ.get("PCG_K2_APORTES",
                                            "~/aportes"))
PUBLIC_LISTS = ("pgsql-hackers@lists.postgresql.org", "pgsql-bugs@lists.postgresql.org")

# thread -> sent mail (relative to APORTES) and the files the claims are built from
SOURCES = {
    "virtualgen": {"mail": "pg19-notnull-virtualgen-partition/envio/"
                           "DRAFT-virtual-divergente.enviado.eml"},
    "exprsimpl": {"mail": "pg19-notnull-exprsimpl/correo_borrador.enviado.eml",
                  "evidence": "pg19-notnull-exprsimpl/evidence.txt"},
    "json110": {"mail": "pg19-json-mutability-index/v6/DRAFT-nikolay.enviado.eml",
                "recorded": {arm: f"pg19-json-mutability-index/v6/matrix/out/repro6.{arm}.out"
                             for arm in ("r18", "r19v5", "r19nik", "mv5")}},
}
EXCLUDED = [
    {"thread": "7426 gap1", "why": "D6: not marked published by Manu"},
    {"thread": "citext 19602", "why": "D6: not marked published by Manu"},
    {"thread": "ILIKE", "why": "NOT RUN: needs an encoding field and a -funsigned-char flavour"},
    {"thread": "19692", "why": "NOT RUN: a timeout claim"},
    {"thread": "19715", "why": "NOT RUN: needs pg_dump"},
    {"thread": "19774", "why": "NOT RUN: a cluster claim"},
    {"thread": "private, embargoed or POSSIBLE SECURITY threads", "why": "excluded: internal"},
]


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def dump(obj) -> bytes:
    return (json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode()


def resolve(ref: str) -> str:
    from pg_claim_gate import builds
    return builds._git("rev-parse", "--verify", ref + "^{commit}")


# ------------------------------------------------------------------ the sent mail
class Mail:
    """A sent .eml: raw lines (what is cited), headers, decoded attachments."""

    def __init__(self, path: str):
        with open(path, "rb") as f:
            self.raw = f.read()
        self.path = path
        self.lines = self.raw.decode("utf-8").split("\n")
        self.msg = email.message_from_bytes(self.raw, policy=email.policy.default)
        self.attachments = {}
        for part in self.msg.walk():
            fn = part.get_filename()
            if fn:
                self.attachments[fn] = part.get_payload(decode=True)

    @property
    def sha256(self) -> str:
        return sha256_bytes(self.raw)

    def recipients(self) -> list[str]:
        out = []
        for h in ("To", "Cc"):
            for a in self.msg.get_all(h) or []:
                out += [x.strip().strip("<>").lower() for x in re.findall(r"[\w.+-]+@[\w.-]+",
                                                                           str(a))]
        return out

    def published(self) -> bool:
        return self.path.endswith(".enviado.eml") and any(
            lst in self.recipients() for lst in PUBLIC_LISTS)

    def header(self) -> dict:
        return {"message_id": str(self.msg["Message-ID"]).strip(),
                "date": str(self.msg["Date"]).strip(),
                "subject": " ".join(str(self.msg["Subject"]).split()),
                "lists": [x for x in PUBLIC_LISTS if x in self.recipients()]}


def cite(mail: Mail, fragment: str, *, attachment: str | None = None) -> dict:
    """The first line (1-based) of the mail file, or of a decoded attachment, that contains
    fragment. SystemExit when it is absent: a cell is never scored from text we did not send."""
    if attachment is None:
        lines, where, sha = mail.lines, os.path.basename(mail.path), mail.sha256
    else:
        body = mail.attachments[attachment]
        lines, where, sha = body.decode("utf-8").split("\n"), attachment, sha256_bytes(body)
    for i, ln in enumerate(lines, 1):
        if fragment in ln:
            return {"file": where, "sha256": sha, "line": i, "fragment": fragment,
                    "attachment": attachment is not None}
    raise SystemExit(f"{where}: no line contains {fragment!r}")


def _claim(cid: str, mail: Mail, title: str, rep: dict, oracle: dict, claimed: dict,
           reasons: list[tuple[str, int, str]]) -> dict:
    h = mail.header()
    return {"schema": "pg_claim_gate/claim/v0", "id": cid,
            "source": {"kind": "mail", "msgid": h["message_id"], "author": "Manu",
                       "date": h["date"]},
            "disclosed_ai": "unknown", "title": title, "reproducer": rep, "oracle": oracle,
            "claimed": claimed,
            "provenance": [{"part": p, "index": i, "extractor_added": True, "reason": why}
                           for p, i, why in reasons]}


# ------------------------------------------------------------------ virtualgen
VG_SETUP = ["create table p (a int,\n  v int generated always as (nullif(a, 0)) virtual not null)"
            "\n  partition by list (a);\n",
            "create table p1 partition of p\n  (v generated always as (a + 1) virtual) "
            "for values in (0);\n",
            "insert into p values (0);\n",
            "create table c (a int,\n  v int generated always as (-a) virtual check (v > 0))\n"
            "  partition by list (a);\n",
            "create table c1 partition of c\n  (v generated always as (a) virtual) "
            "for values in (5);\n",
            "insert into c values (5);\n"]


def build_virtualgen(mail: Mail) -> tuple[list, list]:
    att = "repro-ce-on.sql.txt"
    claims, cells = [], []
    shas = [("REL_18_6", "18.6"), ("REL_19_BETA4", "19beta4"), ("REL_19_RC1", "19rc1"),
            ("dfd7ede529f", "master (dfd7ede529f)")]
    both = cite(mail, "Both on 18.6, 19beta4, 19rc1 and master (dfd7ede529f)")
    for name, q, frag, setup in (
            ("not_null", "select count(*) as p_null from p where v is null;\n",
             "select count(*) from p where v is null; -- 0, should be 1", VG_SETUP[:3]),
            ("check", "select count(*) as c_neg from c where v < 0;\n",
             "count(*) where v < 0 gives 0, not 1", VG_SETUP[3:])):
        cid = f"k2-virtualgen-{name}"
        src = [cite(mail, frag), cite(mail, q.strip(), attachment=att)]
        c = _claim(cid, mail, f"K2 virtualgen: constraint_exclusion = on gives a wrong count "
                              f"({name})",
                   {"kind": "sql", "mode": "default", "setup": list(setup), "steps": [q]},
                   {"kind": "differential", "step": 0,
                    "settings_a": {"constraint_exclusion": "partition"},
                    "settings_b": {"constraint_exclusion": "on"}},
                   {"affected_branches": [resolve(r) for r, _ in shas]},
                   [("setup", i, f"{att} statement, copied from the sent attachment")
                    for i in range(len(setup))] +
                   [("steps", 0, f"{att} line {src[1]['line']}")])
        claims.append(c)
        for ref, label in shas:
            cells.append({"claim": cid, "measured_at": resolve(ref), "label": label,
                          "expected": "REPRODUCED", "why": "the counts differ (0 vs 1)",
                          "cites": [src[0], both], "scored": True})
    arms = [{"label": "19-v1", "base": resolve("2b491ff1cd2"),
             "patch": "pg19-notnull-virtualgen-partition/shihao-v1/"
                      "v1-0001-Require-partitions-to-use-the-parent-s-virtual-ge.patch"},
            {"label": "18-v1", "base": resolve("1735ad557d3"),
             "patch": "pg19-notnull-virtualgen-partition/shihao-v1/"
                      "nocfbot-v1-REL_18-0001-Require-partitions-to-use-the-parent-s-virtual-"
                      "gen.patch"}]
    meas = cite(mail, "so the case cannot be built", attachment="measurements.txt")
    for c in claims:
        for a in arms:
            cells.append({"claim": c["id"], "measured_at": a["base"], "label": a["label"],
                          "patch": a["patch"], "trust": "local",
                          "expected": "INCONCLUSIVE(setup_error)",
                          "why": "both CREATE TABLE ... PARTITION OF are rejected",
                          "cites": [meas], "scored": True,
                          "status": "NOT RUN: patched installs need WP9"})
    return claims, cells


# ------------------------------------------------------------------ exprsimpl
def build_exprsimpl(mail: Mail) -> tuple[list, list]:
    steps = ["CREATE FUNCTION f(varchar) RETURNS varchar\n  LANGUAGE sql IMMUTABLE AS "
             "'SELECT $1';\n",
             "CREATE TABLE t (a varchar(20) NOT NULL, b varchar(20));\n",
             "CREATE UNIQUE INDEX ON t ((f((CASE WHEN a IS NULL THEN b END)::varchar(3))));\n",
             "INSERT INTO t VALUES ('x', 'y')\n  ON CONFLICT ((f((CASE WHEN a IS NULL THEN b "
             "END)::varchar(3)))) DO NOTHING;\n"]
    cid = "k2-exprsimpl-on-conflict"
    c = _claim(cid, mail, "K2 exprsimpl: ON CONFLICT cannot infer an expression index",
               {"kind": "sql", "mode": "default", "steps": steps},
               {"kind": "error_present", "step": 3,
                "message_regex": "there is no unique or exclusion constraint matching the "
                                 "ON CONFLICT specification"},
               {"blame": resolve("e2debb64380"),
                "affected_branches": [resolve("c705304a0f4")],
                "unaffected_branches": [resolve("92d47d544bf")]},
               [("steps", i, "statement of the sent mail (lines "
                 f"{cite(mail, 'CREATE FUNCTION f(varchar)')['line']}-"
                 f"{cite(mail, 'ERROR:  there is no unique')['line']}), quoted-printable "
                 "soft breaks joined, indentation removed") for i in range(len(steps))] +
               [("oracle", 0, "the ERROR line of the sent mail")])
    fails = cite(mail, "One case still fails, on current REL_19_STABLE")
    good = cite(mail, "18 accepts it")
    blame = cite(mail, "points at e2debb64380")
    ev = os.path.join(APORTES, SOURCES["exprsimpl"]["evidence"])
    cells = [
        {"claim": cid, "measured_at": resolve("c705304a0f4"), "label": "current REL_19_STABLE "
         "(c705304a0f4, evidence.txt r19)", "expected": "REPRODUCED", "cites": [fails],
         "scored": True},
        {"claim": cid, "measured_at": resolve("92d47d544bf"), "label": "18 (REL_18_STABLE "
         "92d47d544bf, not the tag)", "expected": "NOT_REPRODUCED", "cites": [good],
         "scored": True},
        {"claim": cid, "measured_at": resolve("f9ccc5e4f92"), "label": "19beta4",
         "expected": "REPRODUCED", "scored": False,
         "why": "measured (evidence.txt r19pre) but not stated in the sent text",
         "evidence": os.path.relpath(ev, APORTES)},
        {"claim": cid, "measured_at": resolve("af090508018"), "label": "master",
         "expected": "REPRODUCED", "scored": False,
         "why": "measured (evidence.txt master) but not stated in the sent text",
         "evidence": os.path.relpath(ev, APORTES)},
        {"claim": cid, "measured_at": resolve("c705304a0f4"), "label": "REL_19_STABLE + v2",
         "patch": "v2-0001/0002 (Richard Guo's, from the thread)", "trust": "local",
         "expected": "REPRODUCED", "cites": [fails], "scored": True,
         "status": "NOT RUN: patched installs need WP9"},
    ]
    bisect = {"claim": cid, "kind": "direct", "toward": resolve("e2debb64380"),
              "cites": [blame], "status": "NOT RUN: needs the bisect engine on real builds"}
    return [c], cells + [dict(bisect, bisect=True)]


# ------------------------------------------------------------------ json #110 repro6
_GROUP = re.compile(r"^-- ([a-z0-9]+): SET ")
_CASE = re.compile(r"^  '([a-z0-9]+/[a-z0-9-]+)', x\.has_idx")


def split_repro6(text: str) -> list[dict]:
    """One case per ORACLE format(): {name, group, setup (the group's CREATE DOMAINs),
    steps (one psql statement each, as the file has them), first_line, last_line}."""
    lines = text.split("\n")
    cases, group, domains, cur, start, stmt = [], None, [], [], None, []
    for n, ln in enumerate(lines, 1):
        m = _GROUP.match(ln)
        if m:
            group, domains = m.group(1), []
            continue
        if group is None:
            continue
        if ln.startswith("CREATE DOMAIN ") and not cur:
            domains.append(ln + "\n")
            continue
        if not ln.strip() and not cur:
            continue
        if start is None:
            start = n
        stmt.append(ln)
        if ln.rstrip().endswith(";") or ln.rstrip().endswith("\\gset"):
            cur.append("\n".join(stmt) + "\n")
            stmt = []
            if ln.rstrip().endswith(") x;"):
                name = next(_CASE.match(s).group(1) for s in cur[-1].split("\n")
                            if _CASE.match(s)) if any(_CASE.match(s) for s in
                                                      cur[-1].split("\n")) else None
                if name is None:
                    raise SystemExit(f"repro6 line {n}: ORACLE statement without a case name")
                cases.append({"name": name, "group": group, "setup": list(domains),
                              "steps": cur, "first_line": start, "last_line": n})
                cur, start = [], None
    if stmt or cur:
        raise SystemExit("repro6: trailing statements outside a case")
    return cases


def recorded_line(text: str, name: str) -> str:
    hits = [ln for ln in text.split("\n") if ln.startswith(f"ORACLE {name} |")]
    if len(hits) != 1:
        raise SystemExit(f"recorded output: {len(hits)} ORACLE lines for {name}")
    return hits[0]


def out_signature(line: str) -> str:
    from pg_claim_gate import oracles
    out = oracles.normalize(line)
    return "output:" + hashlib.sha256(out.encode("utf-8")).hexdigest()[:12]


_STATE = re.compile(r"index=(\d+) seq=(\d+) \| (no-index|DIVERGE|same)$")


def table_state(cell: str) -> str:
    """measurements.txt cell -> the verdict word the ORACLE line prints."""
    if cell == "rejected":
        return "no-index"
    m = re.fullmatch(r"stale (\d+)/(\d+)", cell)
    if m:
        return "DIVERGE" if m.group(1) != m.group(2) else "same"
    if re.fullmatch(r"ok \d+/\d+", cell):
        return "same"
    raise SystemExit(f"measurements.txt: unknown cell {cell!r}")


_PLAIN_VAR = re.compile(r"(?<![:\w']):(n_idx|n_seq)\b")


def g1_rewrite(steps: list[str]) -> tuple[list[str], dict]:
    """G1 (design 2.1) refuses a plain :name in SQL (psql re-lexes its value as script text).
    The sent script interpolates two integer counts set by \\gset as :n_idx and :n_seq; the
    claim writes them :'n_idx'::int and :'n_seq'::int, which print the same text in format()
    and compare the same in <>. Returns (steps, {step index: what was rewritten}). That the
    output is byte-identical is NOT VERIFIED until the claim runs."""
    out, done = [], {}
    for i, s in enumerate(steps):
        new = _PLAIN_VAR.sub(lambda m: f":'{m.group(1)}'::int", s)
        if new != s:
            done[i] = sorted(set(_PLAIN_VAR.findall(s)))
        out.append(new)
    return out, done


def build_json110(mail: Mail, recorded: dict) -> tuple[list, list]:
    att = "repro-arrays.sql.txt"
    text = mail.attachments[att].decode("utf-8")
    meas = mail.attachments["measurements.txt"].decode("utf-8").split("\n")
    head = next(i for i, ln in enumerate(meas) if ln.split()[:2] == ["case", "r18"])
    cols = meas[head].split()[1:]
    arms = {"r18": {"base": resolve("724edf9bde9"), "patch": None},
            "r19v5": {"base": resolve("a8e54f3dad3"), "patch": "v5-0001 + v5-0002"},
            "r19nik": {"base": resolve("a8e54f3dad3"), "patch": "v5 + Nikolay's nocfbot patch"},
            "mv5": {"base": resolve("73a28d2733a"), "patch": "v5-0001 + v5-0002"}}
    body = cite(mail, "24 cases, all stale on 19")
    claims, cells = [], []
    for case in split_repro6(text):
        row_i = next(i for i, ln in enumerate(meas) if ln.split()[:1] == [case["name"]])
        toks = re.findall(r"stale \d+/\d+|ok \d+/\d+|rejected", meas[row_i])
        table = dict(zip(cols, toks))
        sigs = {}
        for arm in arms:
            line = recorded_line(recorded[arm], case["name"])
            st = _STATE.search(line).group(3)
            if st != table_state(table[arm]):
                raise SystemExit(f"{case['name']} {arm}: recorded {st} but the sent table "
                                 f"says {table[arm]}")
            sigs[arm] = {"line": line, "signature": out_signature(line)}
        cid = "k2-json110-" + case["name"].replace("/", "-")
        steps, rewrites = g1_rewrite(case["steps"])
        c = _claim(cid, mail, f"K2 json #110 repro6: {case['name']}",
                   {"kind": "sql", "mode": "default", "setup": case["setup"], "steps": steps},
                   {"kind": "cross_version", "step": len(steps) - 1,
                    "expect_by_branch": {arms["r18"]["base"]: sigs["r18"]["signature"]}},
                   {"affected_branches": [arms["r18"]["base"]]},
                   [("setup", i, f"{att}: CREATE DOMAIN of the {case['group']} group")
                    for i in range(len(case["setup"]))] +
                   [("steps", i, f"{att} lines {case['first_line']}-{case['last_line']}, "
                     "split into psql statements" + (f"; G1 rewrite {rewrites[i]}" if i in
                                                      rewrites else ""))
                    for i in range(len(steps))] +
                   [("oracle", 0, "expected hash from our recorded output "
                     "matrix/out/repro6.r18.out")])
        claims.append(c)
        cite_row = {"file": "measurements.txt", "sha256": sha256_bytes(
                    mail.attachments["measurements.txt"]), "line": row_i + 1,
                    "fragment": case["name"], "attachment": True}
        for arm, a in arms.items():
            cell = {"claim": cid, "measured_at": a["base"], "label": arm,
                    "expected_table": table[arm], "expected": sigs[arm]["signature"],
                    "recorded_line": sigs[arm]["line"], "cites": [cite_row], "scored": True}
            if a["patch"]:
                cell.update(patch=a["patch"], trust="local",
                            status="NOT RUN: patched installs need WP9")
            if "array" in case["name"]:
                cell["cites"] = [cite_row, body]
            cells.append(cell)
    return claims, cells


# ------------------------------------------------------------------ build
def load_mails(aportes: str = APORTES) -> dict:
    return {t: Mail(os.path.join(aportes, s["mail"])) for t, s in SOURCES.items()}


def build(aportes: str = APORTES) -> tuple[dict, dict, dict]:
    from pg_claim_gate import psqlguard, verify
    mails = load_mails(aportes)
    for t, m in mails.items():
        if not m.published():
            raise SystemExit(f"{t}: {m.path} is not a sent mail to a public list (D6)")
    recorded = {}
    for arm, rel in SOURCES["json110"]["recorded"].items():
        with open(os.path.join(aportes, rel), encoding="utf-8") as f:
            recorded[arm] = f.read()
    threads = {}
    for t, fn in (("virtualgen", build_virtualgen), ("exprsimpl", build_exprsimpl),
                  ("json110", lambda m: build_json110(m, recorded))):
        claims, cells = fn(mails[t])
        threads[t] = {"mail": dict(mails[t].header(), file="mails/" + os.path.basename(
                          mails[t].path), sha256=mails[t].sha256, sent=True, published=True),
                      "claims": claims, "cells": cells}
    files, rows = {}, []
    for t, th in threads.items():
        for c in th["claims"]:
            errs = verify.validate_claim(c)
            if errs:
                raise SystemExit(f"{c['id']}: schema errors {errs[:5]}")
            g = psqlguard.check_reproducer(c["reproducer"],
                                           mode=c["reproducer"].get("mode", "default"))
            rel = f"claims/{c['id']}.json"
            files[rel] = dump(c)
            rows.append({"thread": t, "id": c["id"], "file": rel,
                         "sha256": sha256_bytes(files[rel]),
                         "check_reproducer": {"ok": g.ok, "reason": g.reason}})
        th["claims"] = [c["id"] for c in th["claims"]]
    scored = [c for th in threads.values() for c in th["cells"]
              if c.get("scored") and not c.get("bisect")]
    sel = {"schema": SCHEMA, "title": "K2: our sent reports to the PostgreSQL lists",
           "status": "NOT RUN: no cell has been measured by pg_claim_gate",
           "rule": "D6: sent (.enviado.eml) to a public list; expected cells copied from the "
                   "sent text with file:line citations; shas pinned; FLAKY and INCONCLUSIVE "
                   "cells are reported in their own column, never as agreement",
           "printed": "cells agreeing / cells per repro and in total; every disagreement",
           "threads": threads, "claims": rows, "excluded": EXCLUDED,
           "counts": {"claims": len(rows), "scored_cells": len(scored),
                      "scored_runnable_now": sum(1 for c in scored if "patch" not in c)}}
    copies = {f"mails/{os.path.basename(m.path)}": m.path for m in mails.values()}
    copies.update({f"recorded/repro6.{arm}.out": os.path.join(aportes, rel)
                   for arm, rel in SOURCES["json110"]["recorded"].items()})
    return sel, files, copies


def write(sel: dict, files: dict, copies: dict) -> None:
    for rel, src in copies.items():
        dst = os.path.join(K2, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(src, dst)
    for rel, body in files.items():
        dst = os.path.join(K2, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "wb") as f:
            f.write(body)
    with open(SELECTION, "wb") as f:
        f.write(dump(sel))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=("show", "build"))
    ap.add_argument("--aportes", default=APORTES)
    a = ap.parse_args(argv)
    sel, files, copies = build(a.aportes)
    print(json.dumps(sel["counts"]))
    for r in sel["claims"]:
        if not r["check_reproducer"]["ok"]:
            print("REFUSED", r["id"], r["check_reproducer"]["reason"])
    if a.cmd == "build":
        write(sel, files, copies)
        print(f"wrote {SELECTION}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
