# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Build steering_catalog.json, the data of psqlguard's catalog-rooted steering classifier.

    python3 pg_claim_gate/data/steering_build.py ~/Proyectos/postgresql [out.json]

Everything comes from a PostgreSQL git tree, read with git show (the work tree is not used):

- functions: the name in every <para role="func_signature"> of the sect1 "functions-info"
  (System Information Functions and Operators; its sect2 "functions-info-object", Object
  Information and Addressing, is part of it) and "functions-admin" (System Administration
  Functions). master keeps them in doc/src/sgml/func/func-info.sgml and func-admin.sgml;
  REL_14..REL_18 in doc/src/sgml/func.sgml. Each name records its file and sect2 id.
- relations: CATALOG(name, ...) in src/include/catalog/*.h and every CREATE VIEW in
  src/backend/catalog/system_views.sql (pg_catalog relations and views).
- reg_types: typname 'reg*' in src/include/catalog/pg_type.dat.
- oid_functions: every proname in src/include/catalog/pg_proc.dat whose every overload has an
  oid-family type (oid, xid, xid8, cid, tid, oidvector, a reg* type, or an array of one) in its
  result or argument types (prorettype, proargtypes, proallargtypes), and that is not already
  documented above. These are the catalog's own I/O and lookup functions: regprocout(oid),
  regclassin(cstring), array_in(cstring, oid, int4), nextval(regclass). An integer passed to
  one of them is an implicit reg* cast that names no reg* type. A name that also has an
  overload without such a type (max(oid) next to max(int4)) is left out: the text cannot tell
  which overload a call resolves to, and flagging every max() would flag most reproducers.
- system_columns: the attname of every system attribute in src/backend/catalog/heap.c (xmin,
  xmax, cmin, cmax, ctid, tableoid): their values come from the build's transaction and catalog
  state, not from the reproducer.
- psql_pset_options: every option name do_pset() in src/bin/psql/command.c compares with
  strcmp(param, "..."), each with the refs that have it. The psql binary comes from the build
  under test: an option some release lacks ("display_true" is new in 19) answers differently
  on the builds that lack it, so the classifier flags a \\pset of any option not in every ref.
- overloaded: function names that ALSO have a func_signature in another doc/src/sgml/func*
  section (age(xid) next to age(timestamp)). Which overload a call resolves to is not decidable
  from the text, so the classifier flags them too; they are listed so a reader sees the cost.

The union over master and every REL_14_STABLE.. branch present is taken: a name removed in a
later release still steers on the builds that have it. The output records each ref and sha.

    python3 pg_claim_gate/data/steering_build.py TREE out.json --pin steering_catalog.json

rebuilds from the shas recorded in an earlier output instead of the refs' current heads, so the
committed file can be rebuilt byte for byte after a branch has moved."""
from __future__ import annotations

import json
import re
import subprocess
import sys

BRANCHES = ("master", "origin/REL_14_STABLE", "origin/REL_15_STABLE", "origin/REL_16_STABLE",
            "origin/REL_17_STABLE", "origin/REL_18_STABLE", "origin/REL_19_STABLE")
SECTIONS = ("functions-info", "functions-admin")
_SIG = re.compile(r'<para role="func_signature">(.*?)</para>', re.S)
_FUNC = re.compile(r"<function>([A-Za-z_][A-Za-z0-9_]*)</function>")
_SECT1 = re.compile(r'<sect1 id="([^"]+)"')
_SECT2 = re.compile(r'<sect2 id="([^"]+)"')
_CATALOG = re.compile(r"^CATALOG\(\s*(\w+)\s*,", re.M)
_VIEW = re.compile(r"CREATE\s+(?:OR\s+REPLACE\s+)?(?:RECURSIVE\s+)?VIEW\s+(?:pg_catalog\.)?(\w+)",
                   re.I)
_REGTYPE = re.compile(r"typname\s*=>\s*'(reg\w+)'")
_PROC_ENTRY = re.compile(r"\n(?=\{ )")
_KV = re.compile(r"(\w+) => '((?:[^'\\]|\\.)*)'")
_SYSATTR = re.compile(r'\.attname = \{"(\w+)"\}')
_PSET = re.compile(r'strcmp\(param, "([a-z_]+)"\)')
OID_FAMILY = ("oid", "xid", "xid8", "cid", "tid", "oidvector")


def git(tree: str, *args: str) -> str:
    return subprocess.run(["git", "-C", tree, *args], check=True, capture_output=True,
                          text=True).stdout


def show(tree: str, ref: str, path: str) -> str | None:
    r = subprocess.run(["git", "-C", tree, "show", f"{ref}:{path}"], capture_output=True,
                       text=True)
    return r.stdout if r.returncode == 0 else None


def ls(tree: str, ref: str, path: str) -> list[str]:
    return git(tree, "ls-tree", "--name-only", f"{ref}:{path}").split()


def sect1_bodies(text: str) -> list[tuple[str, str]]:
    """(sect1 id, body) for every sect1 in text."""
    marks = [(m.start(), m.group(1)) for m in _SECT1.finditer(text)]
    out = []
    for pos, sid in marks:
        end = text.find("</sect1>", pos)
        out.append((sid, text[pos:end if end > 0 else len(text)]))
    return out


def signatures(body: str) -> list[tuple[str, str]]:
    """(function name, sect2 id) of every func_signature paragraph of a sect1 body."""
    out = []
    s2 = [(m.start(), m.group(1)) for m in _SECT2.finditer(body)]
    for m in _SIG.finditer(body):
        sect = ""
        for pos, sid in s2:
            if pos < m.start():
                sect = sid
        f = _FUNC.search(m.group(1))
        if f:
            out.append((f.group(1).lower(), sect))
    return out


def doc_files(tree: str, ref: str) -> list[str]:
    names = ls(tree, ref, "doc/src/sgml")
    files = [f"doc/src/sgml/{n}" for n in names if n == "func.sgml"]
    if "func" in names:
        files += [f"doc/src/sgml/func/{n}" for n in ls(tree, ref, "doc/src/sgml/func")
                  if n.endswith(".sgml")]
    return files


def proc_types(text: str) -> list[tuple[str, list[str]]]:
    """(proname, every type in its signature) for each entry of a pg_proc.dat text."""
    out = []
    for ent in _PROC_ENTRY.split(text):
        kv = dict(_KV.findall(ent))
        if "proname" in kv:
            types = ([kv.get("prorettype", "")] + kv.get("proargtypes", "").split()
                     + re.findall(r"\w+", kv.get("proallargtypes", "")))
            out.append((kv["proname"].lower(), types))
    return out


def build(tree: str, pin: dict | None = None) -> dict:
    funcs: dict[str, set] = {}
    elsewhere: set[str] = set()
    rels: set[str] = set()
    regs: set[str] = set()
    sysattrs: set[str] = set()
    pset: dict[str, list] = {}
    procs: list[tuple[str, list[str]]] = []
    refs = {}
    for ref in BRANCHES:
        if pin is not None:
            if ref not in pin:
                continue
            sha = pin[ref]
        else:
            try:
                sha = git(tree, "rev-parse", ref).strip()
            except subprocess.CalledProcessError:
                continue
        refs[ref] = sha
        name_of_ref = ref
        ref = sha
        for path in doc_files(tree, ref):
            text = show(tree, ref, path) or ""
            for sid, body in sect1_bodies(text):
                for name, s2 in signatures(body):
                    if sid in SECTIONS:
                        funcs.setdefault(name, set()).add(f"{path.split('/')[-1]}#{s2 or sid}")
                    else:
                        elsewhere.add(name)
        for h in ls(tree, ref, "src/include/catalog"):
            if h.endswith(".h"):
                rels.update(_CATALOG.findall(show(tree, ref, f"src/include/catalog/{h}") or ""))
        rels.update(v.lower() for v in
                    _VIEW.findall(show(tree, ref, "src/backend/catalog/system_views.sql") or ""))
        regs.update(_REGTYPE.findall(show(tree, ref, "src/include/catalog/pg_type.dat") or ""))
        procs += proc_types(show(tree, ref, "src/include/catalog/pg_proc.dat") or "")
        sysattrs.update(_SYSATTR.findall(show(tree, ref, "src/backend/catalog/heap.c") or ""))
        for opt in sorted(set(_PSET.findall(show(tree, ref, "src/bin/psql/command.c") or ""))):
            pset.setdefault(opt, []).append(name_of_ref)
    family = set(OID_FAMILY) | regs
    family |= {"_" + t for t in family}
    hit: dict[str, str] = {}
    plain: set[str] = set()
    for name, types in procs:
        fam = [t for t in types if t in family]
        if fam:
            hit.setdefault(name, fam[0])
        else:
            plain.add(name)
    oid_funcs = {n: f"pg_proc.dat: signature has {t}" for n, t in sorted(hit.items())
                 if n not in plain and n not in funcs and not n.startswith("pg_")}
    return {
        "schema": "pg_claim_gate/steering-catalog/v3",
        "source": {"tree": "postgresql.git", "refs": refs,
                   "functions": "func_signature names of sect1 functions-info and "
                                "functions-admin (doc/src/sgml/func/func-info.sgml, "
                                "func-admin.sgml on master; doc/src/sgml/func.sgml before)",
                   "relations": "CATALOG() in src/include/catalog/*.h and CREATE VIEW in "
                                "src/backend/catalog/system_views.sql",
                   "reg_types": "typname reg* in src/include/catalog/pg_type.dat",
                   "oid_functions": "proname in src/include/catalog/pg_proc.dat whose every "
                                    "overload has an oid-family or reg* type in its signature",
                   "system_columns": ".attname of the system attributes in "
                                     "src/backend/catalog/heap.c",
                   "psql_pset_options": "strcmp(param, ...) in do_pset(), "
                                        "src/bin/psql/command.c",
                   "builder": "pg_claim_gate/data/steering_build.py"},
        "functions": {k: sorted(v) for k, v in sorted(funcs.items())},
        "overloaded": sorted(n for n in funcs if n in elsewhere),
        "relations": sorted(r for r in rels if r.startswith("pg_")),
        "reg_types": sorted(regs),
        "oid_functions": oid_funcs,
        "system_columns": sorted(sysattrs),
        "psql_pset_options": {k: v for k, v in sorted(pset.items())},
    }


def main(argv: list[str]) -> int:
    pin = None
    if "--pin" in argv:
        k = argv.index("--pin")
        with open(argv[k + 1]) as f:
            pin = json.load(f)["source"]["refs"]
        argv = argv[:k] + argv[k + 2:]
    d = build(argv[1], pin)
    text = json.dumps(d, indent=1, sort_keys=True) + "\n"
    if len(argv) > 2:
        with open(argv[2], "w") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
