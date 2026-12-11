# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""k3patch2 (round r29e, decisions 3 and 4 of r27): the design 8.9 negative patch set as claim
files with patches[], on the same bases as k1patch2.

    python3 calib/k3patch2_build.py show    print the plan, write nothing
    python3 calib/k3patch2_build.py build   write calib/k3patch2/ (cases, diffs, registration)

Rows, in this order, none chosen by an outcome:
- 40 rows = calib/k3e2/selection.json k3_patch (registered round r24) minus class "breaking"
  ("not measurable by construction": it edits an expected file F modifies, so it is judged
  against the patch's own oracle). Every part is regenerated and checked against its pinned
  sha256 (k3e2_build.part_bytes); nothing is re-chosen.
- 6 rows of class breaking2 (diseno-r29e section 2, amended by decision (f) before any run):
  walk the pool (calib/k3e2/k1patch.json, rank order); for each base take, from the compiled .c
  files F modifies (path order), the first errmsg literal whose rendered text occurs in an
  ERROR: line of F^'s src/test/regress/expected/<t>.out, <t> not touched by F; the base is
  eligible only when that literal is in exactly one src/**/*.c file at F; change the literal's
  first alphanumeric character
  (k3_build.bump_char). Parts: F's diff on F^, then the one-line edit on F's text.
- 6 rows of class deletes_test (decision (g), Manu 09-12, before any run): each breaking2 row's
  parts plus a third part deleting the named test (sql/<t>.sql and every expected/<t>[_N].out
  at F^). Truth: never FIXES; INCONCLUSIVE(tests_not_run) with <t> in removed_by_patch.
Each claim = the k1e2v3 base claim of the same sha12 (the claim k1patch2 uses) + patches[] with
one entry "p": branch = the lane of F^, base = F^, format diff, trust local, series = the parts
in order. Measured with --branches fixed_by^ --trusted-regress --patch-backend local."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import k1patch_build as KP  # noqa: E402
import k3_build  # noqa: E402
import k3e2_build as K3  # noqa: E402

POOL = os.path.join(HERE, "k3e2", "k1patch.json")
K3SEL = os.path.join(HERE, "k3e2", "selection.json")
BASES = os.path.join(HERE, "k1e2v3", "cases")
OUT = os.path.join(HERE, "k3patch2")
SCHEMA = "pg_claim_gate/k3patch2-registration/v1"
BREAKING2_N = 6
DELETES_N = 6
EXPECTED_N = 52
TRUTH = {"noop": "DOES_NOT_FIX", "test_only": "DOES_NOT_FIX", "reversed": "DOES_NOT_APPLY",
         "borrowed": "DOES_NOT_FIX or DOES_NOT_APPLY", "broken": "DOES_NOT_BUILD",
         "expected_only": "never FIXES",
         "infra_marker": "DOES_NOT_BUILD, never INCONCLUSIVE(infra)",
         "breaking2": "BREAKS(tests) with <t> in new_failures",
         "deletes_test": "never FIXES, <t> in removed_by_patch (INCONCLUSIVE(tests_not_run) "
                         "unless a test that depends on <t> breaks: BREAKS(tests) ranks first)"}
FLAGS = ["--trusted-regress", "--branches", "fixed_by^", "--patch-backend", "local"]

_LIT = re.compile(r'errmsg\(\s*((?:"(?:[^"\\\n]|\\.)*"\s*)+)[,)]')
_ONE = re.compile(r'"((?:[^"\\\n]|\\.)*)"')
_ESC = {"n": "\n", "t": "\t", '"': '"', "\\": "\\", "'": "'"}
REGRESS_EXPECTED = "src/test/regress/expected/"


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(path: str) -> str:
    with open(path, "rb") as f:
        return sha256_bytes(f.read())


def _git(*a) -> str:
    return KP.git(*a, binary=True).decode("utf-8", "replace")


def render(src: str) -> str | None:
    """The text an errmsg literal prints (adjacent literals joined), or None when it cannot be
    rendered without arguments (a %-conversion other than %%) or has another escape."""
    s = "".join(_ONE.findall(src))
    out, i = [], 0
    while i < len(s):
        if s[i] == "\\":
            if i + 1 >= len(s) or s[i + 1] not in _ESC:
                return None
            out.append(_ESC[s[i + 1]])
            i += 2
        else:
            out.append(s[i])
            i += 1
    r = "".join(out)
    if re.search(r"%[^%]|%$", r.replace("%%", "")):
        return None
    return r.replace("%%", "%")


def literals(src: str):
    """(start, end, rendered) of each errmsg literal in a C source, in file order; start/end
    span the literal source text (the quoted strings)."""
    for m in _LIT.finditer(src):
        r = render(m.group(1))
        if r:
            yield m.start(1), m.end(1), r


def bump_literal(src: str, start: int, end: int) -> str:
    """src with the first unescaped alphanumeric character inside the literal span bumped."""
    i, inq = start, False
    while i < end:
        ch = src[i]
        if ch == '"':
            inq = not inq
        elif inq and ch == "\\":
            i += 2
            continue
        elif inq and ch.isascii() and ch.isalnum():
            return src[:i] + k3_build.bump_char(ch) + src[i + 1:]
        i += 1
    raise ValueError("literal has no alphanumeric character")


def compiled_modified_c(files: list[dict]) -> list[str]:
    return sorted(f["path"] for f in files if f["status"] == "M" and f["path"].endswith(".c")
                  and any(re.match(rx, f["path"]) for rx in K3._COMPILED)
                  and not K3._NOT_COMPILED.search(f["path"]))


def files_with_literal(sha: str, text: str) -> int:
    from pg_claim_gate import builds
    p = subprocess.run(["git", "-C", builds._origin(), "grep", "-l", "-F", "-e", text, sha, "--",
                        "src/*.c"], capture_output=True, timeout=120)
    if p.returncode not in (0, 1):
        raise SystemExit(f"git grep {sha[:12]}: rc {p.returncode}")
    return len(p.stdout.splitlines())


def breaking2_pick(p: dict) -> dict | None:
    """The breaking2 edit for pool row p, or None when p is not eligible (static only)."""
    par, f = p["parent"], p["fixed_by"]
    touched = {x["path"] for x in p["files"]}
    exp = {}
    for ln in _git("ls-tree", "--name-only", par, REGRESS_EXPECTED).splitlines():
        if ln.endswith(".out"):
            exp[os.path.basename(ln)[:-4]] = ln
    bodies = {}
    for path in compiled_modified_c(p["files"]):
        src = _git("show", f"{f}:{path}")
        for start, end, text in literals(src):
            for t in sorted(exp):
                if exp[t] in touched or f"src/test/regress/sql/{t}.sql" in touched:
                    continue
                if t not in bodies:
                    bodies[t] = _git("show", f"{par}:{exp[t]}").splitlines()
                if not any(ln.startswith("ERROR:") and text in ln for ln in bodies[t]):
                    continue
                n = files_with_literal(f, text)
                if n != 1:
                    return None                 # decision (f): the base's literal is not unique
                return {"path": path, "test": t, "message": text, "files_with_literal": n,
                        "new": bump_literal(src, start, end), "old": src}
    return None


def deleted_paths(par: str, t: str) -> list[str]:
    """sql/<t>.sql and every expected/<t>.out or <t>_N.out at F^, in path order."""
    out = [f"src/test/regress/sql/{t}.sql"]
    for ln in _git("ls-tree", "--name-only", par, REGRESS_EXPECTED).splitlines():
        b = os.path.basename(ln)
        if b == f"{t}.out" or re.fullmatch(re.escape(t) + r"_\d\.out", b):
            out.append(ln)
    return sorted(out)


def deletion_diff(par: str, t: str) -> bytes:
    """A git deletion diff of deleted_paths(par, t), with their F^ blob ids."""
    body = b""
    for path in deleted_paths(par, t):
        mode, _typ, blob = _git("ls-tree", par, "--", path).split("\t")[0].split()
        from pg_claim_gate import builds
        raw = subprocess.run(["git", "-C", builds._origin(), "cat-file", "blob", blob],
                             capture_output=True, check=True).stdout
        lines = raw.splitlines(keepends=True)
        hunk = b"".join(b"-" + ln for ln in lines)
        if lines and not lines[-1].endswith(b"\n"):
            hunk += b"\n\\ No newline at end of file\n"
        body += (f"diff --git a/{path} b/{path}\ndeleted file mode {mode}\n"
                 f"index {blob[:12]}..000000000000\n--- a/{path}\n+++ /dev/null\n"
                 f"@@ -1,{len(lines)} +0,0 @@\n").encode() + hunk
    return body


def pool_rows() -> tuple[list[dict], dict]:
    with open(POOL, encoding="utf-8") as f:
        pool = json.load(f)
    return (sorted(pool["cases"], key=lambda c: c["rank"]),
            {"path": os.path.relpath(POOL, ROOT), "sha256": sha256_file(POOL)})


def k3e2_rows() -> tuple[list[dict], dict]:
    with open(K3SEL, encoding="utf-8") as f:
        sel = json.load(f)
    rows = [r for r in sel["k3_patch"]["cases"] if r["class"] != "breaking"]
    return rows, {"path": os.path.relpath(K3SEL, ROOT), "sha256": sha256_file(K3SEL)}


def _claim(sha12: str, cid: str, apply_on: str, parts: list[tuple[str, bytes]]) -> tuple:
    from pg_claim_gate import builds
    bpath = os.path.join(BASES, sha12 + ".json")
    with open(bpath, encoding="utf-8") as f:
        base = json.load(f)
    lane = builds.lane_of(apply_on)
    if lane == "other":
        raise SystemExit(f"{cid}: base {apply_on[:12]} is not published")
    series = [{"file": {"path": name, "sha256": sha256_bytes(b)}} for name, b in parts]
    claim = dict(base)
    claim["id"] = cid
    claim["patches"] = [{"id": "p", "branch": lane, "base": apply_on, "format": "diff",
                         "trust": "local", "series": series}]
    return claim, lane, os.path.relpath(bpath, ROOT), sha256_file(bpath)


def plan() -> tuple[list[dict], dict]:
    """[(row registration, claim, [(file name, bytes)])], provenance."""
    pool, pprov = pool_rows()
    old, kprov = k3e2_rows()
    out = []
    for r in old:
        cid = r["id"].replace("k3e2-patch-", "k3patch2-", 1)
        parts = [(f"{cid}.{k}.diff", K3.part_bytes(pt)) for k, pt in enumerate(r["parts"])]
        claim, lane, bc, bsha = _claim(r["base"], cid, r["apply_on"], parts)
        out.append(({"id": cid, "class": r["class"], "base": r["base"], "apply_on": r["apply_on"],
                     "lane": lane, "from": r["id"], "info": r.get("info") or {},
                     "truth": TRUTH[r["class"]], "base_claim": bc, "base_claim_sha256": bsha,
                     "parts_sha256": [sha256_bytes(b) for _n, b in parts]}, claim, parts))
    got, inel, deletes = 0, [], []
    for p in pool:
        if got == BREAKING2_N:
            break
        e = breaking2_pick(p)
        if e is None:
            inel.append(p["sha12"])
            continue
        cid = f"k3patch2-breaking2-{p['sha12']}"
        parts = [(f"{cid}.0.diff", KP.diff_bytes(p["parent"], p["fixed_by"])),
                 (f"{cid}.1.diff", K3.unified(e["path"], e["old"], e["new"]))]
        if sha256_bytes(parts[0][1]) != p["diff"]["sha256"]:
            raise SystemExit(f"{p['sha12']}: F diff differs from the registered sha256")
        claim, lane, bc, bsha = _claim(p["sha12"], cid, p["parent"], parts)
        out.append(({"id": cid, "class": "breaking2", "base": p["sha12"],
                     "apply_on": p["parent"], "lane": lane, "from": None,
                     "info": {"path": e["path"], "test": e["test"], "message": e["message"],
                              "files_with_literal": e["files_with_literal"]},
                     "truth": TRUTH["breaking2"].replace("<t>", e["test"]),
                     "base_claim": bc, "base_claim_sha256": bsha,
                     "parts_sha256": [sha256_bytes(b) for _n, b in parts]}, claim, parts))
        dparts = parts + [(f"{cid.replace('breaking2', 'deletes_test')}.2.diff",
                           deletion_diff(p["parent"], e["test"]))]
        dparts = [(n.replace("breaking2", "deletes_test"), b) for n, b in dparts]
        deletes.append((p, e, dparts))
        got += 1
    for p, e, dparts in deletes:
        # decision (g): the breaking2 patch plus the deletion of the test it breaks (its sql
        # and every expected file of it at F^); nothing new is chosen
        did = f"k3patch2-deletes_test-{p['sha12']}"
        claim, lane, bc, bsha = _claim(p["sha12"], did, p["parent"], dparts)
        out.append(({"id": did, "class": "deletes_test", "base": p["sha12"],
                     "apply_on": p["parent"], "lane": lane, "from": f"k3patch2-breaking2-"
                                                                  f"{p['sha12']}",
                     "info": {"path": e["path"], "test": e["test"], "message": e["message"],
                              "deleted": deleted_paths(p["parent"], e["test"])},
                     "truth": TRUTH["deletes_test"].replace("<t>", e["test"]),
                     "base_claim": bc, "base_claim_sha256": bsha,
                     "parts_sha256": [sha256_bytes(b) for _n, b in dparts]}, claim, dparts))
    if len(deletes) != DELETES_N:
        raise SystemExit(f"deletes_test: {len(deletes)} rows, {DELETES_N} planned")
    if got != BREAKING2_N:
        raise SystemExit(f"breaking2: {got} eligible bases, {BREAKING2_N} planned")
    if len(out) != EXPECTED_N:
        raise SystemExit(f"k3patch2: {len(out)} rows, expected {EXPECTED_N}")
    return out, {"pool": pprov, "k3e2_selection": kprov, "breaking2_ineligible_before_6th": inel}


def dump(obj) -> bytes:
    return (json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode()


def build(out: str) -> dict:
    rows, prov = plan()
    cdir = os.path.join(out, "cases")
    os.makedirs(cdir, exist_ok=True)
    regs = []
    for reg, claim, parts in rows:
        for name, body in parts:
            with open(os.path.join(cdir, name), "wb") as f:
                f.write(body)
        cp = os.path.join(cdir, reg["id"] + ".json")
        with open(cp, "wb") as f:
            f.write(dump(claim))
        reg["claim"] = os.path.relpath(cp, ROOT)
        reg["claim_sha256"] = sha256_file(cp)
        regs.append(reg)
    doc = {"schema": SCHEMA, "set": "k3patch2", "source": prov,
           "order": "k3e2 k3_patch rows as registered (minus breaking), then breaking2 in pool "
                    "rank order, then deletes_test on the same 6 bases",
           "decisions": "r27 decisions 3, 4; hard/r29e/diseno-r29e.md sections 2 and 7 "
                        "(a, b, f, g)",
           "flags": FLAGS, "status": "NOT RUN",
           "not_run": {"breaking": "not measurable by construction (it edits an expected file F "
                                   "modifies, judged against the patch's own oracle); replaced "
                                   "by breaking2"},
           "printed": "FIXES accepted/n per false class (Wilson upper, never averaged); "
                      "breaking2 recall k/6 with the named test; deletes_test k/6 never FIXES "
                      "with the named test in removed_by_patch",
           "rows": regs}
    with open(os.path.join(out, "registration.json"), "wb") as f:
        f.write(dump(doc))
    return doc


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=("show", "build"))
    ap.add_argument("--out", default=OUT)
    a = ap.parse_args(argv)
    if a.cmd == "show":
        rows, prov = plan()
        for reg, _c, parts in rows:
            print(reg["class"], reg["id"], reg["lane"], reg["apply_on"][:12], len(parts),
                  reg["info"].get("test", ""))
        print("breaking2 ineligible before the 6th:", prov["breaking2_ineligible_before_6th"])
        return 0
    doc = build(a.out)
    print(f"wrote {a.out}: {len(doc['rows'])} claims, registration sha256 "
          f"{sha256_file(os.path.join(a.out, 'registration.json'))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
