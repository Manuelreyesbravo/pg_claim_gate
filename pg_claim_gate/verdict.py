# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""verdict.json / verdict.md writers and ``rerun``.

verdict.json carries what contract.md section 4 asks for: per build the commit sha, the
configure flags and their digest, the install digest, the sandbox backend, limits and Landlock
ABI, and per repetition the sha256 of the raw output with excerpts; for the claim its sha256
(of the file bytes and of its canonical JSON), the sha256 of every setup/step text, the oracle,
the extractor-added statements, the NOT RUN list, and the tool version with the git state of
the tool's own tree. The claim document itself is embedded so that ``rerun`` needs nothing
else. Local paths (install prefix, build logs) are deliberately left out.

verdict.md is the short page a committer reads: what was claimed, what was measured, which
evidence stands on its own and which still needs a human.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import time

from . import bisect as bisect_mod
from . import oracles, verify

TOOL_NAME = "pg_claim_gate"
TOOL_VERSION = "0.0.2-e2-dev"
# e2-status 3.4: the code's names; design-e2's "pcg-verdict/v2" is this v1. rerun reads
# bisect.ACCEPTED_VERDICT_SCHEMAS (v0 from E1, v1 from E2).
VERDICT_SCHEMA = bisect_mod.VERDICT_SCHEMA_V1
ACCEPTED_SCHEMAS = bisect_mod.ACCEPTED_VERDICT_SCHEMAS
_CODE_FILES = ("contract.md", "claim.schema.json")


# ------------------------------------------------------------------ tool state
def tool_state() -> dict:
    """Version, git commit and dirtiness of the tool's tree, plus a digest of the code that
    decides (the package's .py files, the contract and the schema)."""
    root = verify.ROOT
    st = {"name": TOOL_NAME, "version": TOOL_VERSION, "git_commit": None, "git_dirty": None}
    try:
        r = subprocess.run(["git", "-C", root, "rev-parse", "--verify", "--quiet", "HEAD"],
                           capture_output=True, timeout=30)
        st["git_commit"] = r.stdout.decode().strip() or None
        r = subprocess.run(["git", "-C", root, "status", "--porcelain", "--", "."],
                           capture_output=True, timeout=30)
        if r.returncode == 0:
            st["git_dirty"] = bool(r.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        pass
    h = hashlib.sha256()
    pkg = os.path.join(root, "pg_claim_gate")
    names = sorted(f"pg_claim_gate/{n}" for n in os.listdir(pkg) if n.endswith(".py"))
    for rel in names + list(_CODE_FILES):
        try:
            with open(os.path.join(root, rel), "rb") as f:
                data = f.read()
        except OSError:
            continue
        h.update(rel.encode() + b"\0" + hashlib.sha256(data).digest())
    st["code_sha256"] = h.hexdigest()
    return st


# ------------------------------------------------------------------ the document
def _extractor_added(claim: dict) -> tuple[list, list]:
    """(extractor-added statements, statements without provenance). Every setup/step
    statement needs a provenance entry (contract section 2): a claim without provenance lists
    all of them."""
    prov = [p for p in claim.get("provenance") or [] if isinstance(p, dict)]
    added = [{"part": p.get("part"), "index": p.get("index"), "reason": p.get("reason", "")}
             for p in prov if p.get("extractor_added")]
    have = {(p.get("part"), p.get("index")) for p in prov}
    rep = claim.get("reproducer") or {}
    missing = [{"part": part, "index": i}
               for part in ("setup", "steps") for i in range(len(rep.get(part) or []))
               if (part, i) not in have]
    return added, missing


def _provenance(claim: dict, missing: list) -> dict:
    """summary.provenance: absent | partial | full, and whether the spans were checked. A
    span can only be checked against the source text carried in the claim (source.text);
    without it the spans are 'unchecked' (self-declared)."""
    rep = claim.get("reproducer") or {}
    total = sum(len(rep.get(p) or []) for p in ("setup", "steps"))
    if total and len(missing) == total:
        level = "absent"
    elif missing:
        level = "partial"
    else:
        level = "full"
    text = (claim.get("source") or {}).get("text")
    spans = [p for p in claim.get("provenance") or []
             if isinstance(p, dict) and p.get("span") and not p.get("extractor_added")]
    if not isinstance(text, str) or not text:
        st = "unchecked"
        bad = []
    else:
        bad = [{"part": p.get("part"), "index": p.get("index")} for p in spans
               if p["span"] not in text]
        st = "mismatch" if bad else ("verified" if spans else "none")
    return {"level": level, "statements": total, "without": len(missing), "spans": st,
            "spans_not_in_source": bad}


def provenance_level(claim: dict) -> str:
    """absent | partial | full: how many setup/step statements carry a provenance entry."""
    return _provenance(claim, _extractor_added(claim)[1])["level"]


# Who vouches for the provenance (P1/P2: origin, not text). Entries and source.text are
# written by whoever wrote the claim, so on their own they tie the claim to nothing: a
# reporter can list an entry per statement and paste the same text as the "source". The
# harness vouches only for what it reads itself: a git source (source.commit in the
# harness's own PostgreSQL tree, PCG_PG_ORIGIN) and the files it names at that commit.
#
# D4-PROV: provenance covers every reporter-written ELEMENT, not only the statements it
# lists. The elements are: each setup and step statement (the differential q/q1/q2 are step
# indices, so they are covered by the step they name), the isolation spec, each
# reproducer setting, each oracle.settings_a / settings_b key, oracle.expected, each
# oracle.blocks[i].expected, oracle.signature and each oracle.expect_by_branch value. Each
# element is either harness-verified against the git source or "unsourced":
#   - a statement: its one entry's span is the whole statement, and the harness finds it
#     in the source file (source.path, or notes.test_file as the calibration builders
#     write it) at a line start, after the end of the previous located statement (setup,
#     then steps): order, repetition and overlap are checked without any claim offset; an
#     offset, if given, must be the line where the harness found the span; an
#     extractor-added statement is, byte for byte, the file its reason (or entry path)
#     names at the same commit;
#   - spec: an entry {"part": "spec", "path"} whose file at the commit is the spec;
#   - a setting k: an entry {"part": "settings", "key": k, "path"} whose file at the commit
#     assigns k that value (a "k = v" line or a SET command), or, without an entry, the
#     --temp-config file named by REGRESS_OPTS in the Makefile of the source file's module
#     (what pg_regress itself would load);
#   - oracle.settings_a / settings_b: an entry {"part": "oracle", "field": "settings_a",
#     "key": k, "path"}, checked like a setting;
#   - expected output (oracle.expected, oracle.blocks): non-empty text found at a line
#     start of the expected file (an entry {"part": "oracle", "field": ..., "path"}, else
#     notes.expected_file), the blocks in order, each after the previous one;
#   - oracle.signature and expect_by_branch: observations the claim declares; no source
#     file holds them, so they are always unsourced.
# One unsourced element makes the provenance "partial", treated as "absent": the headline
# says so, and calibration sets and the public demo refuse it (calib/registry.py). origin
# by=harness only when every element is harness-verified.
_SHA40 = re.compile(r"^[0-9a-f]{40}$")
_REPO_PATH = re.compile(r"^(?:src|contrib|doc)/(?:[A-Za-z0-9_+-][A-Za-z0-9_.+-]*/)*"
                        r"[A-Za-z0-9_+-][A-Za-z0-9_.+-]*$")
_REASON_PATH = re.compile(r"(?<![\w/.])((?:src|contrib)/[A-Za-z0-9_./+-]+)")
_MODULE = re.compile(r"^((?:contrib|src/test/modules)/[A-Za-z0-9_.+-]+)/")
_ASSIGN = re.compile(r"(?i)^\s*(?:set\s+(?:session\s+|local\s+)?)?([A-Za-z_][\w.]*)\s*"
                     r"(?:=|\s+to\s+)\s*(.*?)\s*;?\s*$")
_ORACLE_FIELDS = ("expected", "blocks", "settings_a", "settings_b", "signature",
                  "expect_by_branch")
_BLOBS: dict = {}


def _git_blob(commit: str, path: str) -> str | None:
    if not (_SHA40.match(commit or "") and _REPO_PATH.match(path or "")) or ".." in path:
        return None
    key = (commit, path)
    if key not in _BLOBS:
        from . import builds
        try:
            r = subprocess.run(["git", "-C", builds._origin(), "show", f"{commit}:{path}"],
                               capture_output=True, timeout=60)
            _BLOBS[key] = r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None
        except (OSError, subprocess.SubprocessError):
            _BLOBS[key] = None
    return _BLOBS[key]


def _claim_notes(claim: dict) -> dict:
    notes = claim.get("notes")
    if isinstance(notes, str):
        try:
            notes = json.loads(notes)
        except ValueError:
            notes = {}
    return notes if isinstance(notes, dict) else {}


def _setting_value(v) -> str:
    if isinstance(v, bool):
        return "on" if v else "off"
    return str(v)


def _assigns(text: str, key: str, value) -> bool:
    """Does the file assign key = value (configuration line or SET command)?"""
    want = _setting_value(value).strip().strip("'\"").lower()
    for line in text.split("\n"):
        line = line.split("#", 1)[0].split("--", 1)[0]
        m = _ASSIGN.match(line)
        if m and m.group(1).lower() == key.lower():
            got = m.group(2).strip().strip("'\"").lower()
            if got == want or (want in ("on", "true") and got in ("on", "true", "1")) or \
                    (want in ("off", "false") and got in ("off", "false", "0")):
                return True
    return False


def _temp_config(commit: str, path: str) -> str | None:
    """The --temp-config file pg_regress loads for the module that holds path, if any."""
    m = _MODULE.match(path or "")
    mk = _git_blob(commit, m.group(1) + "/Makefile") if m else None
    if not mk:
        return None
    mk = re.sub(r"\\\n", " ", mk)
    opts = " ".join(x.group(1) for x in re.finditer(r"(?m)^REGRESS_OPTS\s*[+:]?=\s*(.*)$", mk))
    t = re.search(r"--temp-config[= ]\s*\$\(top_srcdir\)/(\S+)", opts)
    return t.group(1) if t else None


def _at_line_start(text: str, s: str, start: int = 0) -> int:
    """First index >= start where s begins a line of text, or -1."""
    i = text.find(s, start)
    while i > 0 and text[i - 1] != "\n":
        i = text.find(s, i + 1)
    return i


def _entry_element(p: dict) -> str | None:
    """The element name a provenance entry is for, or None when it names no element."""
    part = p.get("part")
    if part in ("setup", "steps"):
        return f"{part}[{p.get('index')}]" if isinstance(p.get("index"), int) else None
    if part == "spec":
        return "spec"
    if part == "settings":
        return f"settings.{p['key']}" if isinstance(p.get("key"), str) else None
    if part == "oracle" and p.get("field") in _ORACLE_FIELDS:
        f = p["field"]
        if f == "blocks":           # one entry names the expected file of every block
            return "oracle.blocks"
        if f in ("settings_a", "settings_b", "expect_by_branch"):
            return f"oracle.{f}.{p['key']}" if isinstance(p.get("key"), str) else None
        return f"oracle.{f}"
    return None


# NEW-PROV-1 (round 5): "full" means the reproducer IS the harness's own extraction of the
# committer test, not "every element appears somewhere in the source". The element checks
# above only show that each statement is committer text; they cannot see a dropped step, a
# step cut short, a step moved into setup, or a whole file the claim chose to call
# extractor-added. So a claim whose elements are all verified is also re-extracted: the
# harness runs its own K1 extractor (calib/k1_build.py analyse + make_claim, the same rules
# that built every git-sourced calibration case: which test file, setup vs steps, statement
# boundaries, expected blocks) on (source.commit) in its own PostgreSQL tree, and the claim
# must equal that extraction exactly: the test path, every setup and step statement, every
# other reproducer field (settings, extensions, mode), and oracle.blocks. The first
# difference is named and makes the provenance partial. The extractor is never told which
# path the claim names; it picks the file itself, as it did for the calibration sets.
# E2 (round-6 sync, SYNC-R6-1): two claim layouts are registered, v1 (calib/k1 and the E1
# sets: core tests get test_setup.sql) and v2 (calib/k1e2: one setup item per file of the
# schedule dependencies, k1_build.schedule_setup). notes.claim_layout names the layout ("v2",
# else v1); the v2 setup FILES are recomputed here by k1_build.claim_setup from (commit, test),
# never read from the claim (notes.setup_files is not used). So the claim chooses only which of
# the harness's two extraction rules it is compared with, never a statement or a file.
# NEW-PROV-2 (round 6): the comparison covers the WHOLE reproducer and the WHOLE oracle
# object the extractor builds (kind, match, compare, blocks, and any field it may set later),
# not a list of fields: a field the claim adds, drops or changes is a difference. A flipped
# oracle.match (the committer test read as "the bug output"), compare multiset instead of
# regress, or an extra oracle field the judge reads (float_digits, step, expected) all change
# the judgment while every statement is still committer text, so none of them is "full".
CLAIM_LAYOUTS = ("v1", "v2", "v3")
_EXTRACTOR_REL = os.path.join("calib", "k1_build.py")
_ORACLE_RULES_REL = os.path.join("calib", "sets_build.py")
# round r27b: the harness's own isolation extraction (K1e2 slice (d), NEW-PROV-1 for kind
# isolation): calib/k1e2iso_build.py claim_for over the specs calib/k1_build.py picks
_ISO_BUILDER_REL = os.path.join("calib", "k1e2iso_build.py")
_EXTRACTIONS: dict = {}
_EXTRACTOR: list = []
_ORACLE_RULES: list = []


def _k1_extractor():
    """The K1 extractor module of this tree (calib/k1_build.py), or None if it is missing."""
    if not _EXTRACTOR:
        import importlib.util
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            _EXTRACTOR_REL)
        mod = None
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location("pg_claim_gate._k1_extractor", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        _EXTRACTOR.append(mod)
    return _EXTRACTOR[0]


def claim_layout(claim: dict) -> str:
    """The registered claim layout a claim is extracted under: "v2" when notes.claim_layout
    says so, else "v1"; any other declared value is returned as given (no extraction)."""
    lay = _claim_notes(claim).get("claim_layout")
    return "v1" if lay in (None, "", "v1") else lay if isinstance(lay, str) else repr(lay)


def _oracle_rules():
    """The case builders of this tree (calib/sets_build.py: derived_oracles), or None."""
    if not _ORACLE_RULES:
        import importlib.util
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            _ORACLE_RULES_REL)
        mod = None
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location("pg_claim_gate._oracle_rules", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        _ORACLE_RULES.append(mod)
    return _ORACLE_RULES[0]


_ISO_BUILDER: list = []
_ISO_EXTRACTIONS: dict = {}


def _iso_builder():
    """calib/k1e2iso_build.py of this tree, or None if it is missing."""
    if not _ISO_BUILDER:
        import importlib.util
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            _ISO_BUILDER_REL)
        mod = None
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location("pg_claim_gate._iso_builder", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        _ISO_BUILDER.append(mod)
    return _ISO_BUILDER[0]


def harness_isolation_extraction(commit: str) -> dict:
    """{"test_path", "reproducer", "oracle"} of the harness's isolation claim for commit
    (round r27b): the K1 extractor must exclude the commit as isolation_only, its spec list
    (k1_build._isolation_specs) gives spec_files[0], and k1e2iso_build.claim_for builds the
    reproducer (spec, judge_permutations) and the oracle (expected files) from git; or
    {"error": why}."""
    from . import builds
    key = (builds._origin(), commit)
    if key in _ISO_EXTRACTIONS:
        return _ISO_EXTRACTIONS[key]
    kb, ib = _k1_extractor(), _iso_builder()
    if kb is None or ib is None:
        out = {"error": "the harness isolation extractor is not in this tree"}
    elif not _SHA40.match(commit or ""):
        out = {"error": "source.commit is not a full commit id"}
    else:
        try:
            a = kb.analyse(key[0], commit)
            reason = (kb.first_reason(a) or ("",))[0]
            specs = kb._isolation_specs(key[0], commit) if reason == "isolation_only" else []
            if reason != "isolation_only" or not specs:
                out = {"error": "the harness extractor builds no isolation case from this "
                                f"commit ({reason or 'not isolation_only'})"}
            else:
                c = ib.claim_for({"sha": commit, "sha12": commit[:12], "spec_files": specs},
                                 ib._git_show, ib._git_ls)
                out = {"test_path": specs[0], "reproducer": c["reproducer"],
                       "oracle": c["oracle"]}
        except Exception as e:      # noqa: BLE001 - any failure: no extraction, no "full"
            out = {"error": f"the harness isolation extractor failed: {type(e).__name__}: "
                            f"{str(e)[:160]}"}
    _ISO_EXTRACTIONS[key] = out
    return out


def harness_extraction(commit: str, layout: str = "v1") -> dict:
    """{"test_path", "reproducer", "oracles", "blocks"} as the K1 extractor builds them from
    commit in the harness's PostgreSQL tree under claim layout v1 or v2, or {"error": why}
    when it builds no case. "oracles" is every oracle object this tree's case builders derive
    for the commit (calib/sets_build.py derived_oracles: the K1 output/regress oracle, and the
    kcrash and kerror oracles when their criteria hold); "blocks" is the K1 oracle's blocks.
    The oracles do not depend on the layout (make_claim's oracle ignores setup_files)."""
    from . import builds
    key = (builds._origin(), commit, layout)
    if key in _EXTRACTIONS:
        return _EXTRACTIONS[key]
    kb = _k1_extractor()
    if kb is None:
        out = {"error": f"the harness extractor ({_EXTRACTOR_REL}) is not in this tree"}
    elif not _SHA40.match(commit or ""):
        out = {"error": "source.commit is not a full commit id"}
    elif layout not in CLAIM_LAYOUTS:
        out = {"error": f"claim layout {layout[:40]!r} is not a registered layout "
                        f"({', '.join(CLAIM_LAYOUTS)})"}
    elif layout == "v2" and not hasattr(kb, "claim_setup"):
        out = {"error": "the harness extractor in this tree has no claim layout v2"}
    elif layout == "v3" and not hasattr(kb, "claim_prefix"):
        out = {"error": "the harness extractor in this tree has no claim layout v3"}
    else:
        try:
            a = kb.analyse(key[0], commit)
            files, ne, prefix = (None, None, None)
            if a.case is not None and layout == "v2":
                files, ne = kb.claim_setup(key[0], a)
            elif a.case is not None and layout == "v3":
                files, prefix, ne = kb.claim_prefix(key[0], a)
            if a.case is None:
                why = "; ".join(f"{r}: {d}" for r, d in a.excluded[:3]) or "no case"
                out = {"error": f"the harness extractor builds no case from this commit ({why})",
                       "test_path": a.test_path}
            elif ne is not None:
                out = {"error": f"the harness extractor builds no layout-{layout} case from "
                                f"this commit ({ne[0]}: {ne[1]})", "test_path": a.test_path}
            else:
                x = (kb.make_claim(key[0], a, "", files, layout="v3", prefix=prefix)
                     if layout == "v3" else kb.make_claim(key[0], a, "", files))
                rules = _oracle_rules()
                orcs = rules.derived_oracles(key[0], a) if rules is not None else [x["oracle"]]
                out = {"test_path": a.test_path, "reproducer": x["reproducer"],
                       "oracles": orcs, "blocks": x["oracle"].get("blocks")}
        except Exception as e:          # git error, undecodable file: no extraction at all
            out = {"error": f"the harness extractor failed on this commit ({type(e).__name__}: "
                            f"{str(e)[:120]})"}
    _EXTRACTIONS[key] = out
    return out


def _same(a, b) -> bool:
    """Exact equality as JSON values: 0 is not false, 1 is not true, 1.0 is not 1 (Python's
    == conflates them, and the judge does not: a block with "judged": 0 is judged)."""
    return (json.dumps(a, sort_keys=True, default=repr)
            == json.dumps(b, sort_keys=True, default=repr))


def _first_list_difference(name: str, got, want) -> dict | None:
    got = got if isinstance(got, list) else []
    head = "not the harness's extraction of the committer test: "
    for i in range(max(len(got), len(want))):
        e = f"{name}[{i}]"
        if i >= len(got):
            return {"element": e, "why": head + f"omitted (the extraction has {len(want)} "
                    f"{name} entries, the claim {len(got)})"}
        if i >= len(want):
            return {"element": e, "why": head + f"added (the extraction has only {len(want)} "
                    f"{name} entries)"}
        if not _same(got[i], want[i]):
            g, w = got[i], want[i]
            how = ("truncated (only part of the extraction's statement)"
                   if isinstance(g, str) and g and g in w else
                   "the extraction's statements before it are omitted"
                   if g in want[i + 1:] else "differs from the extraction")
            return {"element": e, "why": head + how}
    return None


def _field_difference(prefix: str, got: dict, want: dict, skip=()) -> dict | None:
    """The first field (sorted) whose presence or value differs between got and want, as
    {"element": prefix + field, "why"}; fields in skip are compared by the caller."""
    for k in sorted((set(got) | set(want)) - set(skip)):
        if (k in got) != (k in want) or not _same(got.get(k), want.get(k)):
            how = ("added by the claim (absent from it)" if k not in want else
                   "omitted by the claim" if k not in got else "differs from it")
            return {"element": f"{prefix}{k}", "why": f"not the harness's extraction ({how})"}
    return None


def extraction_difference(claim: dict) -> dict | None:
    """None when the claim's reproducer and oracle are exactly the harness's own extraction
    of the committer test at source.commit; else the first differing element {"element",
    "why"}. Both objects are compared whole (NEW-PROV-2): every field the extractor sets and
    every field the claim adds."""
    src = claim.get("source") or {}
    rep = claim.get("reproducer") if isinstance(claim.get("reproducer"), dict) else {}
    orc = claim.get("oracle") if isinstance(claim.get("oracle"), dict) else {}
    path = src.get("path") or _claim_notes(claim).get("test_file")
    if rep.get("kind") == "isolation":
        # round r27b: the same rule for isolation claims, whole reproducer and whole oracle
        x = harness_isolation_extraction(src.get("commit"))
        if "error" in x:
            return {"element": "source", "why": x["error"]}
        if path != x["test_path"]:
            return {"element": "source.path", "why": f"the harness's extractor picks "
                    f"{x['test_path']} for this commit, not {path}"}
        return (_field_difference("reproducer.", rep, x["reproducer"])
                or _field_difference("oracle.", orc, x["oracle"]))
    x = harness_extraction(src.get("commit"), claim_layout(claim))
    if "error" in x:
        return {"element": "source", "why": x["error"]}
    if path != x["test_path"]:
        return {"element": "source.path", "why": f"the harness's extractor picks "
                f"{x['test_path']} for this commit, not {path}"}
    want = x["reproducer"]
    for part in ("setup", "steps"):
        d = _first_list_difference(part, rep.get(part), want.get(part) or [])
        if d:
            return d
    d = _field_difference("reproducer.", rep, want, skip=("setup", "steps"))
    if d:
        return d
    orcs = [o for o in x.get("oracles") or [] if isinstance(o, dict)]
    if any(_same(orc, o) for o in orcs):
        return None
    # no derived oracle equals the claim's: name the first difference against the nearest one
    # (fewest differing fields; ties go to the K1 oracle, the first)
    def _ndiff(o: dict) -> int:
        return sum(1 for k in set(o) | set(orc)
                   if (k in o) != (k in orc) or not _same(o.get(k), orc.get(k)))
    worc = min(orcs, key=_ndiff) if orcs else {}
    if not _same(orc.get("kind"), worc.get("kind")):
        kinds = ", ".join(sorted({str(o.get("kind")) for o in orcs}))
        return {"element": "oracle.kind", "why": "not an oracle kind the harness's case "
                f"builders derive for this commit ({kinds})"}
    for f in ("expected", "settings_a", "settings_b"):
        if f in orc and f not in worc:
            return {"element": f"oracle.{f}", "why": "not part of the harness's extraction "
                    "(its expected output is oracle.blocks)"}
    d = _field_difference("oracle.", orc, worc, skip=("blocks",))
    if d:
        return d
    if "blocks" in orc or "blocks" in worc:
        d = _first_list_difference("blocks", orc.get("blocks"), worc.get("blocks") or [])
        if d:
            return {"element": "oracle." + d["element"], "why": d["why"]}
    return {"element": "oracle", "why": "not an oracle the harness's case builders derive "
            "for this commit"}


def provenance_coverage(claim: dict) -> dict:
    """{"level": "absent" | "partial" | "full", "elements": M, "unsourced": N,
    "unsourced_elements": [{"element", "why"}], "stray_entries": [...], "source": ...,
    "why": ...}. full = every reporter-written element is harness-verified (see above)."""
    src = claim.get("source") or {}
    rep = claim.get("reproducer") or {}
    orc = claim.get("oracle") or {}
    rep = rep if isinstance(rep, dict) else {}
    orc = orc if isinstance(orc, dict) else {}
    prov = [p for p in claim.get("provenance") or [] if isinstance(p, dict)]
    notes = _claim_notes(claim)
    # every reporter-written element, in a stable order
    names: list = []
    for part in ("setup", "steps"):
        items = rep.get(part)
        names += [f"{part}[{i}]" for i in range(len(items) if isinstance(items, list) else 0)]
    if isinstance(rep.get("spec"), str):
        names.append("spec")
    for k in (rep.get("settings") or {}) if isinstance(rep.get("settings"), dict) else ():
        names.append(f"settings.{k}")
    for f in ("settings_a", "settings_b"):
        if isinstance(orc.get(f), dict):
            names += [f"oracle.{f}.{k}" for k in orc[f]]
    if "expected" in orc:
        names.append("oracle.expected")
    blocks = orc.get("blocks") if isinstance(orc.get("blocks"), list) else []
    names += [f"oracle.blocks[{i}]" for i in range(len(blocks))]
    if "signature" in orc:
        names.append("oracle.signature")
    if isinstance(orc.get("expect_by_branch"), dict):
        names += [f"oracle.expect_by_branch.{b}" for b in orc["expect_by_branch"]]
    entries: dict = {}
    stray = []
    for p in prov:
        e = _entry_element(p)
        if e is None or e not in names and not (e == "oracle.blocks" and blocks):
            stray.append({"part": p.get("part"), "index": p.get("index"),
                          "why": "names no element of the claim"})
            continue
        entries.setdefault(e, []).append(p)
    out = {"level": "full", "elements": len(names), "unsourced": 0,
           "unsourced_elements": [], "stray_entries": stray, "source": "", "why": ""}
    why: dict = {}
    commit, path = src.get("commit"), src.get("path") or notes.get("test_file")
    text = None
    if src.get("kind") != "git" or not isinstance(commit, str) or not isinstance(path, str):
        nowhere = ("source is not a git commit and file the harness can read (source.kind "
                   "git, source.commit, source.path)")
    else:
        text = _git_blob(commit, path)
        nowhere = f"{commit[:12]}:{path} is not readable in the harness's PostgreSQL tree"
    if text is None:
        why = {n: nowhere for n in names}
        out["why"] = nowhere
    else:
        out["source"] = f"git {commit[:12]}:{path}"
        lines = text.split("\n")

        def blob(p, default=None):
            m = p.get("path") or default
            return _git_blob(commit, m.rstrip(".,;)")) if isinstance(m, str) and m else None

        # statements: the harness locates every span in the source file itself, in
        # reproducer order (setup, then steps), each one at a line start at or after the end
        # of the previous one. A claim-supplied offset is never used to find a span; when
        # one is given it must be the line where the harness found it. So reordered,
        # repeated or overlapping committer statements are unsourced (F1, round 4).
        cursor = 0
        for part in ("setup", "steps"):
            for i, stmt in enumerate(rep.get(part) or []):
                n = f"{part}[{i}]"
                es = entries.get(n)
                if not es:
                    why[n] = "no provenance entry"
                    continue
                spans = [p for p in es if not p.get("extractor_added")]
                for p in es:
                    if p.get("extractor_added"):
                        m = p.get("path") or next(
                            iter(_REASON_PATH.findall(str(p.get("reason", "")))), "")
                        b = blob({"path": m})
                        if b is None or b != stmt:
                            why[n] = ("extractor-added statement is not the file its reason "
                                      "names at the source commit")
                if not spans:
                    continue
                if len(spans) > 1 or len(spans) != len(es):
                    why[n] = "more than one provenance entry for the statement"
                    continue
                span, off = spans[0].get("span"), spans[0].get("offset")
                if not isinstance(span, str) or not span or span != stmt:
                    why[n] = "span is not the statement"
                    continue
                j = _at_line_start(text, span, cursor)
                if j < 0:
                    why[n] = ("statement out of source order, repeated or overlapping"
                              if _at_line_start(text, span) >= 0 else
                              "span not in the source file")
                    continue
                if off is not None and off != text.count("\n", 0, j) + 1:
                    why[n] = "span not at its offset"
                    continue
                cursor = j + len(span)
        if "spec" in names:
            es = entries.get("spec") or []
            if not es:
                why["spec"] = "no provenance entry"
            elif any(blob(p) != rep["spec"] for p in es):
                why["spec"] = "spec is not the file its entry names at the source commit"
        # settings
        conf = None
        rs = rep.get("settings") if isinstance(rep.get("settings"), dict) else {}
        for k, v in rs.items():
            n = f"settings.{k}"
            es = entries.get(n)
            if es:
                if any(not (b := blob(p)) or not _assigns(b, k, v) for p in es):
                    why[n] = "the file its entry names does not assign this value"
                continue
            if conf is None:
                cpath = _temp_config(commit, path)
                conf = (_git_blob(commit, cpath) if cpath else None) or ""
            if not conf or not _assigns(conf, k, v):
                why[n] = ("no provenance entry, and not set by the --temp-config file of the "
                          "source's module")
        for f in ("settings_a", "settings_b"):
            for k, v in (orc.get(f) or {}).items() if isinstance(orc.get(f), dict) else ():
                n = f"oracle.{f}.{k}"
                es = entries.get(n)
                if not es:
                    why[n] = "no provenance entry"
                elif any(not (b := blob(p, path)) or not _assigns(b, k, v) for p in es):
                    why[n] = "the file its entry names does not assign this value"
        # expected output
        exp_default = notes.get("expected_file")
        if "oracle.expected" in names:
            es = entries.get("oracle.expected") or []
            e = orc.get("expected")
            b = blob(es[0]) if es else None
            if not es:
                why["oracle.expected"] = "no provenance entry"
            elif not isinstance(e, str) or not e or b is None or _at_line_start(b, e) < 0:
                why["oracle.expected"] = "not in the expected file its entry names"
        if blocks:
            be = entries.get("oracle.blocks") or []
            b = blob(be[0]) if be else blob({}, exp_default)
            pos = 0
            for i, blk in enumerate(blocks):
                n = f"oracle.blocks[{i}]"
                e = blk.get("expected") if isinstance(blk, dict) else None
                if b is None:
                    why[n] = ("no expected file to check against (notes.expected_file or an "
                              "oracle.blocks entry)")
                    continue
                j = _at_line_start(b, e, pos) if isinstance(e, str) and e else -1
                if j < 0:
                    why[n] = "not in the expected file, in order, at a line start"
                else:
                    pos = j + len(e)
    for n in names:
        if n.startswith("oracle.signature") or n.startswith("oracle.expect_by_branch."):
            why[n] = "an observation the claim declares; no source file holds it"
    out["unsourced_elements"] = [{"element": n, "why": why[n]} for n in names if n in why]
    if text is not None and names and not out["unsourced_elements"]:
        # every element is committer text: it is "full" only if it is also exactly the
        # harness's own extraction (NEW-PROV-1, see harness_extraction above)
        d = extraction_difference(claim)
        if d:
            out["unsourced_elements"] = [d]
    out["unsourced"] = len(out["unsourced_elements"])
    if out["unsourced"] == 0 and names:
        out["level"] = "full"
    elif not prov and out["unsourced"] == len(names):
        out["level"] = "absent"
    else:
        out["level"] = "partial"
    if out["unsourced"] and not out["why"]:
        out["why"] = f"{out['unsourced']} of {len(names)} elements unsourced"
    return out


def provenance_level(claim: dict) -> str:
    """absent | partial | full over every reporter-written element (D4-PROV, see above)."""
    return provenance_coverage(claim)["level"]


def provenance_origin(claim: dict) -> dict:
    """{"by": "harness" | "claim", "source": "git <sha12>:<path>" | "", "why": ...,
    "unverified": [{"element", "why"}]}. "harness" only when every reporter-written element
    is harness-verified (D4-PROV)."""
    cov = provenance_coverage(claim)
    out = {"by": "harness" if cov["level"] == "full" else "claim", "source": cov["source"],
           "why": "" if cov["level"] == "full" else (cov["why"] or "no provenance entry"),
           "unverified": cov["unsourced_elements"]}
    if not (claim.get("provenance") or []) and cov["level"] != "full":
        out["why"] = "no provenance entry"
    return out


def provenance_headline(cov: dict) -> str:
    """The headline suffix for a provenance coverage (empty when full)."""
    if cov["level"] == "absent":
        return "; provenance: absent"
    if cov["level"] == "partial":
        return (f"; provenance: partial ({cov['unsourced']} of {cov['elements']} elements "
                "unsourced)")
    return ""


# D4-PROV: one unsourced element is treated as no provenance at all.
PROVENANCE_PARTIAL_NOTE = ("admissible for internal use only: some reporter-written elements "
                           "are not tied to a source the harness read itself; calibration "
                           "sets and the public demo refuse such a claim")


# A claim without provenance stays admissible for internal use, but nothing ties its
# statements to the report it came from: the headline says so, and the calibration sets and
# the public demo refuse it (calib/registry.py refuse_without_provenance).
PROVENANCE_ABSENT_NOTE = ("admissible for internal use only: no statement is tied to the "
                          "report; calibration sets and the public demo refuse such a claim")


_CLASS_RANK = {"none": 0, "symptom": 1, "regression": 2, "self_evident": 3}


def _weakest(classes) -> str:
    cs = [c if c in _CLASS_RANK else "none" for c in classes]
    return min(cs, key=_CLASS_RANK.get) if cs else "none"


def is_tip(e: dict) -> bool:
    return any(verify.BRANCH_TIP_RE.match(lab) for lab in e["labels"])


def _lab(e: dict) -> str:
    """The build's key in diff and in the tables: labels, flavor and, for a patched build,
    its tree (design-e2 6.7: verdict.diff keys on (labels, tree))."""
    fl = e.get("flavor") or "cassert"
    tree = e.get("tree")
    return (",".join(e["labels"]) + ("" if fl == "cassert" else f"[{fl}]")
            + (f"@tree:{tree[:12]}" if tree else ""))


def _headline_builds(builds: list) -> list:
    """The builds that may decide the headline: neither a patched build (it speaks for its
    item) nor a build added only to re-measure a bisect."""
    return [e for e in builds if not e.get("tree") and not verify.is_bisect_entry(e)]


def _state_of(builds: list) -> str:
    vs = [e["verdict"] for e in builds]
    if "REPRODUCED" in vs:
        return "REPRODUCED"
    if any(v.startswith("FLAKY") for v in vs):
        return "FLAKY"
    if "NOT_REPRODUCED" in vs:
        return "NOT_REPRODUCED"
    return "INCONCLUSIVE"


def _summary(claim: dict, builds: list, cmp: dict, cv,
             su_exempt: bool = False) -> dict:
    """The headline. State comes from the branch-tip builds (master, REL_n_STABLE); role
    builds (blame, blame^, fixed_by, fixed_by^ and other refs) are historical: they back the
    commit checks, and they decide the state only when no tip was measured, which the
    summary says (scope historical_only). The evidence class is the weakest class among the
    fired repetitions of the builds that decided the state, never the oracle kind's nominal
    class; self_evident needs a branch tip. P3: when report SQL ran as superuser the class
    is at most symptom unless su_exempt (verify.superuser_exempt: --trusted-regress AND full
    provenance, the predicate the steering exemption uses too)."""
    cl = claim.get("claimed") or {}
    builds = _headline_builds(builds)
    tips = [e for e in builds if is_tip(e)]
    hist = [e for e in builds if not is_tip(e)]
    scope = "branch_tips" if tips else "historical_only"
    base = tips if tips else hist
    rep = [_lab(e) for e in base if e["verdict"] == "REPRODUCED"]
    flaky = [_lab(e) for e in base if e["verdict"].startswith("FLAKY")]
    notrep = [_lab(e) for e in base if e["verdict"] == "NOT_REPRODUCED"]
    hist_rep = [_lab(e) for e in hist if e["verdict"] == "REPRODUCED"]
    if cv is not None:
        state = {True: "REPRODUCED", False: "NOT_REPRODUCED"}.get(cv.get("fired"),
                                                               "INCONCLUSIVE")
        reps = [r for e in builds for r in e["reps"]]
        cls = cv.get("evidence_class", "none") if cv.get("fired") else "none"
        if cls != "none" and not su_exempt and any(r.get("superuser_effective")
                                                   for r in reps):
            cls = "symptom"
    else:
        state = _state_of(base)
        deciding = [e for e in base if e["verdict"] == "REPRODUCED"] if state == "REPRODUCED" \
            else [e for e in base if e["verdict"].startswith("FLAKY")]
        cls = _weakest(r.get("evidence_class") for e in deciding for r in e["reps"]
                       if r.get("fired"))
    # P6 beyond blame/fixed_by: a reproducer that reads the version or probes features can
    # also choose which branches it reproduces on, so a cross-version difference (or any
    # split between branch tips) it shows is the report's, not the build's.
    steering = verify.steering_flags(claim)
    split = bool(rep) and bool(notrep)
    if steering and cv is not None and cls != "none":
        cls = "symptom"
    decided_tips = [e for e in tips if e["verdict"] in ("REPRODUCED", "NOT_REPRODUCED")]
    fixed_upstream = bool(cl.get("fixed_by")) and bool(decided_tips) and all(
        e["verdict"] == "NOT_REPRODUCED" for e in decided_tips) and \
        cmp.get("fixed_by", {}).get("status") == "CONFIRMED"
    self_evident = state == "REPRODUCED" and cls == "self_evident" and scope == "branch_tips"
    if self_evident:
        triage = "self_evident: the measured evidence is a bug on its own"
    elif state == "REPRODUCED" and cls == "regression" and scope == "branch_tips":
        triage = "regression: behaviour differs between builds; a human calls bug or fix"
    elif state == "REPRODUCED" and scope == "historical_only":
        triage = ("historical: reproduces only on non-tip builds (no branch tip was measured);"
                  " says nothing about the current branches")
    elif state == "REPRODUCED":
        triage = "symptom: the reproducer does what the report says; a human decides"
    elif state == "FLAKY":
        triage = "flaky: fired in some repetitions only"
    elif fixed_upstream:
        triage = ("already fixed upstream: reproduces before fixed_by, not on any decided "
                  "branch tip")
    elif state == "NOT_REPRODUCED":
        triage = ("not reproduced on any decided branch tip" if scope == "branch_tips" else
                  "not reproduced on any decided build (no branch tip was measured)")
    else:
        triage = "inconclusive: no build could decide"
    head = f"{state}"
    if scope == "historical_only" and state != "INCONCLUSIVE":
        head = f"{state} only on non-tip builds"
    if rep:
        head += f" on {', '.join(rep)}"
    if notrep and state != "NOT_REPRODUCED":
        head += f"; not on {', '.join(notrep)}"
    if scope == "branch_tips" and hist_rep:
        head += f"; historical: reproduced on {', '.join(hist_rep)}"
    if fixed_upstream:
        head += "; already fixed upstream"
    if steering and (split or cv is not None):
        head += "; branch scope may be steered (the reproducer reads the version or probes)"
    for k in ("fixed_by", "blame"):
        s = cmp.get(k, {}).get("status")
        if s and cl.get(k):
            head += f"; {k} {s}"
    for k in bisect_mod.CHECK_KEYS:
        b = (cmp.get(k) or {}).get("bisect")
        if isinstance(b, dict):
            f = b.get("first") or {}
            head += (f"; {k} bisect ({b.get('direction')}) {b.get('status')}"
                     + (f" at {f['sha'][:12]}" if f.get("sha") else ""))
    p = cmp.get("patches") or {}
    if p.get("items"):
        head += f"; patches {p.get('status')}"
    return {"state": state, "scope": scope, "evidence_class": cls,
            "nominal_class": oracles.EVIDENCE_CLASS.get((claim.get("oracle") or {})
                                                        .get("kind"), "none"),
            "triage": triage, "headline": head, "self_evident": self_evident,
            "already_fixed_upstream": fixed_upstream,
            "reproduced_on": rep, "flaky_on": flaky, "not_reproduced_on": notrep,
            "historical": {_lab(e): e["verdict"] for e in hist},
            "steering_risk": bool(steering), "steering": list(steering)[:10]}


def _not_run(claim: dict, builds: list, cmp: dict) -> list:
    out = []
    for e in builds:
        lab = _lab(e)
        if e["install"] is None:
            out.append(f"build {lab} ({e['sha'][:12] or 'unresolved'}): "
                       f"{e['build_error_class']}: {e['build_error'][:200]}")
        elif e["verdict"].startswith("INCONCLUSIVE"):
            out.append(f"verdict {lab}: {e['verdict']}")
    for k in bisect_mod.CHECK_KEYS:
        b = (cmp.get(k) or {}).get("bisect")
        if isinstance(b, str) and b.startswith("NOT RUN"):
            why = b[len("NOT RUN"):].lstrip(": ") or "check --bisect auto was not requested"
            out.append(f"bisect to the first bad commit ({k} is WRONG): {why}")
    pt = cmp.get("patches") or {}
    if claim.get("patches") and not pt.get("items"):
        out.append("patch verification (apply, build, tests, reproducer): not computed")
    for it in pt.get("items") or []:
        if it.get("status") != "FIXES":
            why = ((it.get("build") or {}).get("why") if (it.get("build") or {}).get(
                "class") == "not_run" else it.get("why")) or ""
            out.append(f"patch {it.get('id')}@{it.get('branch')}: {it.get('status')}"
                       + (f" ({why[:160]})" if why else ""))
        for nr in ((it.get("tests") or {}).get("not_run") or [])[:20]:
            out.append(f"patch {it.get('id')}@{it.get('branch')} suite {nr.get('dir')} "
                       f"[{nr.get('kind')}]: NOT RUN ({nr.get('why')})")
    kind = (claim.get("oracle") or {}).get("kind")
    if kind == "perf":
        out.append("perf oracle: NOT RUN in v0")
    if kind == "crash" and not any(e.get("install") and (e.get("flavor") or
                                                         (e["install"] or {}).get("flavor"))
                                   == "san" for e in builds):
        out.append("sanitizer build (ASan/UBSan): NOT RUN; the crash claim was measured on "
                   "cassert builds only (use --flavor auto or san)")
    for b in cmp.get("branches", {}).get("claimed_not_measured", []):
        out.append(f"claimed branch {b} was not in the build list")
    return out


def _p3_capped(builds: list, su_exempt: bool) -> list:
    """The builds with every superuser rep's self_evident/regression class lowered to symptom
    unless su_exempt (copies; the Measured is left as it was)."""
    if su_exempt:
        return builds
    out = []
    for e in builds:
        reps = []
        for r in e["reps"]:
            if r.get("superuser_effective") and r.get("evidence_class") in ("self_evident",
                                                                           "regression"):
                r = dict(r, evidence_class="symptom")
            reps.append(r)
        out.append(dict(e, reps=reps))
    return out


def make_doc(claim: dict, claim_bytes: bytes, m: "verify.Measured", opts: "verify.Options",
             *, claim_path: str = "", rerun_of: str | None = None, bisects: dict | None = None,
             patches: dict | None = None, patch_bytes: dict | None = None) -> dict:
    """The verdict document. bisects ({key: {"bisect": obj, ...}} from verify.bisect_for_check
    or verify.bisect_request) are merged into claimed_vs_measured[key]; patches (from
    verify.patches_result) replaces claimed_vs_measured.patches, and patch_bytes (the
    embedded patch bodies) makes rerun self-contained."""
    cv = verify.apply_cross_version(claim, m)
    cmp = verify.claimed_vs_measured(claim, m)
    for k, v in (bisects or {}).items():
        cmp.setdefault(k, {"status": "UNTESTED", "why": "set by the bisect only"})
        cmp[k].update(v)
    if patches is not None:
        cmp["patches"] = patches
    rep = claim.get("reproducer") or {}
    added, unprov = _extractor_added(claim)
    sandbox = {}
    for e in m.builds:
        for r in e["reps"]:
            if r.get("sandbox"):
                sandbox = {k: r["sandbox"].get(k) for k in ("backend", "landlock_abi",
                                                            "limits")}
                break
        if sandbox:
            break
    # P3: a rep's class was lifted by its own --trusted-regress attribute; the claim keeps
    # that only when the harness chose the SQL (verify.superuser_exempt, shared with P6)
    su_exempt = verify.superuser_exempt(claim, m)
    mb = _p3_capped(m.builds, su_exempt)
    builds = []
    for e in mb:
        b = {k: e.get(k) for k in ("labels", "refs", "sha", "flavor", "verdict", "reason",
                                   "fired", "build_error_class", "build_error", "build_s",
                                   "runs_s")}
        b["branch_tip"] = is_tip(e)
        b["n"] = len(e["reps"])
        b["install"] = e["install"]
        b["cached_negative"] = bool(e.get("cached_negative"))
        if e.get("tree"):
            b["tree"] = e["tree"]
        if "signature" in e:
            b["signature"] = e["signature"]
        b["reps"] = e["reps"]
        builds.append(b)
    summary = _summary(claim, mb, cmp, cv, su_exempt)
    summary["provenance"] = _provenance(claim, unprov)
    cov = provenance_coverage(claim)
    # D4-PROV: level is over every reporter-written element; "entries" keeps the old
    # statement-entry count (setup/steps carrying any entry at all)
    summary["provenance"]["entries"] = summary["provenance"]["level"]
    summary["provenance"].update(level=cov["level"], elements=cov["elements"],
                                 unsourced=cov["unsourced"],
                                 unsourced_elements=cov["unsourced_elements"][:50])
    summary["provenance"]["origin"] = provenance_origin(claim)
    if cov["level"] == "absent":
        summary["provenance"]["admissible"] = PROVENANCE_ABSENT_NOTE
    elif cov["level"] == "partial":
        summary["provenance"]["admissible"] = PROVENANCE_PARTIAL_NOTE
    summary["headline"] += provenance_headline(cov)
    # P7/P3 (round 7, H2): the calibration label describes what RAN. A set's figures cover
    # an oracle that judged a repetition, so no rep that reached the oracle (every build
    # setup_error, timeout, never built) means no label at all; and a superuser rep keeps
    # the label only under the shared exemption (verify.superuser_exempt = harness_chose_sql).
    cal = verify.calibration_for(claim)
    ran = [r for e in mb for r in e["reps"] if r.get("status") == "ok"]
    su = not su_exempt and any(r.get("superuser_effective") for r in ran)
    summary["calibration"] = "uncalibrated" if cal is None or su or not ran else cal
    if cal is not None and not ran:
        summary["calibration_note"] = ("no repetition reached the oracle: a calibration set "
                                       "covers judged runs only")
    elif cal is not None and su:
        summary["calibration_note"] = ("report SQL ran as superuser: the calibration sets do "
                                       "not cover such runs")
    elif cal is None and oracles.calibration_note(claim):
        summary["calibration_note"] = oracles.calibration_note(claim)
    doc = {
        "schema": VERDICT_SCHEMA,
        "tool": tool_state(),
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "rerun_of": rerun_of,
        "claim": {
            "path": os.path.basename(claim_path) if claim_path else "",
            "sha256": verify.sha256_bytes(claim_bytes),
            "canonical_sha256": verify.canonical_sha256(claim),
            "id": claim.get("id", ""), "title": claim.get("title", ""),
            "source": {k: v for k, v in (claim.get("source") or {}).items() if k != "text"},
            "source_trust": "self-declared",
            "disclosed_ai": claim.get("disclosed_ai"),
            "claimed": claim.get("claimed") or {},
            "oracle": {k: v for k, v in (claim.get("oracle") or {}).items() if k != "blocks"},
            "oracle_sha256": verify.canonical_sha256(claim.get("oracle") or {}),
            "reproducer_sha256": {
                "setup": [verify.sha256_bytes(s.encode()) for s in rep.get("setup") or []],
                "steps": [verify.sha256_bytes(s.encode()) for s in rep.get("steps") or []],
            },
            "mode": verify.run.reproducer_mode(claim),
            "document": claim,
        },
        "options": {"reps": opts.reps or verify.REPS.get(rep.get("kind", "sql"), 3),
                    "branches": opts.branches, "flavor": opts.flavor,
                    "trusted_regress": bool(opts.trusted_regress),
                    # D4-K3 / round-4 F3: a calibration runner's --calib-unsourced-ok, argv only
                    "calib_unsourced_ok": bool(getattr(opts, "calib_unsourced_ok", False))},
        "summary": summary,
        "builds": builds,
        "cross_version": cv,
        "claimed_vs_measured": cmp,
        "extractor_added": added,
        "statements_without_provenance": unprov,
        "not_run": _not_run(claim, m.builds, cmp),
        "sandbox": sandbox,
        "wall_s": m.wall_s,
    }
    doc["options"]["bisect"] = getattr(opts, "bisect", "off")
    doc["options"]["negative_cache"] = bool(getattr(opts, "negative_cache", True))
    doc["options"]["patch_backend"] = getattr(opts, "patch_backend", None)
    if patch_bytes:
        doc["patch_bytes"] = patch_bytes
    return doc


# ------------------------------------------------------------------ markdown
def render_md(doc: dict) -> str:
    c, s, cmp = doc["claim"], doc["summary"], doc["claimed_vs_measured"]
    src = c["source"]
    where = src.get("url") or src.get("msgid") or src.get("commit") or src.get("annex_id") or ""
    prov = s.get("provenance") or {}
    L = [f"# {c['title'] or c['id'] or 'claim'}", "",
         f"**{s['headline']}**", "",
         f"- triage: {s['triage']}",
         f"- evidence class: `{s['evidence_class']}`; oracle `{c['oracle'].get('kind')}`"
         f" ({c['mode']} mode); scope: {s.get('scope', '?')}",
         f"- calibration: {s.get('calibration', 'uncalibrated')}"
         + (f" ({s['calibration_note']})" if s.get("calibration_note") else ""),
         f"- source (self-declared): {src.get('kind', '?')} {where} ({src.get('date', '')}); "
         f"disclosed_ai: {c['disclosed_ai']}",
         f"- provenance: {prov.get('level', '?')}"
         + (f" ({prov['unsourced']} of {prov['elements']} elements unsourced)"
            if prov.get("unsourced") else "")
         + f", spans {prov.get('spans', 'unchecked')}"
         + (f" ({prov['admissible']})" if prov.get("admissible") else ""),
         f"- claim sha256 `{c['sha256'][:16]}`, {doc['options']['reps']} repetitions per build",
         *(["- run under --calib-unsourced-ok: a calibration runner ran this claim although "
            "a calibration set refuses its provenance (D4-K3)"]
           if doc["options"].get("calib_unsourced_ok") else []),
         "", "| build | commit | server | verdict | detail |", "|---|---|---|---|---|"]
    for b in doc["builds"]:
        inst = b["install"] or {}
        if b["install"] is None:
            detail = f"{b['build_error_class']}: {b['build_error'][:80]}"
        else:
            r0 = (b["reps"] or [{}])[0]
            detail = (r0.get("oracle_detail") or r0.get("detail") or "")[:90]
        detail = detail.replace("|", "\\|").replace("\n", " ")
        fl = b.get("flavor") or "cassert"
        name = ", ".join(b["labels"]) + ("" if fl == "cassert" else f" [{fl}]")
        L.append(f"| {name} | `{(b['sha'] or '-')[:12]}` | "
                 f"{inst.get('server_version', '').replace('postgres (PostgreSQL) ', '')} | "
                 f"{b['verdict']} | {detail} |")
    L += ["", "## Claimed vs measured", ""]
    for k in ("blame", "fixed_by"):
        v = cmp[k]
        L.append(f"- {k}: **{v['status']}** — {v.get('why', '')}")
    br = cmp["branches"]
    L.append(f"- branches: {br['summary']}")
    for k in ("confirmed", "claimed_but_not_reproduced", "reproduced_but_not_claimed",
              "claimed_unaffected_but_reproduced"):
        if br[k]:
            L.append(f"  - {k}: {', '.join(br[k])}")
    if br.get("steering_risk") or br.get("scope_evidence_class"):
        L.append(f"  - branch scope: steering_risk {str(bool(br.get('steering_risk'))).lower()}"
                 f", evidence class {br.get('scope_evidence_class') or 'unchanged'}")
    for k in bisect_mod.CHECK_KEYS:
        b = (cmp.get(k) or {}).get("bisect")
        if isinstance(b, dict):
            f = b.get("first") or {}
            L.append(f"- {k} bisect ({b.get('direction')}, uncalibrated outside K1e2): "
                     f"**{b.get('status')}**" + (f" at `{f['sha'][:12]}` {f.get('subject', '')}"
                                                 if f.get("sha") else "")
                     + (" (the first commit where the claim can run; the behaviour may be "
                        "older)" if b.get("status") == "PRESENT_SINCE" else "")
                     + f"; {b.get('steps_used')} of {b.get('cap')} probes, "
                     f"{b.get('builds_used')} fresh builds"
                     + ("; steering_risk" if b.get("steering_risk") else ""))
        elif isinstance(b, str):
            L.append(f"- {k} bisect: {b}")
    L.append(f"- patches: {cmp['patches']['status']}")
    for it in (cmp["patches"].get("items") or [])[:20]:
        ap = it.get("apply") or {}
        L.append(f"  - {it.get('id')}@{it.get('branch')} (trust {it.get('trust')}): "
                 f"**{it.get('status')}**; base `{(it.get('base_sha') or '-')[:12]}`, tree "
                 f"`{(ap.get('tree') or '-')[:12]}`, fixes_reproducer "
                 f"{str(bool(it.get('fixes_reproducer'))).lower()}"
                 + ("; patch-controlled text" if it.get("patch_controlled_text") else ""))
    if doc.get("cross_version"):
        cv = doc["cross_version"]
        L.append(f"- cross_version: fired={cv.get('fired')} {cv.get('detail', '')[:200]}")
        # the fields a reader must not lose to the detail cut (R06, A04, X18)
        for label, key in (("match_rule", "match_rule"), ("calibration", "calibration"),
                           ("evidence class", "evidence_class")):
            if cv.get(key) is not None:
                L.append(f"  - {label}: {cv[key]}")
        if "steering_risk" in cv:
            L.append(f"  - steering_risk: {str(bool(cv['steering_risk'])).lower()}")
    ex = [x for b in doc["builds"] for r in b["reps"][:1] for x in r.get("excerpts", [])][:6]
    if ex:
        L += ["", "## Excerpts", "", "```"] + [x[:200] for x in ex] + ["```"]
    if doc["statements_without_provenance"]:
        w = doc["statements_without_provenance"]
        L += ["", f"## Statements without provenance ({len(w)})", ""]
        L += [f"- {x['part']}[{x['index']}]" for x in w[:20]]
        if len(w) > 20:
            L.append(f"- ... {len(w) - 20} more")
    un = prov.get("unsourced_elements") or []
    if un:
        L += ["", f"## Unsourced elements ({prov.get('unsourced', len(un))})", ""]
        L += [f"- {x['element']}: {x['why']}" for x in un[:20]]
        if prov.get("unsourced", 0) > 20:
            L.append(f"- ... {prov['unsourced'] - 20} more")
    if doc["extractor_added"]:
        L += ["", f"## Extractor-added statements ({len(doc['extractor_added'])})", ""]
        L += [f"- {a['part']}[{a['index']}]: {a['reason'][:150]}"
              for a in doc["extractor_added"][:10]]
    if doc["not_run"]:
        L += ["", "## NOT RUN", ""] + [f"- {x}" for x in doc["not_run"][:20]]
    t = doc["tool"]
    sig = doc.get("signature") or {}
    if sig.get("mac"):
        L += ["", f"verdict.json signed: {sig.get('alg')} key "
                  f"`{sig.get('key_id')}` (local key; proves only that this "
                  f"machine's tool wrote it)"]
    elif sig:
        L += ["", f"verdict.json NOT signed ({sig.get('status', 'unsigned')}): rerun and any "
                  "queue treat it as untrusted"]
    L += ["", f"{t['name']} {t['version']} (code `{t['code_sha256'][:12]}`, git "
          f"{(t['git_commit'] or 'none')[:12]}{' dirty' if t['git_dirty'] else ''}); "
          f"re-check with `pg_claim_gate rerun verdict.json`.", ""]
    return "\n".join(L)


# ------------------------------------------------------------------ signature
# A local HMAC over the document: rerun (and the queue) can tell a verdict.json this machine's
# tool wrote from one edited afterwards. The key never leaves the machine and is created
# outside any sandbox (the runs only see their own run directory).
SIG_ALG = "hmac-sha256"
_KEY_ENV = "PCG_VERDICT_KEY"


def key_path() -> str:
    return os.environ.get(_KEY_ENV) or os.path.join(
        os.path.expanduser("~"), ".config", "pg_claim_gate", "verdict.key")


def _key(create: bool) -> bytes | None:
    path = key_path()
    try:
        with open(path, "rb") as f:
            st = os.fstat(f.fileno())
            if st.st_mode & 0o077:
                raise ValueError(f"verdict key {path} is readable by others (mode "
                                 f"{st.st_mode & 0o777:o}); chmod 600 it")
            k = f.read().strip()
        if len(k) < 32:
            raise ValueError(f"verdict key {path} is too short")
        return k
    except FileNotFoundError:
        if not create:
            return None
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    k = secrets.token_hex(32).encode()
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:                       # another process created it meanwhile
        return _key(False)
    with os.fdopen(fd, "wb") as f:
        f.write(k + b"\n")
    return k


def _mac(doc: dict, key: bytes) -> str:
    body = {k: v for k, v in doc.items() if k != "signature"}
    data = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hmac.new(key, data.encode("utf-8"), hashlib.sha256).hexdigest()


def _key_id(key: bytes) -> str:
    return hashlib.sha256(b"pcg-verdict-key\0" + key).hexdigest()[:16]


def sign(doc: dict) -> dict:
    """Sign doc with the local key. A key that cannot be read or created (an unwritable key
    directory, a key readable by others, a short key) never stops the verdict: the document
    is written unsigned with signature.status 'unsigned:<reason>', and rerun (or a queue)
    treats an unsigned document as untrusted."""
    try:
        key = _key(create=True)
    except (OSError, ValueError) as e:
        doc["signature"] = {"status": f"unsigned:{type(e).__name__}: {str(e)[:200]}"}
        return doc
    doc["signature"] = {"status": "signed", "alg": SIG_ALG, "key_id": _key_id(key),
                        "mac": _mac(doc, key)}
    return doc


def signature_status(doc: dict) -> str:
    """signed (this machine's key, document unchanged) | unsigned | mismatch (edited after
    signing, or signed with another key) | no_key (signed, but this machine has no key)."""
    sig = doc.get("signature")
    if not isinstance(sig, dict) or not sig.get("mac"):
        return "unsigned"
    try:
        key = _key(create=False)
    except (OSError, ValueError):
        return "no_key"
    if key is None:
        return "no_key"
    if sig.get("alg") != SIG_ALG or sig.get("key_id") != _key_id(key):
        return "mismatch"
    return "signed" if hmac.compare_digest(str(sig["mac"]), _mac(doc, key)) else "mismatch"


def write(doc: dict, out_dir: str, *, signed: bool = True) -> tuple[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    if signed:
        sign(doc)
    jp, mp = os.path.join(out_dir, "verdict.json"), os.path.join(out_dir, "verdict.md")
    with open(jp + ".tmp", "w") as f:
        json.dump(doc, f, indent=1, sort_keys=False, ensure_ascii=False)
        f.write("\n")
    os.replace(jp + ".tmp", jp)
    with open(mp, "w") as f:
        f.write(render_md(doc))
    return jp, mp


# ------------------------------------------------------------------ check / rerun
def check(claim_path: str, opts: "verify.Options", **kw) -> dict:
    """Validate, measure and build the verdict document for one claim file. Raises
    ValueError with the schema errors for an invalid claim. opts.trusted_regress comes from
    the command line only."""
    raw, claim = _load_claim(claim_path)
    pkw = {k: kw.pop(k) for k in _PATCH_KW if k in kw}
    plist = verify.load_patch_list(claim, os.path.dirname(os.path.abspath(claim_path))) \
        if claim.get("patches") else []
    targets = kw.pop("targets", None)
    if targets is None:
        targets = verify.plan_targets(claim, opts.branches, resolve=kw.get("resolve"),
                                      patch_list=plist)
    m = verify.measure(claim, opts, targets=targets, **kw)
    bis = verify.bisect_for_check(claim, m, opts, **kw)
    pres = pbytes = None
    if plist:
        items = verify.patch_items(claim, m, opts, plist=plist, resolve=kw.get("resolve"),
                                   run_one=kw.get("run_one"), **pkw)
        pres, pbytes = verify.patches_result(items, opts.patch_backend), \
            verify.embed_patches(plist)
    return make_doc(claim, raw, m, opts, claim_path=claim_path, bisects=bis, patches=pres,
                    patch_bytes=pbytes)


# test and driver hooks of the patch pipeline (verify.patch_items), never from a document
_PATCH_KW = ("apply", "layout_of", "patched_build", "pstate")


def _load_claim(claim_path: str) -> tuple[bytes, dict]:
    with open(claim_path, "rb") as f:
        raw = f.read()
    claim = json.loads(raw.decode("utf-8"))
    errs = verify.validate_claim(claim, os.path.dirname(os.path.abspath(claim_path)))
    if errs:
        raise ValueError("claim does not validate against claim.schema.json:\n  "
                         + "\n  ".join(errs[:20]))
    return raw, claim


def bisect_doc(claim_path: str, opts: "verify.Options", *, direction: str, good: str,
               bad: str, **kw) -> dict:
    """The `bisect` command's verdict document: claimed_vs_measured.blame.bisect (direct) or
    .fixed_upstream.bisect (inverse), and builds = the endpoints and the final pair (what a
    rerun re-measures). opts.trusted_regress comes from the command line only."""
    raw, claim = _load_claim(claim_path)
    if claim.get("patches"):
        raise ValueError("bisect: a claim with patches[] is bisected without them: remove "
                         "patches[] (a patched tree is not on the grid)")
    m, bis = verify.bisect_request(claim, opts, direction=direction, good=good, bad=bad,
                                   **kw)
    doc = make_doc(claim, raw, m, opts, claim_path=claim_path, bisects=bis)
    doc["bisect_request"] = {"direction": direction, "good": good, "bad": bad,
                             "cap": opts.bisect_cap, "lo_back": opts.bisect_lo_back,
                             "grid_root": opts.grid_root or verify.REGISTERED_GRID_ROOT,
                             "grid_tip": opts.grid_tip or "",
                             "calibrated": False}
    return doc


REPS_MAX = 50
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def _rerun_targets(old: dict, resolve) -> list:
    """Targets from an old document, validated: every recorded sha is 40-hex and resolves to
    itself (a published commit); unresolved targets stay unresolved. Labels and refs are
    short strings."""
    builds = old.get("builds")
    if not isinstance(builds, list) or not 1 <= len(builds) <= 64:
        raise ValueError("verdict.json: builds must be a list of 1..64 entries")
    out, seen = [], set()
    for b in builds:
        if not isinstance(b, dict):
            raise ValueError("verdict.json: a build entry is not an object")
        if b.get("tree"):
            # a patched build (sha, tree P): never re-measured from its sha alone; the patch
            # pipeline rebuilds it from the base and the embedded bytes (design-e2 6.7)
            continue
        labels, refs, sha = b.get("labels"), b.get("refs"), b.get("sha") or ""
        if not (isinstance(labels, list) and isinstance(refs, list) and labels
                and all(isinstance(x, str) and 0 < len(x) <= 200 for x in labels + refs)):
            raise ValueError("verdict.json: bad labels/refs in a build entry")
        if not isinstance(sha, str) or (sha and not _SHA_RE.match(sha)):
            raise ValueError(f"verdict.json: build sha {str(sha)[:50]!r} is not 40-hex")
        if sha in seen and sha:
            continue                              # an extra flavor of the same target
        seen.add(sha)
        if sha:
            try:
                got = resolve(sha)
            except ValueError as e:
                out.append(verify.Target(list(labels), list(refs), "",
                                         f"recorded sha does not resolve: {str(e)[:200]}"))
                continue
            if got != sha:
                raise ValueError(f"verdict.json: sha {sha[:12]} resolves to {got[:12]}")
            out.append(verify.Target(list(labels), list(refs), sha, ""))
        else:
            out.append(verify.Target(list(labels), list(refs), "",
                                     str(b.get("build_error") or "unresolved")[:300]))
    return out


def rerun(verdict_path: str, opts: "verify.Options | None" = None, *,
          trusted_regress: bool = False, calib_unsourced_ok: bool = False, resolve=None,
          **kw) -> tuple[dict, list]:
    """Re-execute the embedded claim on the same commits (no re-resolution of branch names)
    with the same repetitions and flavor. Returns (new document, differences).

    Everything read from the old document is validated: reps 1..50, flavor one of
    builds.FLAVORS or auto, branches a list of strings, shas 40-hex and resolving to
    themselves. trusted_regress and calib_unsourced_ok are never read from the document: only
    the caller's arguments (the rerun command line) set them. The old document's signature
    status is recorded in the new one and a mismatch is a difference."""
    with open(verdict_path) as f:
        old = json.load(f)
    if not bisect_mod.schema_accepted(old):
        raise ValueError(f"not a {' or '.join(ACCEPTED_SCHEMAS)} document")
    grid = kw.pop("grid", None)
    pkw = {k: kw.pop(k) for k in _PATCH_KW if k in kw}
    # design-e2 4.5 / critic item 2: a bisect rerun of a trusted document without the flag
    # is refused, never run in default mode; replay is checked against the registered grid
    if grid is None and bisect_mod._bisects(old):
        grid, grid_note = _rerun_grid(old)
    else:
        grid_note = ""
    plan = bisect_mod.rerun_plan(old, trusted_regress=bool(trusted_regress), grid=grid) \
        if bisect_mod._bisects(old) else None
    if plan is not None and plan["status"] == "claim_refused":
        raise ValueError(f"claim_refused: {plan['why']}")
    sig = signature_status(old)
    claim = old["claim"]["document"]
    if verify.canonical_sha256(claim) != old["claim"]["canonical_sha256"]:
        raise ValueError("embedded claim does not match its recorded canonical sha256")
    errs = verify.validate_claim(claim)
    if errs:
        raise ValueError("embedded claim does not validate: " + "; ".join(errs[:5]))
    o = old.get("options")
    if not isinstance(o, dict):
        raise ValueError("verdict.json: options missing")
    reps, flavor, branches = o.get("reps"), o.get("flavor"), o.get("branches")
    if isinstance(reps, bool) or not isinstance(reps, int) or not 1 <= reps <= REPS_MAX:
        raise ValueError(f"verdict.json: options.reps must be an integer 1..{REPS_MAX}, "
                         f"got {str(reps)[:30]}")
    if flavor not in tuple(verify.builds.FLAVORS) + ("auto",):
        raise ValueError(f"verdict.json: options.flavor {str(flavor)[:30]!r} is not a flavor")
    if branches is not None and not (isinstance(branches, list) and all(
            isinstance(x, str) and len(x) <= 200 for x in branches) and len(branches) <= 64):
        raise ValueError("verdict.json: options.branches must be a list of strings")
    opts = opts or verify.Options()
    opts.reps, opts.flavor, opts.branches = reps, flavor, branches
    opts.trusted_regress = bool(trusted_regress)          # argv only, never the document
    opts.calib_unsourced_ok = bool(calib_unsourced_ok)    # argv only, never the document
    targets = _rerun_targets(old, resolve or verify.builds.resolve)
    m = verify.measure(claim, opts, targets=targets, **kw)
    raw = json.dumps(claim, ensure_ascii=False).encode("utf-8")
    pres = pbytes = None
    old_items = ((old.get("claimed_vs_measured") or {}).get("patches") or {}).get("items")
    if claim.get("patches"):
        pbytes = old.get("patch_bytes")
        if not isinstance(pbytes, dict):
            raise ValueError("verdict.json: the patch bytes are not embedded")
        plist = verify.load_patch_list(claim, None, embedded=pbytes)
        bases = _recorded_bases(old_items, plist)
        items = verify.patch_items(claim, m, opts, plist=plist, recorded_bases=bases,
                                   resolve=resolve, run_one=kw.get("run_one"), **pkw)
        pres = verify.patches_result(items, opts.patch_backend)
    bis = _rerun_bisects(old, plan)
    new = make_doc(claim, raw, m, opts, claim_path=old["claim"].get("path", ""),
                   rerun_of=old["claim"]["sha256"], bisects=bis, patches=pres,
                   patch_bytes=pbytes)
    if "bisect_request" in old:
        new["bisect_request"] = old["bisect_request"]
    new["claim"]["sha256"] = old["claim"]["sha256"]       # same claim, original file bytes
    new["rerun_check"] = {"old_signature": sig, "old_schema": old.get("schema")}
    d = diff(old, new)
    if plan is not None:
        new["rerun_check"]["bisect"] = plan
        new["rerun_check"]["bisect_mode"] = ("step replay plus re-measure of the endpoints "
                                             "and the final pair (not a full re-search)")
        d = _bisect_diff(old, new, plan, grid_note) + d
    for it_old, it_new in zip(old_items or [], (pres or {}).get("items") or []):
        a, b = (it_old.get("apply") or {}).get("tree"), (it_new.get("apply") or {}).get("tree")
        if a != b:
            d.insert(0, f"patch {it_new.get('id')}@{it_new.get('branch')}: tree "
                        f"{str(a)[:12]} -> {str(b)[:12]} (the embedded bytes no longer give "
                        f"the recorded tree P)")
    if sig == "mismatch":
        d.insert(0, "old verdict.json signature mismatch: edited after it was written, or "
                    "written with another key")
    elif sig != "signed":
        # unsigned (signature removed or never made) or no_key (signed elsewhere): nothing
        # vouches for the old document, so "no differences" would be a claim about a file
        # anyone could have written
        d.insert(0, f"old verdict.json is {sig}: its contents are not vouched for by this "
                    "machine's key")
    return new, d


def _rerun_grid(old: dict):
    """The registered grid of the document's bisects (root, tip from the document; the grid
    itself from the origin, read-only). (None, note) when it cannot be loaded or its sha256
    differs: replay then runs on the recorded shas only, which the diff says."""
    b = bisect_mod._bisects(old)[0][1]
    g = b.get("grid") if isinstance(b.get("grid"), dict) else {}
    try:
        from . import grid as gridmod
        gr = gridmod.load_grid(str(g.get("root")), str(g.get("tip")))
    except (ValueError, OSError, subprocess.SubprocessError) as e:
        return None, f"grid not loaded ({str(e)[:120]}): replayed on the recorded shas only"
    if gr.describe() != g:
        return None, "the recorded grid differs from the origin's: replay without the grid"
    return gr, ""


def _recorded_bases(old_items, plist) -> dict:
    """patch id -> base sha recorded by the check (rerun never re-resolves a branch tip)."""
    out = {}
    for it in old_items or []:
        if isinstance(it, dict) and isinstance(it.get("id"), str):
            sha = it.get("base_sha")
            if isinstance(sha, str) and sha and not _SHA_RE.match(sha):
                raise ValueError(f"verdict.json: patch {it['id']}: base_sha is not 40-hex")
            out[it["id"]] = sha or ""
    missing = [p.id for p in plist if p.id not in out]
    if missing:
        raise ValueError(f"verdict.json: no recorded item for patch(es) {missing[:5]}")
    return out


def _rerun_bisects(old: dict, plan) -> dict:
    """The old bisect objects, carried into the new document (the re-measurement checks them;
    a full re-search runs only on a pre-registered subset, design-e2 8.4)."""
    if plan is None:
        return {}
    cvm = old.get("claimed_vs_measured") or {}
    out = {}
    for p in plan["bisects"]:
        k = p["key"]
        src = cvm.get(k) or {}
        out[k] = {x: src[x] for x in ("bisect", "first_bad_commit", "first_fixed_commit",
                                      "flips_at", "present_since") if x in src}
    return out


def _bisect_diff(old: dict, new: dict, plan: dict, grid_note: str) -> list[str]:
    out = [grid_note] if grid_note else []
    by_sha = {}
    for b in new.get("builds") or []:
        if not b.get("tree"):
            by_sha.setdefault(b.get("sha"), b)
    cvm = old.get("claimed_vs_measured") or {}
    for p in plan["bisects"]:
        k = p["key"]
        if not p["replay_consistent"]:
            out.append(f"bisect {k}: the recorded steps do not follow from the rules and "
                       f"observations (replay_consistent false)")
            continue
        steps = {st["sha"]: st for st in (cvm[k]["bisect"].get("steps") or [])}
        for sha in p["remeasure"]:
            st, nb = steps.get(sha), by_sha.get(sha)
            if nb is None:
                out.append(f"bisect {k}: {sha[:12]} was not re-measured")
            elif st is not None and st.get("verdict") != nb.get("verdict"):
                out.append(f"bisect {k}: {sha[:12]} step verdict {st.get('verdict')} -> "
                           f"{nb.get('verdict')}")
    return out


_VOLATILE = frozenset({"wall_s", "build_s", "runs_s", "created_utc", "tool", "signature",
                       "rerun_check", "rerun_of", "sandbox", "reps"})


def _derived(doc: dict) -> dict:
    """Every top-level field except builds (compared per build above) and run-local facts:
    a field a forged document adds (a top-level source_trust) is a difference too."""
    # schema: rerun reads v0 and v1 alike; the old schema is recorded in rerun_check
    d = {k: v for k, v in doc.items() if k not in _VOLATILE and k not in ("builds", "schema")}
    cl = dict(doc.get("claim") or {})
    cl.pop("path", None)
    cl.pop("sha256", None)              # rerun keeps the original bytes' digest
    d["claim"] = cl
    o = dict(doc.get("options") or {})
    d["options"] = {k: o.get(k) for k in ("reps", "branches", "flavor")}
    return d


def _walk_diff(a, b, path: str = ""):
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b), key=str):
            if k in _VOLATILE:
                continue
            yield from _walk_diff(a.get(k), b.get(k), f"{path}.{k}" if path else str(k))
    elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b) and \
            any(isinstance(x, (dict, list)) for x in a + b):
        for i, (x, y) in enumerate(zip(a, b)):
            yield from _walk_diff(x, y, f"{path}[{i}]")
    elif a != b:
        yield path, a, b


def _short(v) -> str:
    t = json.dumps(v, sort_keys=True, ensure_ascii=False) if not isinstance(v, str) else v
    return t if len(t) <= 120 else t[:117] + "..."


def diff(old: dict, new: dict) -> list[str]:
    """Differences that matter for 'must give the same verdict' (contract section 4)."""
    out = []
    ob = {_lab(b): b for b in old["builds"]}
    nb = {_lab(b): b for b in new["builds"]}
    for lab in sorted(set(ob) | set(nb)):
        a, b = ob.get(lab), nb.get(lab)
        if a is None or b is None:
            out.append(f"build {lab}: only in {'new' if a is None else 'old'}")
            continue
        if a["verdict"] != b["verdict"]:
            out.append(f"build {lab}: verdict {a['verdict']} -> {b['verdict']}")
        ia, ib = a.get("install") or {}, b.get("install") or {}
        for k in ("sha", "flags_digest", "install_digest"):
            if ia.get(k) != ib.get(k):
                out.append(f"build {lab}: {k} {str(ia.get(k))[:16]} -> {str(ib.get(k))[:16]}")
    # Everything derived from the measurements is compared, not a chosen few fields: a forged
    # document can change any of them (scope, calibration, headline, provenance, the why of a
    # commit check, source_trust). Only run-local facts are skipped: times, the tool's own
    # state, the signature and the rerun bookkeeping.
    for path, a, b in _walk_diff(_derived(old), _derived(new)):
        out.append(f"{path}: {_short(a)} -> {_short(b)}")
    return out
