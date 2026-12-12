# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Patches (design-e2 section 6, L0 part): load, admit, apply, judge.

A patch never goes through builds.ensure_install. This module only reads and parses the patch
bytes (admit is pure: no git command, no file system), applies an admitted patch to a
private index with git (``apply --cached``: no work tree, no hooks), and turns the measured
facts of one (patch, branch) item into its status (patch_verdict, PRECEDENCE).

Apply without a clone: the origin is only read. ``GIT_INDEX_FILE`` is a file in a fresh tmp
dir under ``pstate``; ``GIT_OBJECT_DIRECTORY`` is ``<pstate>/objects`` with a reflink mirror
of the origin's object files as the alternate (see _mirror_objects: git freshens the mtime of
an alternate's pack when it writes an object that already exists there), so every object git
writes (the patch's blobs, the trees of write-tree) and every mtime it touches is in pstate.
``GIT_OPTIONAL_LOCKS=0`` keeps git from refreshing any index it merely reads, and
core.hooksPath=/dev/null plus core.fsmonitor=false keep it from running a program. No
``--3way``, no fuzz: a hunk that does not apply exactly is DOES_NOT_APPLY.

Trust (design 6.4) comes from two places. The claim says what the patch is
(``trust: upstream|local|external``); only the operator's own argument (``backend``, from
the CLI, never from a document) lets a ``local`` patch run, and ``external`` patches are
UNTESTED in E2 whatever is passed. ``upstream`` is checked, not believed: the applied tree
must equal the tree of the published commit the claim names (``provenance.commit``).

Mail parts are split in Python, not by ``git mailinfo``: admission runs before any git
command, and only 7bit/8bit single-part messages are accepted (MIME multipart and
quoted-printable/base64 transfer encodings are refused; give those patches as format
``diff``)."""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass, field

from . import builds

MAX_TOTAL = 2 << 20            # bytes over every part of one patch entry
MAX_PARTS = 64
MAX_ENTRIES = 32               # patches[] entries of one claim (each up to MAX_TOTAL bytes)
TRUSTS = ("upstream", "local", "external")
FORMATS = ("mbox", "diff")
DIGEST_TAG = b"pcg-patch/v1\0"
UNTRUSTED_DIR = "inst-untrusted"
UNTRUSTED_SCHEMA = "pg_claim_gate/install-untrusted/v0"
ITEM_SCHEMA = "pg_claim_gate/patch-item/v0"
_OK_MODES = (b"100644", b"100755")
ENTRY_KEYS = frozenset({"id", "branch", "base", "format", "trust", "body", "body_b64", "file",
                        "series", "provenance"})
PROVENANCE_KEYS = frozenset({"msgid", "url", "commit", "parts_sha256"})
_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


class PatchLoadError(ValueError):
    """The claim's patches[] entry cannot be read (bad shape, missing file, sha256 mismatch):
    a claim error, reported as claim_refused, never a patch status."""


@dataclass(frozen=True)
class Patch:
    id: str
    branch: str
    base: str | None
    format: str                      # mbox | diff
    trust: str                       # upstream | local | external (as the claim says)
    bodies: tuple[bytes, ...]        # one per series element (a single body: one element)
    provenance: dict = field(default_factory=dict)

    @property
    def body_sha256(self) -> str:
        h = hashlib.sha256()
        for b in self.bodies:
            h.update(hashlib.sha256(b).digest())
        return h.hexdigest()


@dataclass(frozen=True)
class Files:
    touched: tuple[str, ...]         # every path any header names (old and new names)
    added: tuple[str, ...]
    deleted: tuple[str, ...]
    renamed: tuple[tuple[str, str], ...]

    def to_dict(self) -> dict:
        return {"touched": list(self.touched), "added": list(self.added),
                "deleted": list(self.deleted), "renamed": [list(r) for r in self.renamed]}


@dataclass(frozen=True)
class Admitted:
    patch: Patch
    parts: tuple[bytes, ...]         # the diff text git apply gets, one per part
    files: Files
    digest: str


@dataclass(frozen=True)
class Refused:
    patch: Patch
    why: str

    @property
    def status(self) -> str:
        return f"DOES_NOT_APPLY(refused:{self.why})"


@dataclass(frozen=True)
class AppliedTree:
    base: str
    tree: str | None                 # P, or None when a part did not apply
    rejected: tuple[str, ...] = ()
    failed_part: int | None = None

    @property
    def ok(self) -> bool:
        return self.tree is not None


# ----------------------------------------------------------------------------------- load

def _read_file_entry(ent: dict, claim_dir: str, limit: int = MAX_TOTAL) -> bytes:
    path, want = ent.get("path"), ent.get("sha256")
    if not isinstance(path, str) or not isinstance(want, str) or not re.fullmatch(
            r"[0-9a-f]{64}", want):
        raise PatchLoadError("a file body needs {path, sha256}")
    if os.path.isabs(path) or ".." in path.split("/") or "\0" in path:
        raise PatchLoadError(f"patch file path {path!r} must stay inside the claim directory")
    root = os.path.realpath(claim_dir)
    full = os.path.join(root, path)
    if not os.path.realpath(full).startswith(root + os.sep):
        raise PatchLoadError(f"patch file {path!r} leaves the claim directory")
    try:
        fd = os.open(full, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        raise PatchLoadError(f"patch file {path!r}: {e.strerror}") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise PatchLoadError(f"patch file {path!r} is not a regular file")
        data = b""
        while len(data) <= limit:
            chunk = os.read(fd, min(1 << 16, limit + 1 - len(data)))
            if not chunk:
                break
            data += chunk
    finally:
        os.close(fd)
    if len(data) > limit:
        return data                     # the caller's running total refuses it as "size"
    if hashlib.sha256(data).hexdigest() != want:
        raise PatchLoadError(f"patch file {path!r}: sha256 differs from the claim")
    return data


def _body(ent: dict, claim_dir: str, limit: int = MAX_TOTAL) -> bytes:
    keys = [k for k in ("body", "body_b64", "file") if k in ent]
    if len(keys) != 1:
        raise PatchLoadError("each patch body needs exactly one of body, body_b64, file")
    k = keys[0]
    if k == "body":
        if not isinstance(ent["body"], str):
            raise PatchLoadError("body must be a string")
        return ent["body"].encode("utf-8", "surrogateescape")
    if k == "body_b64":
        try:
            return base64.b64decode(ent["body_b64"], validate=True)
        except (binascii.Error, TypeError, ValueError):
            raise PatchLoadError("body_b64 is not valid base64") from None
    if not isinstance(ent["file"], dict):
        raise PatchLoadError("file must be {path, sha256}")
    return _read_file_entry(ent["file"], claim_dir, limit)


def load_patches(claim: dict, claim_dir: str) -> list[Patch]:
    """The claim's patches[] as Patch objects (design 6.1). An E1-shaped entry ({branch, base,
    body}) loads as format diff with trust external (the most restrictive). Raises
    PatchLoadError for an entry that cannot be read.

    Memory is bounded while reading, before admission: a series has at most MAX_PARTS
    elements, and the bodies of one entry are read against one running total. Once it passes
    MAX_TOTAL the entry keeps only MAX_TOTAL + 1 bytes (admit then refuses it as "size"),
    and the claim as a whole holds at most MAX_ENTRIES entries. A small claim naming one big
    file many times can no longer make the host hold N copies (lens finding, r4/e2)."""
    out, seen = [], set()
    if len(claim.get("patches") or []) > MAX_ENTRIES:
        raise PatchLoadError(f"more than {MAX_ENTRIES} patches entries")
    for i, ent in enumerate(claim.get("patches") or []):
        if not isinstance(ent, dict):
            raise PatchLoadError(f"patches[{i}] is not an object")
        extra = set(ent) - ENTRY_KEYS
        if extra:
            raise PatchLoadError(f"patches[{i}]: unknown keys {sorted(extra)}")
        pid = ent.get("id", f"p{i}")
        if not isinstance(pid, str) or not _ID_RE.match(pid) or pid in seen:
            raise PatchLoadError(f"patches[{i}]: bad or duplicate id {pid!r}")
        seen.add(pid)
        branch = ent.get("branch")
        if not isinstance(branch, str) or not branch:
            raise PatchLoadError(f"patches[{i}]: branch is required")
        base = ent.get("base")
        if base is not None and not isinstance(base, str):
            raise PatchLoadError(f"patches[{i}]: base must be a string")
        fmt = ent.get("format", "diff")
        trust = ent.get("trust", "external")
        if fmt not in FORMATS or trust not in TRUSTS:
            raise PatchLoadError(f"patches[{i}]: format {fmt!r} / trust {trust!r} unknown")
        if "series" in ent:
            if any(k in ent for k in ("body", "body_b64", "file")) or not isinstance(
                    ent["series"], list) or not ent["series"]:
                raise PatchLoadError(f"patches[{i}]: series excludes a top-level body")
            if len(ent["series"]) > MAX_PARTS:
                raise PatchLoadError(f"patches[{i}]: series has more than {MAX_PARTS} parts")
            got, total = [], 0
            for el in ent["series"]:
                b = _body(el if isinstance(el, dict) else {}, claim_dir,
                          max(0, MAX_TOTAL - total))
                total += len(b)
                if total > MAX_TOTAL:
                    got.append(b[:MAX_TOTAL + 1 - (total - len(b))])
                    break
                got.append(b)
            bodies = tuple(got)
        else:
            bodies = (_body(ent, claim_dir),)
        prov = ent.get("provenance") or {}
        if not isinstance(prov, dict) or set(prov) - PROVENANCE_KEYS:
            raise PatchLoadError(f"patches[{i}]: provenance must be an object with keys "
                                 f"{sorted(PROVENANCE_KEYS)}")
        out.append(Patch(pid, branch, base, fmt, trust, bodies, dict(prov)))
    return out


# ------------------------------------------------------------------------------ parsing

class _Bad(Exception):
    def __init__(self, why: str):
        self.why = why


def _unquote(s: bytes) -> bytes:
    """A git C-quoted path ("..." with backslash escapes) -> raw bytes."""
    if not (len(s) >= 2 and s[:1] == b'"' and s[-1:] == b'"'):
        raise _Bad("bad_quoting")
    body, out, i = s[1:-1], bytearray(), 0
    esc = {ord("n"): 10, ord("t"): 9, ord('"'): 34, ord("\\"): 92, ord("a"): 7, ord("b"): 8,
           ord("f"): 12, ord("r"): 13, ord("v"): 11}
    while i < len(body):
        c = body[i]
        if c == 0x5C:
            if i + 1 >= len(body):
                raise _Bad("bad_quoting")
            n = body[i + 1]
            if n in esc:
                out.append(esc[n])
                i += 2
            elif 0x30 <= n <= 0x37:
                oct3 = body[i + 1:i + 4]
                if len(oct3) != 3 or not all(0x30 <= x <= 0x37 for x in oct3):
                    raise _Bad("bad_quoting")
                out.append(int(oct3, 8) & 0xFF)
                i += 4
            else:
                raise _Bad("bad_quoting")
        elif c == 0x22:
            raise _Bad("bad_quoting")
        else:
            out.append(c)
            i += 1
    return bytes(out)


def _name(raw: bytes, strip: int) -> str | None:
    """One header path -> repository path (None for /dev/null). strip = components removed
    (git apply -p1 for a/ b/ names; 0 for rename/copy lines)."""
    raw = raw.rstrip(b"\r")
    if raw[:1] == b'"':
        raw = _unquote(raw)
    if raw == b"/dev/null":
        return None
    s = raw.decode("utf-8", "surrogateescape")
    if strip:
        parts = s.split("/", strip)
        if len(parts) <= strip or not parts[-1]:
            raise _Bad("unparsable_header")
        s = parts[-1]
    _check_path(s)
    return s


def _check_path(s: str) -> None:
    if not s:
        raise _Bad("unparsable_header")
    if any(ord(c) < 32 or ord(c) == 127 for c in s):
        raise _Bad("control_char_path")
    if s.startswith("/"):
        raise _Bad("absolute_path")
    comps = s.split("/")
    if any(c == ".." for c in comps):
        raise _Bad("dotdot")
    if any(c.lower() == ".git" for c in comps):
        raise _Bad("dotgit")


def _git_pair(rest: bytes) -> tuple[bytes, bytes]:
    """The two names of a `diff --git <a> <b>` line."""
    rest = rest.rstrip(b"\r")
    if rest[:1] == b'"':
        m = re.match(rb'^("(?:[^"\\]|\\.)*") (.+)$', rest)
        if not m:
            raise _Bad("unparsable_header")
        return m.group(1), m.group(2)
    if rest.endswith(b'"'):
        m = re.match(rb'^(\S+) ("(?:[^"\\]|\\.)*")$', rest)
        if not m:
            raise _Bad("unparsable_header")
        return m.group(1), m.group(2)
    hits = [m.start() for m in re.finditer(rb" b/", rest)]
    if len(hits) == 1:
        return rest[:hits[0]], rest[hits[0] + 1:]
    n = len(rest)
    if n % 2 == 1 and rest[:n // 2][2:] == rest[n // 2 + 1:][2:]:
        return rest[:n // 2], rest[n // 2 + 1:]
    raise _Bad("unparsable_header")


def _mode(m: bytes) -> None:
    m = m.strip()
    if m == b"120000":
        raise _Bad("symlink_mode")
    if m == b"160000":
        raise _Bad("gitlink_mode")
    if m not in _OK_MODES:
        raise _Bad("bad_mode")


_HUNK_RE = re.compile(rb"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _scan(text: bytes) -> tuple[Files, int, int]:
    """Parse one diff part like git apply would, collecting every path from every header kind
    (diff --git, ---/+++, rename/copy from/to, deleted/new file) and checking modes. Hunk
    bodies are skipped by their line counts, so a '+++ ' inside a hunk is content, and a header
    hidden after a hunk is still seen. Returns (files, first header line, end line) where end is
    the line index of a mail signature ('-- ' outside a hunk) or len(lines)."""
    lines = text.split(b"\n")
    old_paths, new_paths, added, deleted, renamed = [], [], set(), set(), []
    plus_b = []                      # what a '+++ b/'-only reader would see
    first = end = None
    i, nfiles, cur = 0, 0, None
    while i < len(lines):
        ln = lines[i]
        if ln.rstrip(b"\r") == b"-- " and first is not None:
            end = i
            break
        if ln.startswith(b"diff --git "):
            a, b = _git_pair(ln[len(b"diff --git "):])
            na, nb = _name(a, 1), _name(b, 1)
            cur = {"old": na, "new": nb}
            old_paths.append(na)
            new_paths.append(nb)
            nfiles += 1
            first = i if first is None else first
        elif ln.startswith((b"old mode ", b"new mode ")):
            _mode(ln[9:])
        elif ln.startswith(b"deleted file mode "):
            _mode(ln[len(b"deleted file mode "):])
            if cur and cur["old"]:
                deleted.add(cur["old"])
        elif ln.startswith(b"new file mode "):
            _mode(ln[len(b"new file mode "):])
            if cur and cur["new"]:
                added.add(cur["new"])
        elif ln.startswith(b"index "):
            parts = ln.split()
            if len(parts) == 3:
                _mode(parts[2])
        elif ln.startswith((b"rename from ", b"copy from ")):
            src = _name(ln.split(b" ", 2)[2], 0)
            old_paths.append(src)
            if cur is not None:
                cur["from"] = src
        elif ln.startswith((b"rename to ", b"copy to ")):
            dst = _name(ln.split(b" ", 2)[2], 0)
            new_paths.append(dst)
            if cur is not None and cur.get("from"):
                if ln.startswith(b"rename"):
                    renamed.append((cur["from"], dst))
                else:
                    added.add(dst)
        elif ln.startswith(b"GIT binary patch") or (ln.startswith(b"Binary files ")
                                                    and ln.rstrip().endswith(b" differ")):
            raise _Bad("binary")
        elif ln.startswith(b"--- ") and i + 1 < len(lines) and lines[i + 1].startswith(b"+++ "):
            o = _name(ln[4:].split(b"\t")[0], 1)
            n = _name(lines[i + 1][4:].split(b"\t")[0], 1)
            if cur is None or cur.get("hunks"):
                cur = {"old": o, "new": n}      # a traditional patch (no diff --git line)
                nfiles += 1
            first = i if first is None else first
            old_paths.append(o)
            new_paths.append(n)
            plus_b.append(n)
            if o is None and n:
                added.add(n)
            if n is None and o:
                deleted.add(o)
            i += 2
            continue
        elif ln.startswith(b"@@@"):
            raise _Bad("combined_diff")
        elif ln.startswith(b"@@ "):
            m = _HUNK_RE.match(ln)
            if not m or cur is None:
                raise _Bad("corrupt_hunk")
            cur["hunks"] = True
            old_n = int(m.group(2)) if m.group(2) is not None else 1
            new_n = int(m.group(4)) if m.group(4) is not None else 1
            i += 1
            while old_n > 0 or new_n > 0:
                if i >= len(lines):
                    raise _Bad("corrupt_hunk")
                h = lines[i]
                c = h[:1]
                if c in (b" ", b"") or h == b"\r":
                    old_n, new_n = old_n - 1, new_n - 1
                elif c == b"-":
                    old_n -= 1
                elif c == b"+":
                    new_n -= 1
                elif c == b"\\":
                    pass
                else:
                    raise _Bad("corrupt_hunk")
                if old_n < 0 or new_n < 0:
                    raise _Bad("corrupt_hunk")
                i += 1
            while i < len(lines) and lines[i].startswith(b"\\"):
                i += 1
            continue
        i += 1
    if first is None or nfiles == 0:
        raise _Bad("no_diff")
    touched = sorted({p for p in old_paths + new_paths if p})
    return (Files(tuple(touched), tuple(sorted(added)), tuple(sorted(deleted)),
                  tuple(renamed)), first, len(lines) if end is None else end)


_HEADER_STARTS = (b"diff ", b"--- ", b"+++ ", b"@@", b"GIT binary patch", b"Binary files ",
                  b"old mode ", b"new mode ", b"deleted file mode ", b"new file mode ",
                  b"rename from ", b"rename to ", b"copy from ", b"copy to ", b"index ",
                  b"similarity index ", b"dissimilarity index ")


def diff_portion(text: bytes) -> bytes:
    """The diff part of one message body: from its first file header up to a mail signature
    ('-- ' outside a hunk). The commit message and the mail headers are not part of it.
    Anything after the signature that a patch reader could take as a header is refused
    (header_after_signature): git apply reads past a '-- ' line, admission does not, so the
    bytes admitted and the bytes applied must be the same bytes (lens finding, r4/e2)."""
    _files, first, end = _scan(text)
    lines = text.split(b"\n")
    if any(ln.startswith(_HEADER_STARTS) for ln in lines[end + 1:]):
        raise _Bad("header_after_signature")
    out = b"\n".join(lines[first:end])
    return out if out.endswith(b"\n") or end == len(lines) else out + b"\n"


_FROM_RE = re.compile(rb"^From \S+ .*$")
_HDR_RE = re.compile(rb"^[A-Za-z][A-Za-z0-9-]*:")


def split_mbox(raw: bytes) -> list[bytes]:
    """mbox -> message bodies (headers checked and removed). Raises _Bad."""
    lines = raw.split(b"\n")
    starts = [i for i, ln in enumerate(lines)
              if _FROM_RE.match(ln) and (i == 0 or lines[i - 1].strip() == b"")
              and i + 1 < len(lines) and _HDR_RE.match(lines[i + 1])]
    if not starts or starts[0] != 0:
        raise _Bad("not_mbox")
    bodies = []
    for k, s in enumerate(starts):
        e = starts[k + 1] if k + 1 < len(starts) else len(lines)
        msg = lines[s + 1:e]
        try:
            blank = next(j for j, ln in enumerate(msg) if ln.rstrip(b"\r") == b"")
        except StopIteration:
            raise _Bad("not_mbox") from None
        hdrs: dict[bytes, bytes] = {}
        last = None
        for ln in msg[:blank]:
            if ln[:1] in (b" ", b"\t") and last is not None:
                hdrs[last] += b" " + ln.strip()
                continue
            name, sep, val = ln.partition(b":")
            if not sep:
                raise _Bad("not_mbox")
            last = name.strip().lower()
            hdrs[last] = val.strip()
        cte = hdrs.get(b"content-transfer-encoding", b"").lower()
        if cte not in (b"", b"7bit", b"8bit"):
            raise _Bad("mail_encoding")
        if hdrs.get(b"content-type", b"").lower().startswith(b"multipart"):
            raise _Bad("mime_multipart")
        bodies.append(b"\n".join(msg[blank + 1:]))
    return bodies


# -------------------------------------------------------------------------------- admit

def patch_digest(parts) -> str:
    """sha256("pcg-patch/v1\\0" + sha256(diff part) for each part, in order). Only the diff
    text enters it: mail headers, the commit message and the signature do not."""
    h = hashlib.sha256(DIGEST_TAG)
    for p in parts:
        h.update(hashlib.sha256(p).digest())
    return h.hexdigest()


def admit(p: Patch) -> Admitted | Refused:
    """Pure admission, before any git command (design 6.2). Refuses: more than MAX_TOTAL
    bytes, NUL, absolute paths, '..', a '.git' component (any case), modes 120000 and
    160000, binary patches, combined diffs, corrupt hunks, unparsable headers, non-7/8bit or
    multipart mail. Paths come from every header kind, not only '+++ b/'."""
    if sum(len(b) for b in p.bodies) > MAX_TOTAL:
        return Refused(p, "size")
    if any(b"\0" in b for b in p.bodies):
        return Refused(p, "nul")
    try:
        texts = []
        for b in p.bodies:
            texts.extend(split_mbox(b) if p.format == "mbox" else [b])
        if not texts:
            raise _Bad("no_diff")
        if len(texts) > MAX_PARTS:
            raise _Bad("too_many_parts")
        # every format: the part git apply receives is exactly the part _scan admitted
        parts = tuple(diff_portion(t) for t in texts)
        touched, added, deleted, renamed = set(), set(), set(), []
        for part in parts:
            f, _a, _b = _scan(part)
            touched |= set(f.touched)
            added |= set(f.added)
            deleted |= set(f.deleted)
            renamed.extend(f.renamed)
    except _Bad as e:
        return Refused(p, e.why)
    files = Files(tuple(sorted(touched)), tuple(sorted(added)), tuple(sorted(deleted)),
                  tuple(renamed))
    return Admitted(p, parts, files, patch_digest(parts))


# -------------------------------------------------------------------------------- apply

_GIT_CFG = ("-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
            "-c", "core.untrackedCache=false", "-c", "gc.auto=0",
            "-c", "maintenance.auto=false", "-c", "apply.whitespace=nowarn")
_REJ_RE = re.compile(rb"^error: (?:patch failed: (.+?):\d+|(.+?): (?:patch does not apply|"
                     rb"does not exist in index|already exists in index|"
                     rb"No such file or directory|does not match index|wrong type))\s*$",
                     re.M)


def _objects_dir(origin: str) -> str:
    r = subprocess.run(["git", "-C", origin, "rev-parse", "--path-format=absolute",
                        "--git-path", "objects"], capture_output=True, timeout=30,
                       env=_base_env())
    if r.returncode != 0:
        raise ValueError(f"{origin} is not a git repository")
    return r.stdout.decode().strip()


def _base_env() -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_TERMINAL_PROMPT="0",
               GIT_OPTIONAL_LOCKS="0", LC_ALL="C")
    return env


def _mirror_objects(origin: str, pstate: str) -> str:
    """<pstate>/mirror/objects: a reflink copy (cp --reflink=always: shared extents, separate
    inodes) of the origin's object files, refreshed by name and size on every call.

    Why not the origin's object directory itself as the alternate: when git writes an object
    that already exists in an alternate it "freshens" it, i.e. utime()s the origin's pack or
    loose file (measured: applying a K1 fix diff to F^ moved the mtime of the origin's main
    pack). The mirror takes those writes; the origin's files are only read. A file system
    without reflink is refused rather than copied in full."""
    src = _objects_dir(origin)
    dst = os.path.join(pstate, "mirror", "objects")
    os.makedirs(dst, mode=0o700, exist_ok=True)
    with builds._Flock(os.path.join(pstate, "mirror.lock")):
        todo = []
        for d, dirs, files in os.walk(src):
            rel_d = os.path.relpath(d, src)
            top = rel_d.split(os.sep)[0]
            if top not in (".", "pack") and not re.fullmatch(r"[0-9a-f]{2}", top):
                dirs[:] = []
                continue
            for f in files:
                if f.startswith("tmp") or f.endswith((".lock", ".keep")) or rel_d == ".":
                    continue
                s_full = os.path.join(d, f)
                rel = os.path.normpath(os.path.join(rel_d, f))
                t_full = os.path.join(dst, rel)
                try:
                    if os.lstat(t_full).st_size == os.lstat(s_full).st_size:
                        continue
                except FileNotFoundError:
                    pass
                todo.append((rel, s_full, t_full))
        # a pack's .idx last: git only looks at packs through their index
        todo.sort(key=lambda x: (x[0].endswith(".idx"), x[0]))
        for rel, s_full, t_full in todo:
            os.makedirs(os.path.dirname(t_full), mode=0o700, exist_ok=True)
            tmp = t_full + ".pcg-tmp"
            r = subprocess.run(["cp", "--reflink=always", "--", s_full, tmp],
                               capture_output=True, timeout=120)
            if r.returncode != 0:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise ValueError("pstate needs reflink copies of the origin's objects "
                                 f"({r.stderr.decode(errors='replace').strip()[:200]})")
            os.replace(tmp, t_full)
    return dst


def pstate_env(pstate: str, origin: str, index: str | None = None) -> dict:
    """The environment every git command on patched objects runs with: objects are written
    to <pstate>/objects only; the origin's objects are read through the reflink mirror."""
    objs = os.path.join(pstate, "objects")
    for d in (objs, os.path.join(objs, "info"), os.path.join(objs, "pack")):
        os.makedirs(d, mode=0o700, exist_ok=True)
    env = _base_env()
    env["GIT_OBJECT_DIRECTORY"] = objs
    env["GIT_ALTERNATE_OBJECT_DIRECTORIES"] = _mirror_objects(origin, pstate)
    if index:
        env["GIT_INDEX_FILE"] = index
    return env


def apply_to_tree(base: str, parts, *, pstate: str, origin: str | None = None,
                  timeout_s: float = 120) -> AppliedTree:
    """Apply the admitted parts, in order, to tree(base) in a private index and return the
    tree P (write-tree). Never clones, never writes the origin (its index, objects or refs),
    never touches a work tree. A part that does not apply gives tree None and the rejected
    paths git names."""
    origin = os.path.abspath(origin or builds._origin())
    pstate = os.path.abspath(pstate)
    if not _SHA_RE.match(base or ""):
        raise ValueError(f"base must be a full commit sha, not {base!r}")
    gitdir = os.path.dirname(_objects_dir(origin))
    for root in (origin, gitdir):
        if pstate == root or pstate.startswith(root.rstrip(os.sep) + os.sep):
            raise ValueError("pstate must not be inside the origin repository")
    os.makedirs(pstate, mode=0o700, exist_ok=True)
    tmpd = os.path.join(pstate, "tmp")
    os.makedirs(tmpd, mode=0o700, exist_ok=True)
    work = tempfile.mkdtemp(prefix="apply-", dir=tmpd)
    try:
        env = pstate_env(pstate, origin, os.path.join(work, "index"))

        def git(*args, data=None):
            return subprocess.run(["git", "-C", origin, *_GIT_CFG, *args], input=data,
                                  capture_output=True, env=env, timeout=timeout_s)
        r = git("cat-file", "-e", f"{base}^{{commit}}")
        if r.returncode != 0:
            raise ValueError(f"{base} is not a commit of {origin}")
        r = git("read-tree", base)
        if r.returncode != 0:
            raise ValueError(f"read-tree {base}: {r.stderr.decode(errors='replace')[:300]}")
        for k, part in enumerate(parts):
            r = git("apply", "--cached", "-p1", "--whitespace=nowarn", "-", data=part)
            if r.returncode != 0:
                rej = sorted({(m.group(1) or m.group(2)).decode("utf-8", "replace")
                              for m in _REJ_RE.finditer(r.stderr)}) or ["<unattributed>"]
                return AppliedTree(base, None, tuple(rej), k)
        r = git("write-tree")
        tree = r.stdout.decode().strip()
        if r.returncode != 0 or not _SHA_RE.match(tree):
            raise ValueError(f"write-tree: {r.stderr.decode(errors='replace')[:300]}")
        return AppliedTree(base, tree)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def tree_of(commit: str, origin: str | None = None) -> str:
    """tree(commit) in the origin (read-only)."""
    r = subprocess.run(["git", "-C", os.path.abspath(origin or builds._origin()), "rev-parse",
                        "--verify", "--quiet", f"{commit}^{{tree}}"], capture_output=True,
                       timeout=30, env=_base_env())
    if r.returncode != 0:
        raise ValueError(f"{commit} has no tree in the origin")
    return r.stdout.decode().strip()


def blob_at(tree: str, path: str, *, pstate: str, origin: str | None = None) -> bytes | None:
    """The bytes of path in a tree written by apply_to_tree (read through the pstate objects
    and the origin alternate), or None when the tree has no such blob."""
    origin = os.path.abspath(origin or builds._origin())
    r = subprocess.run(["git", "-C", origin, *_GIT_CFG, "cat-file", "blob", f"{tree}:{path}"],
                       capture_output=True, timeout=60, env=pstate_env(pstate, origin))
    return r.stdout if r.returncode == 0 else None


# ------------------------------------------------------------------------ trust, identity

def trust_gate(p: Patch, *, backend: str | None) -> str | None:
    """UNTESTED status that stops the item before any git command, or None. backend is the
    operator's --patch-backend value (argv only, never from a claim or a verdict)."""
    if p.trust == "external":
        return "UNTESTED(untrusted_patch_requires_isolated_backend)"
    if p.trust == "local" and backend != "local":
        return "UNTESTED(local_patch_requires_patch_backend_local)"
    return None


def upstream_gate(p: Patch, applied: AppliedTree, *, origin: str | None = None,
                  resolve=None) -> str | None:
    """For trust upstream: P must equal the tree of the published commit the claim names in
    provenance.commit. None when it does (or trust is not upstream)."""
    if p.trust != "upstream" or not applied.ok:
        return None
    commit = p.provenance.get("commit")
    if not isinstance(commit, str) or not commit:
        return "UNTESTED(upstream_without_commit)"
    try:
        sha = (resolve or builds.resolve)(commit)
        if tree_of(sha, origin) == applied.tree:
            return None
    except ValueError:
        pass
    return "UNTESTED(upstream_tree_not_published)"


def flags_for_patch(base: str, flavor: str = "cassert") -> tuple[list[str], str]:
    """Flags and the gnu17 rule of a patched build: from the BASE configure in git, never
    from P (a patch cannot choose its compiler flags)."""
    return builds.flags_for(base, flavor)


def untrusted_key(base: str, flags_digest: str, tree: str) -> str:
    """p<base12>-<flags8>-<P12>: two mails with the same resulting tree share one install."""
    if not (_SHA_RE.match(base) and _SHA_RE.match(tree)):
        raise ValueError("base and tree must be full shas")
    return f"p{base[:12]}-{flags_digest[:8]}-{tree[:12]}"


def untrusted_dir(key: str) -> str:
    """$PCG_HOME/inst-untrusted/<key>: never under inst/, so _hit, hold and lru_gc never see
    it as a trusted install."""
    if not key.startswith("p"):
        raise ValueError("untrusted keys start with 'p'")
    return builds._p(UNTRUSTED_DIR, key)


class UntrustedInstallError(Exception):
    """A patched build's tmp prefix that the host refuses to finalize (round r29e W1)."""


def load_untrusted(key: str) -> "builds.Install | None":
    """The finalized untrusted install of key, or None (no dir, no metadata, other schema)."""
    m = builds._load_meta(untrusted_dir(key))
    if not m or m.get("schema") != UNTRUSTED_SCHEMA or m.get("trust") != "untrusted":
        return None
    return builds._from_meta(m, cached=True)


def finalize_untrusted(tmp_prefix: str, base_inst, *, key: str, patch_tree: str,
                       build: dict) -> "builds.Install":
    """Round r29e W1 (design-e2 6.3): turn inst-untrusted/<key>.tmp into inst-untrusted/<key>.

    The host checks the prefix first (buildbox.validate_install: nothing is followed or run),
    renames it, and writes .pcg-install.json itself, last, so a dir without it is incomplete.
    The install is UNTRUSTED: lane "untrusted", never under inst/ (no _hit, hold or lru_gc sees
    it). regress_dir and contrib are the BASE's: the patched server runs the base's regress
    library and sql, never anything the patch built for the harness. A key already finalized
    (two mails with the same resulting tree) is reused and the new tmp prefix removed.
    build is the item's build section (buildbox.build_section): only its hashes are copied."""
    from . import buildbox
    if not _SHA_RE.match(patch_tree or ""):
        raise ValueError("patch_tree must be a full sha")
    if key != untrusted_key(base_inst.sha, base_inst.flags_digest, patch_tree):
        raise ValueError(f"key {key!r} is not the untrusted key of this base and tree")
    final = untrusted_dir(key)
    if os.path.realpath(tmp_prefix) != os.path.realpath(final + ".tmp"):
        raise ValueError("finalize_untrusted takes inst-untrusted/<key>.tmp only")
    have = load_untrusted(key)
    if have is not None:
        if have.meta.get("patch_tree") != patch_tree or \
                have.meta.get("base_install_digest") != base_inst.install_digest:
            raise UntrustedInstallError(f"{key}: finalized for another tree or base install")
        shutil.rmtree(tmp_prefix, ignore_errors=True)
        return have
    probs = buildbox.validate_install(tmp_prefix)
    if probs:
        raise UntrustedInstallError("; ".join(probs[:20]))
    digest = builds.install_digest(tmp_prefix)
    if os.path.lexists(final):              # an earlier finalize died before its metadata
        shutil.rmtree(final)
    os.rename(tmp_prefix, final)
    meta = {
        "schema": UNTRUSTED_SCHEMA, "trust": "untrusted", "key": key, "lane": "untrusted",
        "sha": base_inst.sha, "patch_tree": patch_tree, "flavor": base_inst.flavor,
        "flags": list(base_inst.flags), "flags_digest": base_inst.flags_digest,
        "prefix": final, "bindir": os.path.join(final, "bin"),
        "regress_dir": base_inst.regress_dir, "contrib": list(base_inst.contrib),
        "install_digest": digest, "build_log": "",
        "base_install_key": os.path.basename(base_inst.prefix),
        "base_install_digest": base_inst.install_digest,
        "pg_major": base_inst.pg_major,
        "build_profile": build.get("build_profile"), "sandbox": build.get("sandbox"),
        "log_sha256": build.get("log_sha256"), "build_wall_s": build.get("wall_s"),
        "build_section": {**build, "install_digest": digest, "install_key": key},
    }
    tmp = os.path.join(final, builds._JSON + ".tmp")
    with open(tmp, "w") as f:
        json.dump(meta, f, indent=1, sort_keys=True)
        f.write("\n")
    os.replace(tmp, os.path.join(final, builds._JSON))   # last: the install is now complete
    return builds._from_meta(meta, cached=False)


# ------------------------------------------------------------------------------- verdict

def _v(item: dict, *path):
    cur = item
    for k in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
    return cur


_HOST_CLASSES = ("infra", "timeout", "resource")


def _inc_host(item):
    c = _v(item, "build", "class")
    if c in _HOST_CLASSES:
        return f"INCONCLUSIVE({c})"
    for side in ("base_verdict", "patched_verdict"):
        v = _v(item, "reproducer", side) or ""
        m = re.match(r"^INCONCLUSIVE\((infra|timeout|resource)\)$", v)
        if m:
            return v
    return None


def _does_not_apply(item):
    if _v(item, "apply", "ok") is False:
        why = _v(item, "apply", "refused")
        return f"DOES_NOT_APPLY(refused:{why})" if why else "DOES_NOT_APPLY"
    return None


def _does_not_build(item):
    if _v(item, "build", "class") == "build_failed":
        return "DOES_NOT_BUILD" if _v(item, "build", "base_built") is True else \
            "UNTESTED(base_not_built)"
    return None


def _base_not_reproduced(item):
    b = _v(item, "reproducer", "base_verdict")
    return "UNTESTED(base_not_reproduced)" if b is not None and b != "REPRODUCED" else None


def _breaks(item):
    t = _v(item, "tests") or {}
    return "BREAKS(tests)" if (t.get("new_failures") or t.get("patch_test_failures")) else None


# Round r29f (night L, Manu 10-12): the harness runs the BASE install's client programs
# (round r29e W5, the lying-client defense), so nothing measured with them judges a patch
# that changes client code: its tests are NOT RUN (verify) and its status is
# INCONCLUSIVE(tests_not_run), whatever the base client's reproducer run says.
CLIENT_PREFIXES = ("src/bin/", "src/interfaces/", "src/fe_utils/")
CLIENT_NOT_RUN = "client_changed_by_patch"


def client_paths(files) -> list[str]:
    """The paths of item.files (touched, added, deleted, both sides of a rename) under
    CLIENT_PREFIXES."""
    if not isinstance(files, dict):
        return []
    paths = [*(files.get("touched") or ()), *(files.get("added") or ()),
             *(files.get("deleted") or ())]
    for r in files.get("renamed") or ():
        paths += [x for x in list(r)[:2]]
    return sorted({x for x in paths if isinstance(x, str) and x.startswith(CLIENT_PREFIXES)})


def _client_changed(item):
    return "INCONCLUSIVE(tests_not_run)" if client_paths(_v(item, "files")) else None


def _does_not_fix(item):
    v = _v(item, "reproducer", "patched_verdict") or ""
    return "DOES_NOT_FIX" if v == "REPRODUCED" or v.startswith("FLAKY") else None


def _inc_feature(item):
    v = _v(item, "reproducer", "patched_verdict")
    if v is None:
        return "INCONCLUSIVE(not_run)"
    return v if v.startswith("INCONCLUSIVE") else None


def _doc_only(item) -> bool:
    from . import suites
    f = _v(item, "files")
    if not isinstance(f, dict):
        return False
    try:
        return suites.coverage(f.get("touched") or (), f.get("added") or (),
                               f.get("deleted") or (),
                               [tuple(r) for r in f.get("renamed") or ()]) == suites.DOC_ONLY
    except (TypeError, ValueError):
        return False


def _tests_not_run(item):
    """D4 strict: FIXES needs tests that ran and judged every selected test. Not FIXES when a
    suite or test is NOT RUN, when there is no tests section, when the selection is empty for
    a patch that is not doc-only (no suite covers the paths it changes: src/template/,
    config/, generators; lens finding r4/e2), or when a test the patch itself changed could
    not be judged (suites.classify unjudged_changed)."""
    if _v(item, "reproducer", "patched_verdict") != "NOT_REPRODUCED":
        return None
    t = _v(item, "tests")
    if not isinstance(t, dict) or t.get("not_run") or t.get("selection") is None:
        return "INCONCLUSIVE(tests_not_run)"
    if t.get("unjudged_changed"):
        return "INCONCLUSIVE(tests_not_run)"
    if item.get("trust") != "upstream" and t.get("removed_by_patch"):
        # round r29e (decision g, Manu 09-12): under trust local a patch that deletes a test
        # could pass by deleting the test it breaks; only a committer's deletion is taken
        return "INCONCLUSIVE(tests_not_run)"
    if not t.get("selection") and not _doc_only(item):
        return "INCONCLUSIVE(tests_not_run)"
    return None


def _fixes(item):
    return "FIXES" if _v(item, "reproducer", "patched_verdict") == "NOT_REPRODUCED" else None


# design 6.7, first match wins
PRECEDENCE: tuple[str, ...] = (
    "DOES_NOT_APPLY",
    "DOES_NOT_BUILD",
    "INCONCLUSIVE(infra|timeout|resource)",
    "UNTESTED(base_not_reproduced)",
    "BREAKS(tests)",
    "DOES_NOT_FIX",
    "INCONCLUSIVE(feature_absent|not_run)",
    "INCONCLUSIVE(tests_not_run)",
    "FIXES",
)
# _client_changed (round r29f) answers INCONCLUSIVE(tests_not_run) ahead of the rows after
# BREAKS: with the client changed, neither the reproducer nor the tests measured the patch.
_RULES = (_does_not_apply, _does_not_build, _inc_host, _base_not_reproduced, _breaks,
          _client_changed, _does_not_fix, _inc_feature, _tests_not_run, _fixes)


def patch_verdict(item: dict) -> str:
    """The status of one (patch, branch) item from its measured facts (design 6.7). A gate
    status (trust, upstream check) set before apply wins: nothing after it was measured."""
    gate = item.get("gate")
    if gate:
        return gate
    for rule in _RULES:
        s = rule(item)
        if s:
            return s
    return "INCONCLUSIVE(not_run)"


def precedence_row(status: str) -> int:
    """0-based row of PRECEDENCE a status belongs to (gates rank with row 3, UNTESTED)."""
    if status.startswith("DOES_NOT_APPLY"):
        return 0
    if status == "DOES_NOT_BUILD":
        return 1
    if re.match(r"^INCONCLUSIVE\((infra|timeout|resource)\)$", status):
        return 2
    if status.startswith("UNTESTED"):
        return 3
    for k, name in enumerate(PRECEDENCE):
        if status == name:
            return k
    if status.startswith("INCONCLUSIVE"):
        return 6
    raise ValueError(f"unknown patch status {status!r}")


def aggregate_status(items: list[dict]) -> str:
    """patches.status: the worst item (lowest PRECEDENCE row)."""
    if not items:
        return "UNTESTED(no_patches)"
    return min((i["status"] for i in items), key=precedence_row)


def fixes_reproducer(item: dict) -> bool:
    return (_v(item, "reproducer", "base_verdict") == "REPRODUCED"
            and _v(item, "reproducer", "patched_verdict") == "NOT_REPRODUCED")


def new_item(p: Patch, base_sha: str) -> dict:
    """The design 6.7 item skeleton for (patch, branch); measured sections start as None."""
    return {"schema": ITEM_SCHEMA, "id": p.id, "branch": p.branch, "base_sha": base_sha,
            "format": p.format, "trust": p.trust, "body_sha256": p.body_sha256,
            "patch_digest": None, "files": None, "gate": None,
            "apply": {"ok": None, "method": "apply --cached", "tree": None, "rejected": [],
                      "refused": None},
            "build": None, "reproducer": None, "tests": None, "status": None,
            "fixes_reproducer": False, "why": "", "patch_controlled_text": False}


def prepare_item(p: Patch, base_sha: str, *, pstate: str, backend: str | None,
                 origin: str | None = None, apply=None, resolve=None) -> tuple[dict,
                                                                                Admitted | None]:
    """Admission, trust gate, apply, upstream check, in that order. Returns the item (status
    set when the item stops here) and the Admitted patch (None when it stopped before)."""
    item = new_item(p, base_sha)
    adm = admit(p)
    if isinstance(adm, Refused):
        item["apply"].update(ok=False, refused=adm.why)
        item["status"] = patch_verdict(item)
        return item, None
    item["patch_digest"] = adm.digest
    item["files"] = adm.files.to_dict()
    item["patch_controlled_text"] = True          # file names come from the patch
    gate = trust_gate(p, backend=backend)
    if gate:
        item["gate"] = gate
        item["status"] = patch_verdict(item)
        return item, None
    applied = (apply or apply_to_tree)(base_sha, adm.parts, pstate=pstate, origin=origin)
    item["apply"].update(ok=applied.ok, tree=applied.tree, rejected=list(applied.rejected))
    if not applied.ok:
        item["status"] = patch_verdict(item)
        return item, adm
    gate = upstream_gate(p, applied, origin=origin, resolve=resolve)
    if gate:
        item["gate"] = gate
        item["status"] = patch_verdict(item)
    return item, adm
