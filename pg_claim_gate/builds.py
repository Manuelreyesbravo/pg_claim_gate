# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Content-addressed PostgreSQL installs: (sha, flags) -> inst/<sha12>-<flags8>.

A build goes through one warm source tree per lane (the branch the sha belongs to, per flavor),
so that a bisect inside a lane recompiles only what the checkout touched. Trees are configured
with a CONSTANT --prefix per flavor and relocated with ``make install prefix=<inst dir>``;
ccache (a dedicated cache dir) makes a fresh tree of a known base cheap.

Layout under PCG_HOME (default ~/lab-pg/report-gate):

    src/            git clone --shared --no-checkout of the PostgreSQL origin (worktree host)
    arboles/        warm trees rg-<lane>-<flavor>
    inst/           installs; <dir>/.pcg-install.json is written LAST (no json = incomplete)
    ccache/         dedicated ccache dir (max size set once to 40G)
    locks/          flock files: one per lane+flavor, one per install dir
    logs/           build logs, one per install key
    logs/neg/       negative build cache: <sha12>-<flags8>-<tc8>.json per failed build
    keep/           keep-lists (*.list): install keys or shas that lru_gc never evicts
    prefix/         the constant configure prefix per flavor (never installed into)

The origin repository (PCG_PG_ORIGIN, default ~/Proyectos/postgresql) is only read: refs are
resolved there (origin/<branch>) and its objects are shared by the clone.

Rules measured on the calibration machine:

* gcc 16 defaults to C23; trees whose ``configure`` still has the C99 stdbool.h check (master
  before bc5a4dfcf7 and its back-branch equivalents) need ``-std=gnu17`` in CFLAGS. The rule
  is applied per sha from the configure script at that sha and recorded in the flags.
* An install prefix that contains "postgres" or "pgsql" changes the share/lib layout, so the
  relocation would break: both the constant prefix and the install root must avoid them.

Failure classes: BuildError means the sha itself does not configure/compile/link/install (a
bisect skip). BuildInfraError means the machine failed (time budget, RAM cap, ENOSPC, a signal,
git worktree trouble) and says nothing about the sha; BuildTimeout is one of those. Every
process a stage starts carries PCG_RUN_TAG in its environment and is swept (SIGKILL) by that tag
before the stage returns, because the build lane runs commands in a new session (setsid) that a
process-group kill does not reach.

Readers that use an install for a while should hold it (``with hold(install):``): lru_gc and a
widening rebuild of the same key never remove an install that is held. ``with acquire_sha(sha)
as install:`` hands out an install that is already held (the hit is decided again under the
lock). ensure_install() plus a later hold() leaves a window in which lru_gc can evict a cached
install; it stays for callers that only need the install to exist.

Patched trees never go through this module's cache: ensure_install and acquire_sha refuse a
``patches`` keyword with ValueError.
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import time
import uuid
from dataclasses import dataclass, field, asdict

FLAVORS = ("cassert", "san")
STDBOOL_CHECK = b"checking for stdbool.h that conforms to C99"
_CONTRIB_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX_RE = re.compile(r"^[0-9a-f]{4,40}$")
_BRANCH_RE = re.compile(r"^(master|REL_\d+_STABLE|REL\d+_\d+_STABLE)$")
_PREFIX_TOKEN = "--prefix=<pcg-const-prefix:{flavor}>"   # host-independent; see flags_for
# Text that only the machine produces, never the compiler about the code: the build lane's RAM
# cap (it prints this phrase when it stops the session), a full disk, the OOM killer.
_INFRA_MARKERS = (b"tope de RAM superado", b"No space left on device", b"Disk quota exceeded",
                  b"Killed signal terminated program", b"Cannot allocate memory",
                  b"virtual memory exhausted")
# Round r18c (e2-status.md section 34): PostgreSQL's make, run with -j in a reused tree, can read
# a dependency file (.deps/*.Po) while a compiler started by another make job is rewriting it, and
# stops with "missing separator" (src/backend/utils/Makefile's submake-adt-headers on nights
# 20261118T185202Z and 20261119T232645Z: 4 builds, each recorded as the sha's failure in the
# negative build cache). The machine's timing decides it, never the sha: the stage is run again
# once (the dependency files are whole by then); a second race is a BuildInfraError, which the
# negative cache never records. Any other failure keeps its class.
_MAKE_DEPS_RACE = re.compile(rb"\.deps/[^\s/:]+\.Po:\d+: \*\*\* missing separator\.")
MAKE_RACE_RETRIES = 1
_JSON = ".pcg-install.json"
ISOLATIONTESTER_REL = ("lib", "postgresql", "pgxs", "src", "test", "isolation",
                       "isolationtester")
_PG_MAJOR_RE = re.compile(r"\(PostgreSQL\) (\d+)")
_USED = ".pcg-last-used"
SCHEMA = "pg_claim_gate/install/v0"


class BuildError(Exception):
    """A sha that does not build (or install). Inside a bisect this is a skip (exit 125)."""

    def __init__(self, stage: str, log_tail: str, log_path: str = "", sha: str = "",
                 cached: bool = False):
        self.stage, self.log_tail, self.log_path, self.sha = stage, log_tail, log_path, sha
        self.cached = cached      # True: served by the negative build cache, nothing was built
        # round r21 (_build sets them): clean = this attempt linked no object of an earlier
        # build (None: not known); tree_dir = the warm tree it ran in
        self.clean: bool | None = None
        self.tree_dir = ""
        super().__init__(f"build failed at {stage} ({sha[:12]}), log {log_path}\n{log_tail}")


class BuildInfraError(Exception):
    """The machine failed, not the sha (RAM cap, ENOSPC, a signal, git worktree trouble, the
    time budget). It is NOT a BuildError and NOT a bisect skip: retry later or report infra."""

    def __init__(self, stage: str, log_tail: str = "", log_path: str = "", sha: str = "",
                 reason: str = ""):
        self.stage, self.log_tail, self.log_path, self.sha = stage, log_tail, log_path, sha
        self.reason = reason
        super().__init__(f"infrastructure failure at {stage} ({sha[:12]}): {reason}, "
                         f"log {log_path}\n{log_tail}")


class BuildTimeout(BuildInfraError, TimeoutError):
    """The time budget ran out (a busy build slot or lane lock counts): says nothing about the
    sha, so it is NOT a bisect skip. Retry with a larger timeout_s."""

    def __init__(self, stage: str, log_tail: str = "", log_path: str = "", sha: str = ""):
        self.stage, self.log_tail, self.log_path, self.sha = stage, log_tail, log_path, sha
        self.reason = "time budget exhausted"
        Exception.__init__(self, f"time budget exhausted at {stage} ({sha[:12]}), "
                                 f"log {log_path}")


@dataclass
class Install:
    sha: str
    flavor: str                   # cassert | san
    flags: list[str]
    flags_digest: str
    prefix: str
    bindir: str
    regress_dir: str | None       # <prefix>/regress: regress.so, sql/, expected/, data/, ...
    contrib: list[str]
    install_digest: str           # sha256 over sorted (path, size, sha256) of bin/ and lib/
    build_log: str
    lane: str = ""                # master | REL_n_STABLE | other
    cached: bool = False          # True when served from an existing complete install
    meta: dict = field(default_factory=dict)   # the full .pcg-install.json

    @property
    def isolationtester(self) -> str:
        """<prefix>/lib/postgresql/pgxs/src/test/isolation/isolationtester. A path only: this
        neither checks nor runs the file (the runner executes it, inside the sandbox)."""
        return os.path.join(self.prefix, *ISOLATIONTESTER_REL)

    @property
    def pg_major(self) -> int | None:
        """The major version, from the metadata only: meta['pg_major'] when recorded, else the
        server_version line the build smoke recorded (``postgres --version``, run once at build
        time on our own trusted build). Nothing is executed here; None when unknown."""
        v = self.meta.get("pg_major")
        if isinstance(v, int) and not isinstance(v, bool) and v > 0:
            return v
        m = _PG_MAJOR_RE.search(str(self.meta.get("server_version") or ""))
        return int(m.group(1)) if m else None


# ------------------------------------------------------------------------------- paths/config

def _home() -> str:
    return os.path.abspath(os.path.expanduser(
        os.environ.get("PCG_HOME", "~/lab-pg/report-gate")))


def _origin() -> str:
    return os.path.abspath(os.path.expanduser(
        os.environ.get("PCG_PG_ORIGIN", "~/Proyectos/postgresql")))


def _revlib() -> str:
    """The revlib.sh every build stage sources: PCG_REVLIB when set, else aportes/_revkit/ three
    directories above this file (right for the project checkout, WRONG for a tree kept elsewhere,
    e.g. lab-pg/report-gate/e2-dev). Round r17g: the caller checks it (revlib_problem); a path
    that is not there is never used silently (night A 20261110T044639Z: every build failed at
    'stage tree' with 'No such file or directory')."""
    env = os.environ.get("PCG_REVLIB")
    if env:
        return os.path.abspath(os.path.expanduser(env))
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(here, "aportes", "_revkit", "revlib.sh")


def revlib_problem(path: str | None = None) -> str:
    """Why `path` (default: _revlib()) cannot be sourced, or '' when it is a readable file."""
    path = path or _revlib()
    if not os.path.isfile(path):
        return (f"revlib.sh not found at {path}: set PCG_REVLIB to the absolute path of "
                "aportes/_revkit/revlib.sh")
    if not os.access(path, os.R_OK):
        return f"revlib.sh is not readable: {path}"
    return ""


def _p(*parts: str) -> str:
    return os.path.join(_home(), *parts)


def _const_prefix(flavor: str) -> str:
    return _p("prefix", flavor)


def _check_layout_safe(path: str) -> None:
    low = path.lower()
    if "postgres" in low or "pgsql" in low:
        raise ValueError(f"path {path!r} contains 'postgres' or 'pgsql': PostgreSQL would "
                         "change the share/lib layout and the relocated install would break")


# ------------------------------------------------------------------------------------- git

def _budget(timeout: float, deadline: float | None) -> float:
    """timeout, capped by what is left of deadline (TimeoutExpired when nothing is left)."""
    return timeout if deadline is None else min(timeout, _remaining(deadline))


def _git(*args: str, repo: str | None = None, check=True, binary=False, timeout=60,
         deadline: float | None = None):
    r = subprocess.run(["git", "-C", repo or _origin(), *args], capture_output=True,
                       timeout=_budget(timeout, deadline))
    if check and r.returncode != 0:
        raise ValueError(f"git {' '.join(args)}: {r.stderr.decode(errors='replace').strip()}")
    return r if binary else r.stdout.decode(errors="replace").strip()


def _published_base(base: str) -> str | None:
    """The fully qualified published ref for base, or None. Published = a sha, a branch of the
    origin remote (refs/remotes/origin/...), or a tag. Local branches and HEAD of the working
    clone are mutable and not in the published history, so they are refused."""
    if _HEX_RE.match(base):
        return base
    if _BRANCH_RE.match(base):
        return f"refs/remotes/origin/{base}"
    if base.startswith("origin/"):
        return "refs/remotes/" + base
    if base.startswith(("refs/remotes/origin/", "refs/tags/")):
        return base
    if "/" not in base:             # HEAD, FETCH_HEAD...: no such tag, so refused
        r = _git("rev-parse", "--verify", "--quiet", f"refs/tags/{base}", check=False,
                 binary=True)
        if r.returncode == 0:
            return f"refs/tags/{base}"
    return None


def resolve(ref: str) -> str:
    """'master', 'REL_17_STABLE', 'origin/x', a tag or a (short) sha, optionally followed by
    ~N / ^N, -> full commit sha.

    Branch names resolve to the origin's remote-tracking refs (origin/<name>), never to a
    stale local branch; HEAD, '@', reflog syntax (x@{n}), 'rev:path' and local branches are
    refused. Raises ValueError for anything that is not exactly one published commit."""
    ref = ref.strip()
    if not ref or ref.startswith("-") or any(c.isspace() for c in ref):
        raise ValueError(f"bad ref {ref!r}")
    if "@" in ref or ":" in ref or ".." in ref:
        raise ValueError(f"bad ref {ref!r}: reflog, range and path syntax are refused")
    m = re.match(r"^([^~^]+)((?:[~^]\d*)*)$", ref)
    base = _published_base(m.group(1)) if m else None
    if base is None:
        raise ValueError(f"{ref!r} is not a published ref (sha, origin branch or tag) of "
                         f"{_origin()}")
    r = _git("rev-parse", "--verify", "--quiet", f"{base}{m.group(2)}^{{commit}}", check=False,
             binary=True)
    if r.returncode == 0:
        return r.stdout.decode().strip()
    raise ValueError(f"{ref!r} is not a commit of {_origin()}")


def _branches() -> list[str]:
    out = _git("for-each-ref", "--format=%(refname:strip=3)", "refs/remotes/origin/")
    rel = [b for b in out.split() if re.match(r"^REL_\d+_STABLE$", b)]
    return sorted(rel, key=lambda b: -int(b.split("_")[1]))


def lane_of(sha: str, deadline: float | None = None) -> str:
    """The branch a commit belongs to: master if it is in master's history, else the
    REL_n_STABLE whose history contains it, else 'other' (not published: ensure_install
    refuses it)."""
    def anc(b: str) -> bool:
        r = subprocess.run(["git", "-C", _origin(), "merge-base", "--is-ancestor", sha,
                            f"origin/{b}"], capture_output=True, timeout=_budget(60, deadline))
        return r.returncode == 0
    if anc("master"):
        return "master"
    for b in _branches():
        if anc(b):
            return b
    return "other"


def needs_gnu17(sha: str) -> bool:
    """True iff `configure` at sha still carries the C99 stdbool.h check (pre-C23 c.h).
    The sha must already be a resolved commit (ensure_install resolves first)."""
    r = _git("cat-file", "blob", f"{sha}:configure", check=False, binary=True)
    if r.returncode != 0:
        raise BuildError("configure", f"no configure script at {sha}", sha=sha)
    return STDBOOL_CHECK in r.stdout


# ----------------------------------------------------------------------------------- flags

def flags_for(sha: str, flavor: str) -> tuple[list[str], str]:
    """(configure flags including --prefix and CFLAGS, std rule) for a sha and flavor.

    flags[0] is a host-independent token for the constant per-flavor prefix, so the flags, the
    flags digest and the install key do not depend on PCG_HOME or the user's home; the real
    path is _const_prefix(flavor), recorded as configure_prefix in the install metadata.
    (The binaries do embed the real prefix, so install_digest matches across machines only
    when PCG_HOME is the same path.)"""
    if flavor not in FLAVORS:
        raise ValueError(f"unknown flavor {flavor!r}")
    gnu17 = needs_gnu17(sha)
    std = " -std=gnu17" if gnu17 else ""
    rule = "gnu17:configure-has-c99-stdbool-check" if gnu17 else "default-std"
    pre = [_PREFIX_TOKEN.format(flavor=flavor)]
    if flavor == "cassert":
        rest = ["--enable-cassert", "--enable-debug", "--enable-depend", "--enable-tap-tests",
                "--without-icu", f"CFLAGS=-O2 -g{std}"]
    else:  # as revlib REV_SAN=1, plus the warm-tree --enable-depend and --without-icu
        rest = ["--enable-cassert", "--enable-debug", "--enable-depend", "--without-icu",
                "LDFLAGS=-fsanitize=address,undefined",
                "CFLAGS=-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined "
                f"-fno-sanitize=alignment{std}"]
    return pre + rest, rule


def flags_digest(flags: list[str]) -> str:
    return hashlib.sha256(json.dumps(flags, separators=(",", ":")).encode()).hexdigest()


def install_key(sha: str, digest: str) -> str:
    return f"{sha[:12]}-{digest[:8]}"


# ---------------------------------------------------------------------------------- digest

def _digest_excluded(rel: str) -> bool:
    # Measured: two clean builds of one sha differ ONLY in static archives (ar stores member
    # mtimes) and in lib/pkgconfig (*.pc carry whichever prefix was current when make generated
    # them). Neither is loaded by a running server, so neither enters the digest.
    return rel.endswith(".a") or rel.startswith("lib/pkgconfig/")


def install_digest(prefix: str) -> str:
    """sha256 over the sorted (relative path, size, sha256) of every file under bin/ and lib/,
    except static archives and lib/pkgconfig (see _digest_excluded). Symlinks contribute
    (path, 'link', target) and are not followed. The rows are digest_rows(prefix)."""
    rows = []
    for rel, (size, h) in digest_rows(prefix).items():
        if h.startswith("link:"):
            rows.append(f"{rel}\0link\0{h[5:]}")
        else:
            rows.append(f"{rel}\0{size}\0{h}")
    rows.sort()
    return hashlib.sha256("\n".join(rows).encode()).hexdigest()


def _du(path: str) -> int:
    total = 0
    for d, _dirs, files in os.walk(path):
        for n in files:
            try:
                total += os.lstat(os.path.join(d, n)).st_blocks * 512
            except OSError:
                pass
    return total


# ----------------------------------------------------------------------------------- locks

class _Flock:
    # Lock files are never unlinked: unlinking a flock file lets two processes "hold" it (one
    # on the old inode, one on a new file). They are empty and one per key.
    def __init__(self, path: str, deadline: float | None = None, blocking=True, shared=False):
        self.path, self.deadline, self.blocking, self.fd = path, deadline, blocking, None
        self.mode = fcntl.LOCK_SH if shared else fcntl.LOCK_EX

    def __enter__(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        while True:
            try:
                fcntl.flock(self.fd, self.mode | fcntl.LOCK_NB)
                return self
            except BlockingIOError:
                if not self.blocking or (self.deadline and time.monotonic() > self.deadline):
                    os.close(self.fd)
                    self.fd = None
                    if self.blocking:
                        raise BuildTimeout(f"lock {os.path.basename(self.path)}")
                    raise TimeoutError(f"lock busy: {self.path}")
                time.sleep(0.2)

    def __exit__(self, *exc):
        if self.fd is not None:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)


# --------------------------------------------------------------------------------- helpers

def _tail(path: str, n: int = 60) -> str:
    try:
        with open(path, "rb") as f:
            f.seek(max(0, os.path.getsize(path) - 64 * 1024))
            return "\n".join(f.read().decode(errors="replace").splitlines()[-n:])
    except OSError:
        return ""


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 1:
        raise subprocess.TimeoutExpired("ensure_install", 0)
    return left


def _tagged_pids(needle: bytes) -> list[int]:
    me, found = os.getpid(), []
    for name in os.listdir("/proc"):
        if not name.isdigit() or int(name) == me:
            continue
        try:
            with open(f"/proc/{name}/environ", "rb") as f:
                if needle in f.read().split(b"\0"):
                    found.append(int(name))
        except OSError:              # gone, a zombie, or not ours
            continue
    return found


def _sweep(tag: str, grace_s: float = 10.0) -> list[int]:
    """SIGKILL every process whose environment carries PCG_RUN_TAG=tag, until none is left
    (or grace_s ran out: the survivors are returned). Reaches processes that a setsid moved
    out of our process group and session."""
    needle = f"PCG_RUN_TAG={tag}".encode()
    end = time.monotonic() + grace_s
    while True:
        pids = _tagged_pids(needle)
        if not pids or time.monotonic() > end:
            return pids
        for pid in pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        time.sleep(0.1)


def _cause_line(log: str, start: int) -> str:
    """The last line this stage wrote to the log that is not one of our '== ' markers (what the
    stage said before it died), cut to 200 characters; '' when there is none."""
    try:
        with open(log, "rb") as f:
            f.seek(start)
            lines = f.read().decode(errors="replace").splitlines()
    except OSError:
        return ""
    for ln in reversed(lines):
        ln = ln.strip()
        if ln and not ln.startswith("== "):
            return ln[:200]
    return ""


def _infra_reason(log: str, start: int, rc: int) -> str:
    """Why a non-zero exit is the machine's fault, or '' when it is (as far as we can tell) the
    sha's. Only the part of the log written by this stage is scanned."""
    if rc < 0 or rc >= 128:
        return f"killed by a signal (exit {rc})"
    try:
        with open(log, "rb") as f:
            f.seek(start)
            prev = b""
            for chunk in iter(lambda: f.read(1 << 20), b""):
                buf = prev + chunk
                for mk in _INFRA_MARKERS:
                    if mk in buf:
                        return mk.decode()
                prev = buf[-256:]
    except OSError as e:
        return f"log unreadable: {e}"
    return ""


def _make_race(log: str, start: int) -> str:
    """The first line of the log after offset START that shows make's .deps race, else ''."""
    try:
        with open(log, "rb") as f:
            f.seek(start)
            prev = b""
            for chunk in iter(lambda: f.read(1 << 20), b""):
                buf = prev + chunk
                m = _MAKE_DEPS_RACE.search(buf)
                if m:
                    a = buf.rfind(b"\n", 0, m.start()) + 1
                    b = buf.find(b"\n", m.end())
                    return buf[a:b if b >= 0 else len(buf)].decode(errors="replace")[:200]
                prev = buf[-512:]
    except OSError:
        return ""
    return ""


def _run_logged(argv: list[str], log: str, deadline: float, env: dict, stage: str,
                sha: str, times: dict | None = None, infra: bool = False,
                make_race_retry: bool = False) -> str:
    """_run_logged_once; with make_race_retry (round r18c), a BuildError whose stage log shows
    make's .deps race runs the stage again, up to MAKE_RACE_RETRIES times, each retry announced
    in the log; a race on the last attempt is a BuildInfraError (never negatively cached)."""
    attempt = 0
    while True:
        try:
            start = os.path.getsize(log)
        except OSError:
            start = 0
        try:
            return _run_logged_once(argv, log, deadline, env, stage, sha, times, infra)
        except BuildError as e:
            race = _make_race(log, start) if make_race_retry and type(e) is BuildError else ""
            if not race:
                raise
            if attempt >= MAKE_RACE_RETRIES:
                raise BuildInfraError(stage, e.log_tail, log, sha,
                                      f"make .deps race on {attempt + 1} attempts: {race}"
                                      ) from None
            attempt += 1
            with open(log, "ab") as lf:
                lf.write(f"\n== stage {stage}: make .deps race ({race}); retry {attempt} of "
                         f"{MAKE_RACE_RETRIES}\n".encode())


def _run_logged_once(argv: list[str], log: str, deadline: float, env: dict, stage: str,
                     sha: str, times: dict | None = None, infra: bool = False) -> str:
    """Run argv with stderr appended to log (stdout too, after it is returned).

    Every process it starts carries a fresh PCG_RUN_TAG and is swept by it before this returns
    (on success, failure and timeout), so nothing it started outlives it, even in another
    session. Timeout -> BuildTimeout. Non-zero exit -> BuildInfraError when the exit is a
    signal or the stage log shows a machine failure (or infra=True: the stage cannot fail
    because of the sha), else BuildError."""
    t0 = time.monotonic()
    tag = uuid.uuid4().hex
    env = dict(env, PCG_RUN_TAG=tag)
    with open(log, "ab") as lf:
        lf.write(f"\n== stage {stage} {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}"
                 f"\n== argv {shlex.join(argv)}\n".encode())
        lf.flush()
        start = lf.tell()
        p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=lf, env=env,
                             start_new_session=True)
        try:
            out, _ = p.communicate(timeout=_remaining(deadline))
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            left = _sweep(tag)
            p.wait()
            p.stdout.close()
            lf.write(f"\n== TIMEOUT in stage {stage}; survivors after sweep: {left}\n"
                     .encode())
            lf.flush()
            raise BuildTimeout(stage, "timeout\n" + _tail(log), log, sha) from None
        left = _sweep(tag)
        lf.write(out)
        if times is not None:
            times[stage] = round(time.monotonic() - t0, 2)
        if left:
            lf.write(f"\n== stage {stage}: processes survived SIGKILL: {left}\n".encode())
            lf.flush()
            raise BuildInfraError(stage, _tail(log), log, sha,
                                  f"processes survived SIGKILL: {left}")
        if p.returncode != 0:
            lf.write(f"\n== stage {stage} exit {p.returncode}\n".encode())
            lf.flush()
            why = "stage cannot fail because of the sha" if infra else ""
            why = _infra_reason(log, start, p.returncode) or why
            if why:      # round r17g: the cause line of the stage, so kit.log shows it
                cause = _cause_line(log, start)
                why = f"{why}: {cause}" if cause else why
            if why:
                raise BuildInfraError(stage, _tail(log), log, sha, why)
            raise BuildError(stage, _tail(log), log, sha)
    return out.decode(errors="replace")


def _ccache_bin() -> str | None:
    found = shutil.which("ccache")
    if found:
        return found
    comp = shutil.which("compila")
    if comp:
        cand = os.path.join(os.path.dirname(os.path.realpath(comp)), "bin", "ccache")
        if os.access(cand, os.X_OK):
            return cand
    return None


def _ccache_stats(env: dict) -> dict:
    cc = _ccache_bin()
    if not cc:
        return {}
    r = subprocess.run([cc, "--print-stats"], capture_output=True, env=env, timeout=30)
    st = {}
    for line in r.stdout.decode(errors="replace").splitlines():
        k, _, v = line.partition("\t")
        if v.strip().isdigit():
            st[k] = int(v)
    return st


def _env() -> dict:
    env = dict(os.environ)
    env.pop("CC", None)                      # compila exports "ccache cc" only if CC is unset
    env["CARRILES_CCACHE_DIR"] = _p("ccache")
    env["CCACHE_DIR"] = _p("ccache")
    env["CCACHE_BASEDIR"] = _p("arboles")
    env["CCACHE_NOHASHDIR"] = "1"
    env["REV_ARBOLES"] = _p("arboles")
    env["ASAN_OPTIONS"] = env.get("ASAN_OPTIONS", "detect_leaks=0")
    env["LC_ALL"] = "C"
    return env


def _ensure_state(env: dict, deadline: float | None = None) -> None:
    for d in ("arboles", "inst", "ccache", "locks", "logs", "prefix"):
        os.makedirs(_p(d), exist_ok=True)
    _check_layout_safe(_p("inst"))
    _check_layout_safe(_p("prefix"))
    marker = _p("ccache", ".pcg-max-size-40G")
    cc = _ccache_bin()
    if cc and not os.path.exists(marker):
        subprocess.run([cc, "-M", "40G"], env=env, capture_output=True,
                       timeout=_budget(60, deadline), check=True)
        with open(marker, "w") as f:
            f.write("ccache -M 40G\n")
    src = _p("src")
    if not os.path.exists(os.path.join(src, ".git")):
        with _Flock(_p("locks", "src.lock"), deadline):
            if not os.path.exists(os.path.join(src, ".git")):
                tmp = src + ".tmp"
                shutil.rmtree(tmp, ignore_errors=True)
                subprocess.run(["git", "clone", "--quiet", "--shared", "--no-checkout",
                                _origin(), tmp], check=True, capture_output=True,
                               timeout=_budget(600, deadline))
                os.rename(tmp, src)


def _read(path: str) -> str | None:
    try:
        with open(path) as f:
            return f.read()
    except FileNotFoundError:
        return None


def _load_meta(d: str) -> dict | None:
    try:
        with open(os.path.join(d, _JSON)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _from_meta(m: dict, cached: bool) -> Install:
    return Install(sha=m["sha"], flavor=m["flavor"], flags=m["flags"],
                   flags_digest=m["flags_digest"], prefix=m["prefix"], bindir=m["bindir"],
                   regress_dir=m.get("regress_dir"), contrib=m["contrib"],
                   install_digest=m["install_digest"], build_log=m["build_log"],
                   lane=m.get("lane", ""), cached=cached, meta=m)


def _touch(d: str) -> None:
    try:
        with open(os.path.join(d, _USED), "a"):
            pass
        os.utime(os.path.join(d, _USED))
    except OSError:
        pass


def _hit(meta: dict | None, sha: str, digest: str, contrib, regress_assets: bool) -> bool:
    if not meta or meta.get("schema") != SCHEMA:
        return False
    if meta.get("sha") != sha or meta.get("flags_digest") != digest:
        return False
    have = set(meta.get("contrib", [])) | set(meta.get("contrib_missing", []))
    if not set(contrib) <= have:
        return False
    return not (regress_assets and not meta.get("regress_dir"))


def _copy_regress(tree: str, inst: str) -> str:
    srcd = os.path.join(tree, "src", "test", "regress")
    dst = os.path.join(inst, "regress")
    os.makedirs(dst, exist_ok=True)
    for sub in ("sql", "expected", "data", "input", "output"):
        s = os.path.join(srcd, sub)
        if os.path.isdir(s):
            shutil.copytree(s, os.path.join(dst, sub), symlinks=True)
    for name in sorted(os.listdir(srcd)):
        full = os.path.join(srcd, name)
        if os.path.isfile(full) and (name.endswith(".so") or name in (
                "parallel_schedule", "serial_schedule", "resultmap", "pg_regress")):
            shutil.copy2(full, os.path.join(dst, name))
    return dst


# ---------------------------------------------------------------------------------- public

def hold(install: "Install", timeout_s: float = 60):
    """Context manager: a shared lock on the install for as long as the caller uses it.
    lru_gc skips held installs and a widening rebuild of the same key waits for them.
    Raises BuildTimeout when a rebuild holds the key for longer than timeout_s."""
    key = os.path.basename(install.prefix.rstrip(os.sep))
    return _Flock(_p("locks", f"inst-{key}.lock"), time.monotonic() + timeout_s, shared=True)


# Extensions that are not built from contrib/ (core or src/pl): nothing to add to the build.
NOT_CONTRIB = frozenset({"plpgsql", "plperl", "plperlu", "plpython3u", "pltcl", "pltclu"})
# contrib extensions whose CREATE EXTENSION needs another contrib module (CASCADE is not used:
# the runner creates exactly the listed ones, so the dependency must at least be installed).
CONTRIB_DEPS = {"earthdistance": ("cube",), "hstore_plperl": ("hstore",),
                "hstore_plperlu": ("hstore",), "hstore_plpython3u": ("hstore",),
                "ltree_plpython3u": ("ltree",)}
# extension name -> contrib directory, where they differ
CONTRIB_DIR = {"hstore_plperlu": "hstore_plperl", "jsonb_plperlu": "jsonb_plperl"}


def contrib_dirs(extensions) -> list[str]:
    """Contrib directories that provide a claim's extensions (and their contrib dependencies).
    Core and PL names add nothing; a name that is not a valid module name is left out (the
    runner refuses it)."""
    out = set()
    for e in extensions or ():
        e = str(e)
        if e in NOT_CONTRIB:
            continue
        for m in (CONTRIB_DIR.get(e, e),) + CONTRIB_DEPS.get(e, ()):
            if _CONTRIB_RE.match(m):
                out.add(m)
    return sorted(out)


def acquire(install: "Install", timeout_s: float = 60):
    """Context manager for using an install (runs, a bisect step): the same shared lock as
    hold(). Raises BuildTimeout when it is not granted within timeout_s; callers turn that
    into INCONCLUSIVE(timeout) for that build, never an abort of the whole check. New callers
    that start from a sha use acquire_sha(), which also closes the ensure-then-hold window."""
    return hold(install, timeout_s)


PATCHES_REFUSED = "patched trees never go through ensure_install"


def _refuse_kw(fn: str, kw: dict) -> None:
    if "patches" in kw:
        raise ValueError(PATCHES_REFUSED)
    if kw:
        raise TypeError(f"{fn}() got unexpected keyword argument(s) {sorted(kw)}")


def _plan(sha: str, flavor: str, contrib, extensions) -> tuple:
    """(sha, contrib, flags, rule, digest, key, inst) for a request, before any lock."""
    sha = resolve(sha)              # also for 40-hex: a sha the origin lacks is bad input
    # extensions: contrib directories a claim's reproducer needs (verify.contrib_for maps
    # extension names to directories), built on top of contrib
    contrib = sorted(set(contrib) | set(contrib_dirs(extensions)))
    for m in contrib:
        if not _CONTRIB_RE.match(m):
            raise ValueError(f"bad contrib module name {m!r}")
    flags, rule = flags_for(sha, flavor)
    digest = flags_digest(flags)
    key = install_key(sha, digest)
    return sha, contrib, flags, rule, digest, key, _p("inst", key)


def _miss(sha, flavor, flags, rule, digest, key, inst, contrib, regress_assets, deadline, t0,
          negative_cache: bool, **route) -> Install:
    """A build on a cache miss, behind the negative build cache: a recorded failure of the
    same (sha, flags, toolchain) that this request would repeat raises BuildError(cached=True)
    without building. negative_cache=False skips the lookup (a rerun that rebuilds)."""
    tc8 = toolchain_digest()
    if negative_cache and tc8:
        rec = _neg_lookup(sha, digest, tc8, contrib, regress_assets)
        if rec is not None:
            raise BuildError(rec["stage"],
                             f"negative build cache: {sha[:12]} does not build with toolchain "
                             f"{tc8} (stage {rec['stage']}"
                             f"{', ' + rec['substage'] if rec.get('substage') else ''}; "
                             f"recorded {rec.get('utc', '?')}, build log sha256 "
                             f"{rec.get('log_sha256', '?')})",
                             neg_path(sha, digest, tc8), sha, cached=True)
    try:
        return _ensure_miss(sha, flavor, flags, rule, digest, key, inst, contrib,
                            regress_assets, deadline, t0, tc8=tc8, **route)
    except subprocess.TimeoutExpired:
        raise BuildTimeout("deadline", "", "", sha) from None


def ensure_install(sha: str, *, flavor="cassert", contrib=("amcheck", "pg_visibility"),
                   regress_assets=True, timeout_s=880, extensions=(), negative_cache=True,
                   tree: str | None = None, grid=None, **kw) -> Install:
    """Return a complete install for (sha, flavor), building it if needed. Raises BuildError
    when the sha does not configure/build/install (a bisect skip; BuildError.cached when the
    negative build cache answered), BuildInfraError (including BuildTimeout) when the machine
    failed, ValueError for bad input (not a published commit, a bad contrib or extension name,
    any ``patches`` keyword). A cached install is returned without taking any lock and without
    hashing files: between this return and a later hold() lru_gc may evict it. Callers that
    use the install should prefer acquire_sha(), which holds it before returning it.
    tree / grid choose the warm tree a miss builds in (_tree_for): an explicit pool tree, or
    pick_tree(sha, grid); both only matter while the tree-B gate is open."""
    _refuse_kw("ensure_install", kw)
    t0 = time.monotonic()
    deadline = t0 + timeout_s
    sha, contrib, flags, rule, digest, key, inst = _plan(sha, flavor, contrib, extensions)
    meta = _load_meta(inst)
    if _hit(meta, sha, digest, contrib, regress_assets):
        _touch(inst)
        return _from_meta(meta, cached=True)
    return _miss(sha, flavor, flags, rule, digest, key, inst, contrib, regress_assets,
                 deadline, t0, negative_cache, **_route(tree, grid))


def _route(tree, grid) -> dict:
    """The tree-choice keywords for _miss, only those given (callers and tests that replace
    _miss keep the E2 round-4 signature)."""
    return {k: v for k, v in (("tree", tree), ("grid", grid)) if v is not None}


ACQUIRE_ATTEMPTS = 3


@contextlib.contextmanager
def acquire_sha(sha: str, *, flavor="cassert", contrib=("amcheck", "pg_visibility"),
                extensions=(), regress_assets=True, timeout_s=880, negative_cache=True,
                tree: str | None = None, grid=None, **kw):
    """Context manager: a complete install for (sha, flavor) that is already held (the shared
    install flock, as hold() takes it) when it is handed out, on the cache-hit path too. The
    hit is decided again under the lock, so an lru_gc or a widening rebuild that ran between
    the check and the lock is seen: the install is then (re)built and the lock taken again.
    The lock is released when the with-block ends, also when it raises. Raises what
    ensure_install raises (ValueError on ``patches``), plus BuildInfraError when the install
    vanished ACQUIRE_ATTEMPTS times in a row between its build and the lock."""
    _refuse_kw("acquire_sha", kw)
    t0 = time.monotonic()
    deadline = t0 + timeout_s
    sha, contrib, flags, rule, digest, key, inst = _plan(sha, flavor, contrib, extensions)
    lock_path = _p("locks", f"inst-{key}.lock")
    built = False
    for _ in range(ACQUIRE_ATTEMPTS):
        lock = _Flock(lock_path, deadline, shared=True)
        lock.__enter__()
        try:
            meta = _load_meta(inst)                      # re-checked under the lock
            if _hit(meta, sha, digest, contrib, regress_assets):
                _touch(inst)
                held = _from_meta(meta, cached=not built)
            else:
                held = None
        except BaseException:
            lock.__exit__(None, None, None)
            raise
        if held is not None:
            try:
                yield held
            finally:
                lock.__exit__(None, None, None)
            return
        lock.__exit__(None, None, None)                  # a build takes it exclusively
        _miss(sha, flavor, flags, rule, digest, key, inst, contrib, regress_assets,
              deadline, t0, negative_cache, **_route(tree, grid))
        built = True
    raise BuildInfraError("acquire", "", "", sha, f"install {key} was removed "
                          f"{ACQUIRE_ATTEMPTS} times between its build and the lock")


def _ensure_miss(sha, flavor, flags, rule, digest, key, inst, contrib, regress_assets,
                 deadline, t0, *, tc8: str = "", tree: str | None = None,
                 grid=None) -> Install:
    env = _env()
    _ensure_state(env, deadline)
    lane = lane_of(sha, deadline)
    if lane == "other":
        raise ValueError(f"{sha} is not in the history of master or any REL_n_STABLE of the "
                         "origin: not a published commit")
    tree_name = _tree_for(sha, lane, flavor, tree=tree, grid=grid)
    log = _p("logs", key + ".log")
    with _Flock(_tree_lock(tree_name), deadline), \
            _Flock(_p("locks", f"inst-{key}.lock"), deadline):
        meta = _load_meta(inst)                          # someone else may have built it
        if _hit(meta, sha, digest, contrib, regress_assets):
            _touch(inst)
            return _from_meta(meta, cached=True)
        if meta:                                         # widen: keep what it already had
            contrib = sorted(set(contrib) | set(meta.get("contrib", [])))
            regress_assets = regress_assets or bool(meta.get("regress_dir"))
        with open(log, "w") as lf:
            lf.write(f"== pg_claim_gate build {key} sha={sha} flavor={flavor} lane={lane}\n"
                     f"== flags {json.dumps(flags)}\n== std rule {rule}\n")
        stats0 = _ccache_stats(env)
        retried = False
        try:
            while True:
                try:
                    built = _build(sha, flavor, flags, rule, digest, key, inst, lane,
                                   tree_name, log, contrib, regress_assets, env, deadline, t0,
                                   stats0)
                    break
                except BuildError as e:  # the sha's own failure (never BuildInfraError)
                    # round r21: a failure in a warm tree (no clean in this build) may be the
                    # tree's state, not the sha's: confirm it once from a clean configure
                    if not retried and type(e) is BuildError and e.clean is False \
                            and e.tree_dir:
                        retried = True
                        _force_clean(e.tree_dir, log, e.stage)
                        continue
                    if tc8:
                        _neg_store(e, sha, digest, key, tc8, contrib, regress_assets, log)
                    raise
        except subprocess.TimeoutExpired:
            raise BuildTimeout("deadline", _tail(log), log, sha) from None
        except OSError as e:      # our own file work (ENOSPC, EIO...): the machine, not the sha
            if isinstance(e, BuildInfraError):
                raise
            raise BuildInfraError("files", _tail(log), log, sha, f"{type(e).__name__}: {e}"
                                  ) from None
        if tc8:                  # it builds now: a stale failure record would only mislead
            try:
                os.unlink(neg_path(sha, digest, tc8))
            except OSError:
                pass
        return built


def _configure_marker(tree: str) -> str:
    """Beside the tree, like the needs-clean marker: rev_arbol's `git clean` spares nothing
    else inside it."""
    return os.path.join(os.path.dirname(tree), f".{os.path.basename(tree)}.pcg-configure-blob")


def _configure_drift(tree: str, deadline: float | None = None) -> tuple[str, str]:
    """(blob of the tree's `configure` at HEAD, why the existing configuration is stale or '').
    Stale: the tree is configured (config.status) and the configure it was made with is not
    recorded, or differs from HEAD's. 'none' stands for a tree without a configure file."""
    try:
        blob = _git("rev-parse", "HEAD:configure", repo=tree, deadline=deadline).strip()
    except BuildInfraError:
        raise
    except Exception:  # noqa: BLE001 - no configure at HEAD (a meson-only tree)
        blob = "none"
    if not os.path.exists(os.path.join(tree, "config.status")):
        return blob, ""
    was = (_read(_configure_marker(tree)) or "").strip()
    if not was:
        return blob, "no record of the configure this tree was configured with"
    if was != blob:
        return blob, f"configure {was[:12]} -> {blob[:12]}"
    return blob, ""


def _configure_record(tree: str, blob: str) -> None:
    """After a configure stage that succeeded: the configure the tree's configuration is of."""
    m = _configure_marker(tree)
    tmp = f"{m}.tmp-{os.getpid()}"
    with open(tmp, "w") as f:
        f.write(blob + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, m)


def _force_clean(tree: str, log: str, stage: str) -> None:
    """Round r21: the next _build of this tree configures from scratch and runs `make clean`
    (the stamp is removed, so _build_once sees a changed stamp and writes the needs-clean
    marker). Announced in the log."""
    with open(log, "ab") as lf:
        lf.write(f"\n== stage {stage} failed in a warm tree: retry once from a clean configure "
                 f"and make clean (round r21)\n".encode())
    try:
        os.unlink(os.path.join(tree, ".rev-configure"))
    except FileNotFoundError:
        pass


def _build(sha, flavor, flags, rule, digest, key, inst, lane, tree_name, log, contrib,
           regress_assets, env, deadline, t0, stats0, *, gc: bool = True) -> Install:
    """_build_once; a BuildError it raises carries clean (True when this attempt configured a
    fresh tree or ran `make clean` after configure, so no object of an earlier build was
    linked) and tree_dir (the warm tree, '' before it exists). Round r21."""
    st = {"clean": False, "tree": ""}
    try:
        return _build_once(sha, flavor, flags, rule, digest, key, inst, lane, tree_name, log,
                           contrib, regress_assets, env, deadline, t0, stats0, gc=gc, st=st)
    except BuildError as e:
        e.clean, e.tree_dir = st["clean"], st["tree"]
        raise


def _build_once(sha, flavor, flags, rule, digest, key, inst, lane, tree_name, log, contrib,
                regress_assets, env, deadline, t0, stats0, *, gc: bool = True,
                st: dict) -> Install:
    rl_path = _revlib()
    bad = revlib_problem(rl_path)
    if bad:      # the machine's configuration, never the sha: say so in the log and the reason
        with open(log, "ab") as lf:
            lf.write(f"\n== stage tree {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}"
                     f"\n== {bad}\n".encode())
        raise BuildInfraError("tree", _tail(log), log, sha, bad)
    rl = shlex.quote(rl_path)
    times: dict = {}
    out = _run_logged(["bash", "-c", f'source {rl} >&2 && rev_arbol "$1" "$2" "$3"', "_",
                       _p("src"), tree_name, sha], log, deadline, env, "tree", sha, times,
                      infra=True)            # sha is a resolved published commit already
    tree = out.strip().splitlines()[-1] if out.strip() else ""
    if not os.path.isdir(os.path.join(tree, "src")):
        raise BuildInfraError("tree", _tail(log), log, sha, f"rev_arbol gave no tree ({tree!r})")
    head = _git("rev-parse", "HEAD", repo=tree, deadline=deadline)
    if head != sha:
        raise BuildInfraError("tree", _tail(log), log, sha, f"tree at {head}, wanted {sha}")
    st["tree"] = tree
    stamp = os.path.join(tree, ".rev-configure")
    # round r21: revlib's stamp is prefix + flags only; configure itself is an input too (night
    # 20261121T051805Z: going back across 962da900ac8, which changed configure, kept the stamp,
    # skipped configure and 12 builds failed on a missing pg_config_ext.h)
    cfg_blob, drift = _configure_drift(tree, deadline)
    if drift:
        with open(log, "ab") as lf:
            lf.write(f"\n== configure input changed ({drift}): reconfigure and clean\n".encode())
        try:
            os.unlink(stamp)
        except FileNotFoundError:
            pass
    before = _read(stamp)
    # rev_configurar removes the stamp BEFORE configuring, so a configure that failed or timed
    # out leaves a configured-looking tree with no stamp: its objects are of unknown flags.
    had_config = os.path.exists(os.path.join(tree, "config.status"))
    st["clean"] = not had_config                 # a fresh tree has no earlier objects
    _run_logged(["bash", "-c", f'source {rl} >&2 && rev_configurar "$@"', "_", tree,
                 _const_prefix(flavor), *flags[1:]], log, deadline, env, "configure", sha,
                times)
    _configure_record(tree, cfg_blob)
    present = [m for m in contrib if os.path.isfile(os.path.join(tree, "contrib", m,
                                                                 "Makefile"))]
    missing = [m for m in contrib if m not in present]
    mods = list(present)
    if regress_assets and "spi" not in mods and os.path.isdir(os.path.join(tree, "contrib",
                                                                           "spi")):
        mods.append("spi")                 # refint/autoinc for the regression tests
    q = shlex.quote
    # stdout carries only the start stamp; make's output goes to stderr = the log, in order,
    # so a compiler error is in the log tail
    steps = ["echo \"@@t-start $(date +%s.%N)\"", "exec 1>&2"]
    # The clean runs later, inside the compila build stage, but rev_configurar has already
    # written the new stamp: if that stage dies (slot wait timeout, kill, failed clean) the next
    # call would see an unchanged stamp and link objects of the old flags. So the need to clean
    # is recorded and cleared only once the build stage has succeeded. The marker sits beside
    # the tree, not in it: rev_arbol's `git clean -fdq` (which spares only .rev-configure and
    # git-ignored files such as the objects) would delete it on the next checkout.
    needs_clean = os.path.join(os.path.dirname(tree),
                               f".{os.path.basename(tree)}.pcg-needs-clean")
    if not had_config and os.path.exists(needs_clean):
        os.unlink(needs_clean)       # a fresh tree has no objects of any flags to clean
    if had_config and (before is None or _read(stamp) != before):
        with open(needs_clean, "w") as f:
            f.write(f"{before!r} -> {_read(stamp)!r}\n")
            f.flush()
            os.fsync(f.fileno())
    reconfigured = os.path.exists(needs_clean)
    st["clean"] = (not had_config) or reconfigured
    if reconfigured:   # PG does not rebuild objects when only CFLAGS change: clean (ccache)
        steps += ["echo '@@stage clean (reconfigured)'", "make -s clean"]
    steps += ["echo '@@stage make'", "make -j8"]
    steps += [f"echo '@@stage contrib {m}' && make -j8 -C contrib/{q(m)}" for m in mods]
    if regress_assets:
        steps += ["echo '@@stage regress' && make -j8 -C src/test/regress"]
    pi = q(f"prefix={inst}")
    steps += ["echo '@@stage install' && make install " + pi]
    steps += [f"make -C contrib/{q(m)} install {pi}" for m in mods]
    shutil.rmtree(inst, ignore_errors=True)
    script = f"cd {q(tree)} && " + " && ".join(steps)
    tb = time.time()
    out = _run_logged(["compila", "-n", f"pcg-{tree_name}", "--", "bash", "-c", script],
                      log, deadline, env, "build", sha, times, make_race_retry=True)
    if reconfigured:
        os.unlink(needs_clean)       # the clean and the full rebuild with the new flags are done
    m = re.search(r"@@t-start (\d+\.\d+)", out)
    if m:          # compila waits for a free slot before running anything: report it apart
        times["build_slot_wait"] = round(max(0.0, float(m.group(1)) - tb), 2)
    regress_dir = None
    if regress_assets:
        try:
            regress_dir = _copy_regress(tree, inst)
        except (OSError, shutil.Error) as e:          # ENOSPC, EIO: the machine, not the sha
            raise BuildInfraError("regress", _tail(log), log, sha, f"copying assets: {e}"
                                  ) from None
        if not os.path.exists(os.path.join(regress_dir, "regress.so")):
            raise BuildError("regress", "regress.so was not built\n" + _tail(log), log, sha)
    bindir = os.path.join(inst, "bin")
    try:
        ver = subprocess.run([os.path.join(bindir, "postgres"), "--version"],
                             capture_output=True, timeout=30, env=env, check=True
                             ).stdout.decode().strip()
        pkglib = subprocess.run([os.path.join(bindir, "pg_config"), "--pkglibdir"],
                                capture_output=True, timeout=30, env=env, check=True
                                ).stdout.decode().strip()
    except (OSError, subprocess.SubprocessError) as e:
        raise BuildError("smoke", f"installed binaries do not run: {e}", log, sha) from None
    if os.path.realpath(pkglib) != os.path.realpath(os.path.join(inst, "lib", "postgresql")) \
            and not os.path.realpath(pkglib).startswith(os.path.realpath(inst) + os.sep):
        raise BuildError("smoke", f"relocation failed: pkglibdir {pkglib}", log, sha)
    stats1 = _ccache_stats(env)
    cc = {k: stats1.get(k, 0) - stats0.get(k, 0) for k in
          ("direct_cache_hit", "preprocessed_cache_hit", "cache_miss")}
    contrib_ok = sorted(set(present) | ({"spi"} if "spi" in mods else set()))
    meta = {
        "schema": SCHEMA, "sha": sha, "flavor": flavor, "flags": flags,
        "configure_prefix": _const_prefix(flavor),
        "flags_digest": digest, "std_rule": rule, "key": key, "lane": lane, "tree": tree,
        "prefix": inst, "bindir": bindir, "pkglibdir": pkglib, "regress_dir": regress_dir,
        "contrib": contrib_ok, "contrib_missing": missing, "server_version": ver,
        "install_digest": install_digest(inst), "install_bytes": _du(inst),
        "build_log": log, "wall_s": round(time.monotonic() - t0, 1),
        "ccache_delta": cc, "stage_s": times, "reconfigured": reconfigured,
        "built_at_epoch": int(time.time()),
    }
    tmp = os.path.join(inst, _JSON + ".tmp")
    with open(tmp, "w") as f:
        json.dump(meta, f, indent=1, sort_keys=True)
        f.write("\n")
    _touch(inst)
    os.replace(tmp, os.path.join(inst, _JSON))           # last: the install is now complete
    if gc:
        lru_gc()                                         # the newest is never the LRU
    return _from_meta(meta, cached=False)


# ------------------------------------------------------------------------------ keep-lists

_KEY_LINE_RE = re.compile(r"^(?:[0-9a-f]{12}-[0-9a-f]{8}|[0-9a-f]{40})$")


def keep_dir() -> str:
    """$PCG_HOME/keep: the keep-lists (`<set>.list`) that lru_gc never evicts from."""
    return _p("keep")


def keep_keys(path: str | None = None) -> set[str]:
    """Entries named by every `*.list` file in path (default keep_dir()): install keys
    (`<sha12>-<flags8>`, the inst/ directory name) and full 40-hex shas (every flavor of that
    commit). One entry per line, `#` starts a comment, blank lines are skipped; anything else
    on a line is not an entry and is ignored. A missing directory is an empty set. Raises
    OSError when the directory or a list exists but cannot be read: lru_gc then evicts nothing
    rather than guess what was meant to be kept."""
    path = path or keep_dir()
    out: set[str] = set()
    if not os.path.lexists(path):
        return out
    for name in sorted(os.listdir(path)):          # OSError: unreadable or not a directory
        if not name.endswith(".list"):
            continue
        with open(os.path.join(path, name), encoding="utf-8", errors="replace") as f:
            for line in f:
                tok = line.split("#", 1)[0].strip()
                if _KEY_LINE_RE.match(tok):
                    out.add(tok)
    return out


def lru_gc(cap_bytes=60 << 30, keep=None) -> list[str]:
    """Evict least-recently-used installs until inst/ is under cap_bytes. Incomplete installs
    (no .pcg-install.json) go first. An install whose lock is held is never touched, nor one
    that a keep-list names: keep is an iterable of install keys or 40-hex shas, added to the
    entries of keep_keys(). Under decision D2 kept bytes count against the same cap_bytes (no
    separate kept budget), so with enough kept bytes every other install goes. If a keep-list
    cannot be read nothing is evicted. Returns the removed directories."""
    try:
        kept_set = keep_keys()
    except OSError:
        return []
    for tok in keep or ():
        tok = str(tok).strip()
        if _KEY_LINE_RE.match(tok):
            kept_set.add(tok)
    kshas = {x for x in kept_set if len(x) == 40}
    ksha12 = {x[:12] for x in kshas}
    root = _p("inst")
    if not os.path.isdir(root):
        return []
    entries = []
    for name in os.listdir(root):
        d = os.path.join(root, name)
        if not os.path.isdir(d) or os.path.islink(d):
            continue
        meta = _load_meta(d)
        size = (meta or {}).get("install_bytes") or _du(d)
        try:
            used = os.stat(os.path.join(d, _USED)).st_mtime if meta else 0.0
        except OSError:
            used = os.stat(d).st_mtime if meta else 0.0
        kept = name in kept_set or name.split("-", 1)[0] in ksha12 or (
            (meta or {}).get("sha") in kshas)
        entries.append((used, name, d, size, kept))
    total = sum(e[3] for e in entries)              # kept bytes included (D2)
    removed = []
    for used, name, d, size, kept in sorted(entries):
        if total <= cap_bytes:
            break
        if kept:
            continue
        try:
            with _Flock(_p("locks", f"inst-{name}.lock"), blocking=False):
                try:
                    os.unlink(os.path.join(d, _JSON))    # incomplete first, then remove
                except OSError:
                    pass
                shutil.rmtree(d, ignore_errors=True)
                try:
                    os.unlink(_p("logs", name + ".log"))
                except OSError:
                    pass
        except TimeoutError:
            continue
        total -= size
        removed.append(d)
    return removed


# ----------------------------------------------------------------------- negative build cache

NEG_SCHEMA = "pg_claim_gate/negbuild/v0"
# Stages whose BuildError is the sha's own failure. Not cached: "smoke" (running the installed
# binaries can fail for machine reasons the markers miss) and anything raised outside _build.
_NEG_STAGES = frozenset({"configure", "build", "regress"})
# Inside the build stage: failures at these @@stage markers do not depend on the contrib set or
# on regress_assets, so they answer every request for the key.
_NEG_CORE_SUBSTAGES = frozenset({"make"})
_TOOLCHAIN = ("cc", "ccache", "flex", "bison", "perl")
_NEG_NAME_RE = re.compile(r"^[0-9a-f]{8}$")
_FLAGS_DIGEST_RE = re.compile(r"^[0-9a-f]{8,64}$")


def _toolchain_versions() -> dict | None:
    """`<tool> --version` output for every tool of _TOOLCHAIN (ccache as the build finds it),
    "missing" for a tool that is not on PATH; None when a probe fails or times out (the
    negative cache is then neither read nor written)."""
    env = _env()
    out = {}
    for tool in _TOOLCHAIN:
        exe = _ccache_bin() if tool == "ccache" else shutil.which(tool, path=env.get("PATH"))
        if not exe:
            out[tool] = "missing"
            continue
        try:
            r = subprocess.run([exe, "--version"], capture_output=True, timeout=20, env=env)
        except (OSError, subprocess.SubprocessError):
            return None
        if r.returncode != 0:
            return None
        out[tool] = r.stdout.decode(errors="replace").strip()
    return out


def toolchain_digest() -> str:
    """8 hex over the cc, ccache, flex, bison and perl `--version` outputs; "" when unknown."""
    v = _toolchain_versions()
    if v is None:
        return ""
    return hashlib.sha256(json.dumps(v, sort_keys=True).encode()).hexdigest()[:8]


def neg_path(sha: str, flags_digest: str, tc8: str) -> str:
    """$PCG_HOME/logs/neg/<sha12>-<flags8>-<tc8>.json."""
    if not (_SHA_RE.match(sha or "") and _FLAGS_DIGEST_RE.match(flags_digest or "")
            and _NEG_NAME_RE.match(tc8 or "")):
        raise ValueError(f"bad negative-cache key {sha!r} {flags_digest!r} {tc8!r}")
    return _p("logs", "neg", f"{sha[:12]}-{flags_digest[:8]}-{tc8}.json")


def _last_substage(log: str) -> str:
    try:
        with open(log, "rb") as f:
            text = f.read().decode(errors="replace")
    except OSError:
        return ""
    found = re.findall(r"^@@stage ([^\n]+)$", text, re.M)
    return found[-1].strip() if found else ""


def _neg_store(e: BuildError, sha, digest, key, tc8, contrib, regress_assets, log) -> None:
    """Record a BuildError of _build (a published, resolved sha) unless its stage is not one
    the sha alone decides. Never raises: a failed record only costs a rebuild later."""
    if type(e) is not BuildError or e.stage not in _NEG_STAGES:
        return
    if getattr(e, "clean", False) is not True:     # round r21: never a warm-tree failure
        return
    try:
        h = hashlib.sha256()
        with open(log, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        sub = _last_substage(log) if e.stage == "build" else ""
        core = e.stage == "configure" or (e.stage == "build" and sub in _NEG_CORE_SUBSTAGES)
        rec = {"schema": NEG_SCHEMA, "sha": sha, "flags_digest": digest, "key": key,
               "stage": e.stage, "substage": sub, "scope": "any" if core else "superset",
               "contrib": sorted(contrib), "regress_assets": bool(regress_assets),
               "log_sha256": h.hexdigest(), "toolchain": tc8, "clean": True,
               "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        p = neg_path(sha, digest, tc8)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = f"{p}.tmp-{uuid.uuid4().hex}"
        with open(tmp, "w") as f:
            json.dump(rec, f, indent=1, sort_keys=True)
            f.write("\n")
        os.replace(tmp, p)
    except (OSError, ValueError):
        return


def neg_make_races() -> list[dict]:
    """Round r18c: every negative-cache record under PCG_HOME/logs/neg whose recorded build log
    shows make's .deps race (_MAKE_DEPS_RACE), the failures the negative cache should never have
    kept. Each row: record (path), log (path), race (the line, '' when none), log_ok (the log's
    sha256 is the record's log_sha256: the very bytes the record was written from). Read only;
    quarantine_neg_make_races moves the rows with race and log_ok."""
    d = _p("logs", "neg")
    try:
        names = sorted(os.listdir(d))
    except OSError:
        return []
    rows = []
    for name in names:
        if not name.endswith(".json"):
            continue
        path = os.path.join(d, name)
        try:
            with open(path) as f:
                rec = json.load(f)
            log = _p("logs", f"{rec['key']}.log")
            h = hashlib.sha256()
            with open(log, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
        except (OSError, ValueError, KeyError, TypeError):
            continue
        race = _make_race(log, 0)
        if race:
            rows.append({"record": path, "log": log, "race": race,
                         "log_ok": h.hexdigest() == rec.get("log_sha256")})
    return rows


def quarantine_neg_make_races(dest: str) -> list[dict]:
    """Move each neg_make_races row with race and log_ok into DEST (created; a name already
    there is never overwritten: the row is left in place and reported with moved False).
    Returns the rows with 'moved' added."""
    os.makedirs(dest, exist_ok=True)
    out = []
    for r in neg_make_races():
        target = os.path.join(dest, os.path.basename(r["record"]))
        moved = False
        if r["log_ok"] and not os.path.exists(target):
            os.rename(r["record"], target)
            moved = True
        out.append(dict(r, moved=moved))
    return out

def _neg_lookup(sha, digest, tc8, contrib, regress_assets) -> dict | None:
    """The failure record this request would repeat, else None. A record with scope
    "superset" answers only a request that builds at least what the failed build built
    (its contrib set, and regress assets if it had them)."""
    try:
        with open(neg_path(sha, digest, tc8)) as f:
            rec = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(rec, dict) or rec.get("schema") != NEG_SCHEMA:
        return None
    if rec.get("clean") is not True:   # round r21: a record from a warm tree proves nothing
        return None
    if (rec.get("sha"), rec.get("flags_digest"), rec.get("toolchain")) != (sha, digest, tc8):
        return None
    if rec.get("stage") not in _NEG_STAGES:
        return None
    if rec.get("scope") == "any":
        return rec
    if rec.get("scope") != "superset" or not isinstance(rec.get("contrib"), list):
        return None
    if not set(rec["contrib"]) <= set(contrib):
        return None
    if rec.get("regress_assets") and not regress_assets:
        return None
    return rec


# ------------------------------------------------------------------- source tree snapshots

# Warm trees per lane. The second master tree is gated (design 9.4): it is offered only after
# the tree-B probe shows the same install_digest for one sha built in either tree. NOT RUN.
TREE_POOL = {"master": ["rg-master-cassert", "rg-master-cassert-b"]}
TREE_POOL_B_ENABLED = False
_TREE_NAME_RE = re.compile(r"^rg-[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)+$")


def _tree_lock(tree_name: str) -> str:
    """The lane lock of a warm tree: rg-<lane>-<flavor>[-x] -> locks/lane-<lane>-<flavor>[-x]."""
    if not _TREE_NAME_RE.match(tree_name):
        raise ValueError(f"bad tree name {tree_name!r}")
    return _p("locks", f"lane-{tree_name[3:]}.lock")


def _tree_head(tree_name: str) -> str | None:
    tree = _p("arboles", tree_name)
    if not os.path.lexists(os.path.join(tree, ".git")):
        return None
    try:
        head = _git("rev-parse", "--verify", "--quiet", "HEAD", repo=tree, timeout=30)
    except (ValueError, OSError, subprocess.SubprocessError):
        return None
    return head if _SHA_RE.match(head) else None


def _lock_free(path: str) -> bool:
    try:
        with _Flock(path, blocking=False):
            return True
    except TimeoutError:
        return False


def _grid_index(grid, sha: str | None) -> int | None:
    if not sha:
        return None
    idx = getattr(grid, "idx", None)
    try:
        v = idx(sha) if callable(idx) else (idx or {}).get(sha)
    except (KeyError, ValueError, IndexError, TypeError):
        return None
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def pick_tree(sha: str, grid, *, lane: str = "master") -> str:
    """The warm tree (a name under arboles/) to build sha in: among the pool's trees whose
    lane lock is free, the one whose HEAD is nearest to sha by grid index (ties: pool order;
    a missing tree or a HEAD outside the grid is farthest). When every tree is busy the
    nearest one is returned anyway and the build waits for its lock. While the gate is closed
    (TREE_POOL_B_ENABLED False) only the first tree of the pool is offered."""
    names = list(TREE_POOL.get(lane) or ())
    if not names:
        raise ValueError(f"no tree pool for lane {lane!r}")
    if not TREE_POOL_B_ENABLED:
        names = names[:1]
    target = _grid_index(grid, sha)
    if target is None:
        raise ValueError(f"{sha!r} is not in the grid")

    def dist(n: str) -> float:
        i = _grid_index(grid, _tree_head(n))
        return abs(i - target) if i is not None else float("inf")
    free = [n for n in names if _lock_free(_tree_lock(n))]
    return min(free or names, key=lambda n: (dist(n), names.index(n)))


def pool_trees(lane: str = "master") -> list[str]:
    """The warm trees the build path may use for lane now: the pool's first tree, and the
    others only while the tree-B gate is open (TREE_POOL_B_ENABLED). The scheduler gives one
    trusted build worker to each (calib/e2_run.py)."""
    names = list(TREE_POOL.get(lane) or ())
    return names if TREE_POOL_B_ENABLED else names[:1]


def _tree_for(sha: str, lane: str, flavor: str, *, tree: str | None = None, grid=None,
              probe: bool = False) -> str:
    """The warm tree a build of sha uses (design-e2 9.4). Default rg-<lane>-<flavor>. The pool
    applies only where its first tree is that default (master, cassert). An explicit tree must
    be the default or, while the gate is open (or for a probe build into inst-probe/, which
    no verdict ever reads), a pool tree: anything else is ValueError, never a silent default.
    Without an explicit tree, a grid lets pick_tree choose (gate closed: the default)."""
    default = f"rg-{lane}-{flavor}"
    pool = list(TREE_POOL.get(lane) or ())
    pooled = bool(pool) and pool[0] == default
    if tree:
        allowed = {default}
        if pooled and (probe or TREE_POOL_B_ENABLED):
            allowed |= set(pool)
        if tree not in allowed:
            raise ValueError(f"tree {tree!r} is not offered for {lane}/{flavor} (tree-B gate "
                             f"{'open' if TREE_POOL_B_ENABLED else 'closed'})")
        return tree
    if grid is not None and pooled:
        try:
            return pick_tree(sha, grid, lane=lane)
        except ValueError:            # sha off the grid: no distance to choose by
            return default
    return default


# ------------------------------------------------------------------- probe builds (pilot)

PROBE_DIR = "inst-probe"


def probe_install(sha: str, *, tree: str, flavor="cassert", contrib=("amcheck", "pg_visibility"),
                  regress_assets=True, timeout_s=3600) -> Install:
    """The design-e2 9.4/9.6 pilot probes: build sha in the named warm tree into
    $PCG_HOME/inst-probe/<tree>/<key>, never inst/. Always a fresh build (an earlier probe of
    the key is replaced), no negative cache, no lru_gc. ensure_install and acquire_sha read
    inst/ only, so a probe install is never served to a verdict. Raises what ensure_install
    raises."""
    t0 = time.monotonic()
    deadline = t0 + timeout_s
    sha, contrib, flags, rule, digest, key, _inst = _plan(sha, flavor, contrib, ())
    env = _env()
    _ensure_state(env, deadline)
    lane = lane_of(sha, deadline)
    if lane == "other":
        raise ValueError(f"{sha} is not a published commit")
    tree_name = _tree_for(sha, lane, flavor, tree=tree, probe=True)
    inst = _p(PROBE_DIR, tree_name, key)
    os.makedirs(os.path.dirname(inst), exist_ok=True)
    log = _p("logs", f"probe-{tree_name}-{key}.log")
    with _Flock(_tree_lock(tree_name), deadline), \
            _Flock(_p("locks", f"probe-{tree_name}-{key}.lock"), deadline):
        with open(log, "w") as lf:
            lf.write(f"== pg_claim_gate PROBE build {key} sha={sha} flavor={flavor} "
                     f"lane={lane} tree={tree_name}\n== flags {json.dumps(flags)}\n")
        try:
            return _build(sha, flavor, flags, rule, digest, key, inst, lane, tree_name, log,
                          contrib, regress_assets, env, deadline, t0, _ccache_stats(env),
                          gc=False)
        except subprocess.TimeoutExpired:
            raise BuildTimeout("deadline", _tail(log), log, sha) from None


def digest_rows(prefix: str) -> dict:
    """{relative path: (size, sha256 or 'link:<target>')} over exactly the files
    install_digest covers."""
    out = {}
    for top in ("bin", "lib"):
        root = os.path.join(prefix, top)
        for d, dirs, files in os.walk(root):
            dirs.sort()
            for name in files + [x for x in dirs if os.path.islink(os.path.join(d, x))]:
                full = os.path.join(d, name)
                rel = os.path.relpath(full, prefix)
                if _digest_excluded(rel):
                    continue
                if os.path.islink(full):
                    out[rel] = (None, "link:" + os.readlink(full))
                    continue
                h = hashlib.sha256()
                with open(full, "rb") as f:
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        h.update(chunk)
                out[rel] = (os.path.getsize(full), h.hexdigest())
    return out


def compare_installs(a: str, b: str, *, cap: int = 40) -> dict:
    """Pure (reads two install prefixes): SAME when install_digest(a) == install_digest(b),
    else DIFFERENT with the differing files (only in a, only in b, content), at most cap
    each. The probe's answer to 'does this build reproduce that install'."""
    ra, rb = digest_rows(a), digest_rows(b)
    da, db = install_digest(a), install_digest(b)
    only_a = sorted(set(ra) - set(rb))
    only_b = sorted(set(rb) - set(ra))
    changed = sorted(k for k in set(ra) & set(rb) if ra[k] != rb[k])
    return {"status": "SAME" if da == db else "DIFFERENT", "digest_a": da, "digest_b": db,
            "files_a": len(ra), "files_b": len(rb), "only_a": only_a[:cap],
            "only_b": only_b[:cap], "changed": changed[:cap],
            "counts": {"only_a": len(only_a), "only_b": len(only_b), "changed": len(changed)}}


def _relink_abs_symlinks(root: str, old_roots: list[str]) -> int:
    """Round r17h: rewrite the absolute symlinks of a fresh snapshot that point into the tree it
    was copied from, as relative links inside the snapshot. PostgreSQL's build makes
    src/include/storage/lwlocknames.h an ABSOLUTE link to src/backend/storage/lmgr/ of the warm
    tree; `cp -a` keeps it, so in the patched-build sandbox (Landlock: only the ptree and the tmp
    prefix are readable) `make install` died with 'install: cannot open ./storage/lwlocknames.h
    for reading: Permission denied' (night A 20261110T044639Z, s2.patched-build rc 2), and outside
    the sandbox it silently read the BASE tree's header, not the patched one. Returns the number of
    links rewritten. An absolute link into another warm tree (arboles/) is refused: the snapshot
    would read, or through a rebuild write, a tree that is not its own."""
    olds = [o.rstrip(os.sep) for o in dict.fromkeys(old_roots)]
    arboles = os.path.join(_home(), "arboles").rstrip(os.sep)
    n = 0
    for d, dirs, files in os.walk(root):
        for name in dirs + files:
            link = os.path.join(d, name)
            if not os.path.islink(link):
                continue
            target = os.readlink(link)
            if not os.path.isabs(target):
                continue
            for old in olds:
                if target == old or target.startswith(old + os.sep):
                    inside = os.path.join(root, target[len(old):].lstrip(os.sep))
                    new = os.path.relpath(inside, os.path.dirname(link))
                    os.unlink(link)
                    os.symlink(new, link)
                    n += 1
                    break
            else:
                if target == arboles or target.startswith(arboles + os.sep):
                    raise BuildInfraError("snapshot", "", "", "",
                                          f"{os.path.relpath(link, root)} links to {target}, "
                                          "another warm tree")
    return n


def snapshot_tree(base_sha: str, dest: str, *, tree: str | None = None, flavor="cassert",
                  timeout_s: float = 600) -> str:
    """Copy the warm tree at base_sha (objects included) to dest, without .git, for a patched
    build. Under the tree's lane lock: HEAD must equal base_sha and no tracked file may be
    modified, else BuildInfraError and nothing is created. The copy is `cp -a
    --reflink=always` (never a silent full copy: no reflink support is BuildInfraError) into a
    temporary sibling renamed to dest; HEAD is checked again after the copy. tree defaults to
    rg-<lane_of(base_sha)>-<flavor>. Returns dest."""
    if not _SHA_RE.match(base_sha or ""):
        raise ValueError(f"base_sha must be a full sha, got {base_sha!r}")
    deadline = time.monotonic() + timeout_s
    if tree is None:
        lane = lane_of(base_sha, deadline)
        if lane == "other":
            raise ValueError(f"{base_sha} is not in a published history")
        tree = f"rg-{lane}-{flavor}"
    try:
        with _Flock(_tree_lock(tree), deadline):
            return _snapshot_locked(base_sha, dest, tree, deadline)
    except subprocess.TimeoutExpired:
        raise BuildTimeout("snapshot", "", "", base_sha) from None


def _snapshot_locked(base_sha: str, dest: str, tree: str, deadline: float) -> str:
    """snapshot_tree's copy; the caller holds the lane lock of tree."""
    src = os.path.realpath(_p("arboles", tree))
    dest = os.path.abspath(dest)
    if os.path.lexists(dest):
        raise ValueError(f"snapshot destination exists: {dest}")
    if dest == src or dest.startswith(src + os.sep):
        raise ValueError(f"snapshot destination inside the tree: {dest}")
    os.makedirs(os.path.dirname(dest), exist_ok=True)

    def head_check(when: str) -> None:
        try:
            head = _git("rev-parse", "--verify", "HEAD", repo=src, deadline=deadline)
            dirty = _git("status", "--porcelain", "--untracked-files=no", repo=src,
                         deadline=deadline)
        except ValueError as e:
            raise BuildInfraError("snapshot", "", "", base_sha, f"{when}: {e}") from None
        if head != base_sha:
            raise BuildInfraError("snapshot", "", "", base_sha,
                                  f"{when}: tree {tree} at {head}, wanted {base_sha}")
        if dirty:
            raise BuildInfraError("snapshot", dirty[:2000], "", base_sha,
                                  f"{when}: tree {tree} has modified tracked files")
    head_check("before copy")
    tmp = f"{dest}.tmp-{uuid.uuid4().hex}"
    os.mkdir(tmp, 0o700)
    try:
        names = sorted(n for n in os.listdir(src) if n != ".git")
        if names:
            r = subprocess.run(["cp", "-a", "--reflink=always", "--",
                                *[os.path.join(src, n) for n in names], tmp + os.sep],
                               capture_output=True, timeout=_budget(600, deadline))
            if r.returncode != 0:
                raise BuildInfraError("snapshot", r.stderr.decode(errors="replace")[-2000:],
                                      "", base_sha, f"cp --reflink=always exit {r.returncode}")
        _relink_abs_symlinks(tmp, [src, os.path.join(_home(), "arboles", tree)])
        head_check("after copy")
        os.rename(tmp, dest)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return dest


BASETREE_DIR = "inst-basetree"


def base_snapshot(base_sha: str, dest: str, *, flavor="cassert",
                  contrib=("amcheck", "pg_visibility"), tree: str | None = None,
                  grid=None, timeout_s: float = 3600) -> dict:
    """Round r29e W2: dest = a copy of a warm tree built at base_sha, for a patched build.

    A cached base install leaves the warm tree wherever the last build put it, so the copy
    cannot be taken as found. Under ONE hold of the lane lock this checks the tree out at
    base_sha and builds it (incremental, the base's flags; _build, as a miss does) into
    $PCG_HOME/inst-basetree/<tree>/<key>, a throwaway install removed at once (never inst/,
    never served to a verdict), then copies the tree (_snapshot_locked). No other build can
    move HEAD between the build and the copy. Returns {tree, key, wall_s, build_s, copy_s}.
    Raises BuildError (base does not build), BuildInfraError/BuildTimeout (the machine)."""
    t0 = time.monotonic()
    deadline = t0 + timeout_s
    sha, contrib, flags, rule, digest, key, _inst = _plan(base_sha, flavor, contrib, ())
    env = _env()
    _ensure_state(env, deadline)
    lane = lane_of(sha, deadline)
    if lane == "other":
        raise ValueError(f"{sha} is not a published commit")
    tree_name = _tree_for(sha, lane, flavor, **_route(tree, grid))
    inst = _p(BASETREE_DIR, tree_name, key)
    os.makedirs(os.path.dirname(inst), exist_ok=True)
    log = _p("logs", f"basetree-{tree_name}-{key}.log")
    os.makedirs(os.path.dirname(log), exist_ok=True)
    try:
        with _Flock(_tree_lock(tree_name), deadline):
            with open(log, "w") as lf:
                lf.write(f"== pg_claim_gate BASE TREE build {key} sha={sha} flavor={flavor} "
                         f"lane={lane} tree={tree_name}\n== flags {json.dumps(flags)}\n")
            try:
                _build(sha, flavor, flags, rule, digest, key, inst, lane, tree_name, log,
                       contrib, True, env, deadline, t0, _ccache_stats(env), gc=False)
            finally:
                shutil.rmtree(inst, ignore_errors=True)
            t1 = time.monotonic()
            _snapshot_locked(sha, dest, tree_name, deadline)
    except subprocess.TimeoutExpired:
        raise BuildTimeout("basetree", _tail(log), log, sha) from None
    t2 = time.monotonic()
    return {"tree": tree_name, "key": key, "build_s": round(t1 - t0, 1),
            "copy_s": round(t2 - t1, 2), "wall_s": round(t2 - t0, 1), "log": log}


def to_dict(i: Install) -> dict:
    d = asdict(i)
    d.pop("meta", None)
    return d
