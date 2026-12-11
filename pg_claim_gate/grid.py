# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""The bisect grid: the first-parent list of master between a registered root and a tip.

A Grid is pure data (root, tip, shas); load_grid reads it from the PostgreSQL origin with
read-only git commands only (rev-parse, rev-list) through builds._git, and caches it as
$PCG_HOME/grid/<root12>-<tip12>.json plus a .sha256 file. Nothing here writes to the origin.

Registration facts (design-e2 4.2, e2-status 3.4): the root is the first first-parent commit of
master whose *committer* date is on or after 2023-01-01 (d747dc85aec5); master has 0 merges
between that root and 31f89191ff7b, so the first-parent list is the whole history there.

block_window implements the pre-registered aligned windows of design 7.3 (decision D5): the
transition index t lies in block k = (t - 1) // W, whose window is [k*W, min((k+1)*W, last)],
and a last block shorter than min_last is merged with the previous one. Every midpoint of an
aligned window is a dyadic grid point, so cases in one block share probes (design 9.1).

lane_grid (cross-lane bisect) is NOT RUN in E2 and is not implemented.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field

from . import builds

SCHEMA = "pg_claim_gate/grid/v1"
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX_RE = re.compile(r"^[0-9a-f]{7,40}$")
W_DEFAULT = 1024
MIN_LAST_DEFAULT = 64


def shas_sha256(shas) -> str:
    """sha256 over the sha list, one per line (the grid's identity in a verdict)."""
    return hashlib.sha256(("\n".join(shas) + "\n").encode()).hexdigest()


@dataclass(frozen=True)
class Grid:
    root: str
    tip: str
    shas: tuple[str, ...]
    _index: dict = field(default_factory=dict, repr=False, compare=False)

    def __post_init__(self):
        shas = tuple(self.shas)
        object.__setattr__(self, "shas", shas)
        if not shas or shas[0] != self.root or shas[-1] != self.tip:
            raise ValueError("grid: shas must start at root and end at tip")
        bad = [s for s in shas if not _SHA_RE.match(s)]
        if bad:
            raise ValueError(f"grid: not a full sha: {bad[0][:50]!r}")
        index = {s: i for i, s in enumerate(shas)}
        if len(index) != len(shas):
            raise ValueError("grid: duplicate sha")
        object.__setattr__(self, "_index", index)

    @property
    def n(self) -> int:
        return len(self.shas)

    @property
    def last(self) -> int:
        return len(self.shas) - 1

    @property
    def sha256(self) -> str:
        return shas_sha256(self.shas)

    def idx(self, sha: str) -> int:
        """Grid index of a full sha; KeyError when it is off the grid."""
        return self._index[sha]

    def at(self, i: int) -> str:
        if isinstance(i, bool) or not isinstance(i, int) or not 0 <= i < len(self.shas):
            raise IndexError(f"grid index {i!r} out of range 0..{self.last}")
        return self.shas[i]

    def describe(self) -> dict:
        """The grid object of the bisect JSON (design 4.5)."""
        return {"root": self.root, "tip": self.tip, "n": self.n, "sha256": self.sha256}

    def block_window(self, t: int, W: int = W_DEFAULT,
                     min_last: int = MIN_LAST_DEFAULT) -> tuple[int, int]:
        return block_window(t, W, min_last, n=self.n)


def block_window(t_idx: int, W: int = W_DEFAULT, min_last: int = MIN_LAST_DEFAULT, *,
                 n: int) -> tuple[int, int]:
    """(lo, hi) of the aligned window holding transition index t_idx on a grid of n shas.

    lo is on the old side (lo <= t_idx - 1) and hi on the new side (hi >= t_idx). The root
    (t_idx = 0) has no parent on the grid and is refused, as is anything off the grid."""
    for name, v in (("t_idx", t_idx), ("W", W), ("min_last", min_last), ("n", n)):
        if isinstance(v, bool) or not isinstance(v, int):
            raise ValueError(f"block_window: {name} must be an int")
    if W < 2 or min_last < 0:
        raise ValueError("block_window: W >= 2 and min_last >= 0 required")
    last = n - 1
    if not 1 <= t_idx <= last:
        raise ValueError(f"block_window: transition {t_idx} has no parent inside 0..{last}")
    k = (t_idx - 1) // W
    k_last = (last - 1) // W
    if k_last > 0 and last - k_last * W < min_last and k >= k_last - 1:
        return (k_last - 1) * W, last          # short last block merged with the previous
    return k * W, min((k + 1) * W, last)


def _home_grid_dir() -> str:
    return os.path.join(builds._home(), "grid")


def _resolve_hex(ref: str, origin: str) -> str:
    if not isinstance(ref, str) or not _HEX_RE.match(ref):
        raise ValueError(f"grid bound {str(ref)[:50]!r}: a registered grid bound is a sha")
    r = builds._git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", repo=origin,
                    check=False, binary=True)
    if r.returncode != 0:
        raise ValueError(f"grid bound {ref!r} is not a commit of {origin}")
    return r.stdout.decode().strip()


def _read_cache(path: str, root: str, tip: str) -> Grid | None:
    try:
        with open(path, "rb") as f:
            raw = f.read()
        with open(path + ".sha256") as f:
            want = f.read().split()[0]
    except (OSError, IndexError):
        return None
    if hashlib.sha256(raw).hexdigest() != want:
        return None
    try:
        d = json.loads(raw)
        if d.get("schema") != SCHEMA or d.get("root") != root or d.get("tip") != tip:
            return None
        g = Grid(root, tip, tuple(d["shas"]))
    except (ValueError, KeyError, TypeError):
        return None
    if d.get("sha256") != g.sha256 or d.get("n") != g.n:
        return None
    return g


def _write_cache(path: str, g: Grid, merges: int) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    raw = json.dumps({"schema": SCHEMA, "root": g.root, "tip": g.tip, "n": g.n,
                      "sha256": g.sha256, "merges": merges, "shas": list(g.shas)},
                     indent=0).encode()
    tmp = f"{path}.tmp{os.getpid()}"
    with open(tmp, "wb") as f:
        f.write(raw)
    with open(tmp + ".sha256", "w") as f:
        f.write(hashlib.sha256(raw).hexdigest() + "  " + os.path.basename(path) + "\n")
    os.replace(tmp, path)
    os.replace(tmp + ".sha256", path + ".sha256")


def rev_list_grid(root: str, tip: str, *, origin: str | None = None,
                  timeout: float = 120) -> tuple[Grid, int]:
    """(Grid, merges) from a read-only `rev-list --first-parent --reverse --parents root..tip`.

    Every listed commit's first parent must be the previous grid commit, starting at root:
    otherwise root is not on tip's first-parent chain and the grid is refused."""
    origin = origin or builds._origin()
    root_f, tip_f = _resolve_hex(root, origin), _resolve_hex(tip, origin)
    out = builds._git("rev-list", "--first-parent", "--reverse", "--parents",
                      f"{root_f}..{tip_f}", repo=origin, timeout=timeout)
    shas, merges, prev = [root_f], 0, root_f
    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        if len(parts) < 2 or parts[1] != prev:
            raise ValueError(f"grid: {root_f[:12]} is not on the first-parent chain of "
                             f"{tip_f[:12]}")
        merges += len(parts) > 2
        shas.append(parts[0])
        prev = parts[0]
    if prev != tip_f:
        raise ValueError(f"grid: {root_f[:12]} is not an ancestor of {tip_f[:12]}")
    return Grid(root_f, tip_f, tuple(shas)), merges


def load_grid(root: str, tip: str, *, origin: str | None = None,
              cache_dir: str | None = None) -> Grid:
    """The grid root..tip (root prepended), from cache when its sha256 file matches, else
    from the origin (read-only) and then cached."""
    origin = origin or builds._origin()
    root_f, tip_f = _resolve_hex(root, origin), _resolve_hex(tip, origin)
    path = os.path.join(cache_dir or _home_grid_dir(), f"{root_f[:12]}-{tip_f[:12]}.json")
    g = _read_cache(path, root_f, tip_f)
    if g is not None:
        return g
    g, merges = rev_list_grid(root_f, tip_f, origin=origin)
    _write_cache(path, g, merges)
    return g


def subject(sha: str, *, origin: str | None = None) -> str:
    """The commit subject (read-only `log -1 --format=%s`), capped at 200 characters."""
    if not _SHA_RE.match(sha or ""):
        raise ValueError("subject: full sha required")
    return builds._git("log", "-1", "--format=%s", sha, repo=origin or builds._origin())[:200]
