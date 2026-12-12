# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""The patched build (design 6.3, L3) and the host's check of what it produced (L0).

build_spec() describes one sandboxed build: the reflinked tree (ptree) of the trusted base,
overlaid with tree P, built incrementally with ccache DISABLED (nothing to poison) and
installed into ``inst-untrusted/<key>.tmp``. Its writable set is exactly {ptree, tmp prefix,
scratch}; nothing under the user's home is readable or writable otherwise (no ccache dir, no
lane trees, no origin, no ~/.ssh). main() runs only under compila (never in this round).

classify_build() decides the build class from host-observed facts only: the sandbox status,
a host-seen ENOSPC, a signal the host sent. The build log is untrusted text: a patched
Makefile can print the builds._INFRA_MARKERS phrases to make a failure look like the machine's
fault and loop retries, so the log is hashed, never read for a class, and never copied into a
verdict (build_section keeps log_sha256 only).

validate_install() checks the tmp prefix before the host renames it into place: never
follows a symlink, allows exec bits only under bin/ and lib/, refuses setuid/setgid/sticky,
special files, hard links to files outside the prefix, symlinks that leave their directory,
unexpected top-level entries, and any ``.pcg-install.json`` the build wrote (the host writes
that file itself, last)."""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import stat
import sys
from dataclasses import asdict

from . import builds

SCHEMA = "pg_claim_gate/buildbox/v0"
TOP_LEVEL = frozenset({"bin", "include", "lib", "share"})
EXEC_TOPS = frozenset({"bin", "lib"})
FORGED_NAMES = frozenset({builds._JSON, builds._USED})
REQUIRED = ("bin/postgres", "bin/initdb")
RO = ("/usr", "/etc", "/lib", "/lib64")
# The lane trees were configured under compila with CC="<home>/.../ccache cc" (Makefile.global):
# a path under the home directory, which the BUILD profile neither reads nor executes. Every
# make step overrides CC on the command line (it reaches sub-makes through MAKEFLAGS) with the
# base configure's compiler itself; the objects' flags are unchanged (CFLAGS stay the base's).
CC_ALLOWED = ("cc", "gcc")
COMPILA_NAME = "pcg-patch"
# The bin/pg_claim_gate launcher pattern: -I drops cwd and PYTHONPATH, so the package root is
# put on sys.path explicitly (design-e2 6.3 step 3).
_LAUNCH = ("import sys; sys.path.insert(0, sys.argv.pop(1))\n"
           "from pg_claim_gate.buildbox import main\n"
           "sys.exit(main())")
REGRESS_LIB = "lib/pcg-regress"        # regress.so + spi modules of the PATCHED tree
# round r29f (night L, Manu 10-12): the spi modules the regression tests load from PG_LIBDIR
# (triggers.sql before mid-2025: autoinc, refint), as the base install's regress dir has them;
# without them every patched run of such a base failed `triggers` (6 false BREAKS(tests)).
# Round r30a (Hou pilot, 11-12): only the modules whose source the PATCHED tree has. master
# dropped refint (5e90e0914cf, 2026-07-08); installing it unconditionally failed every patched
# build on master as DOES_NOT_BUILD, a false verdict of the harness, not of the patch.
SPI_REGRESS = ("autoinc", "refint")
# The layout of REGRESS_LIB a finalized untrusted install was built with: an install of an
# earlier layout is never reused (patched_build).
REGRESS_LAYOUT = 2


def build_spec(base_inst, ptree: str, tmp_prefix: str, flags, *, scratch: str,
               contrib=(), recheck: bool = False, jobs: int = 8, cc: str = "cc") -> dict:
    """The sandboxed build of a patched tree. flags must be the base install's flags (they
    come from the base configure, never from P). cc: the compiler every make step gets as
    CC=<cc> (CC_ALLOWED only; never a path, never from P)."""
    if cc not in CC_ALLOWED:
        raise ValueError(f"cc must be one of {CC_ALLOWED}")
    for p in (ptree, tmp_prefix, scratch):
        if not os.path.isabs(p):
            raise ValueError(f"{p!r} must be absolute")
    if list(flags) != list(base_inst.flags):
        raise ValueError("flags must be the base install's flags (base configure, not P)")
    unt = builds._p("inst-untrusted")
    if not (tmp_prefix.startswith(unt + os.sep) and tmp_prefix.endswith(".tmp")):
        raise ValueError("the build installs into inst-untrusted/<key>.tmp only")
    for m in contrib:
        if not builds._CONTRIB_RE.match(m):
            raise ValueError(f"bad contrib module {m!r}")
    mk = ["make", f"-j{int(jobs)}"]
    ccv = f"CC={cc}"
    steps = []
    if recheck:
        # Every step runs with cwd = scratch (sandbox.run workdir): config.status writes into
        # its cwd, so it must run inside ptree (review r29e #8).
        q = shlex.quote(ptree)
        steps.append(["sh", "-c", f"cd {q} && ./config.status --recheck"])
        steps.append(["sh", "-c", f"cd {q} && ./config.status"])
    steps.append(mk + ["-C", ptree, ccv])
    for m in contrib:
        steps.append(mk + ["-C", os.path.join(ptree, "contrib", m), ccv])
    steps.append(["make", "-C", ptree, "install", f"prefix={tmp_prefix}", ccv])
    for m in contrib:
        steps.append(["make", "-C", os.path.join(ptree, "contrib", m), "install",
                      f"prefix={tmp_prefix}", ccv])
    steps.append(["make", "-C", os.path.join(ptree, "src", "test", "regress"), "regress.so",
                  ccv])
    steps.append(["install", "-D", "-m", "755",
                  os.path.join(ptree, "src", "test", "regress", "regress.so"),
                  os.path.join(tmp_prefix, REGRESS_LIB, "regress.so")])
    spi = os.path.join(ptree, "contrib", "spi")
    if os.path.isdir(spi):           # a tree without contrib/spi: its tests say so (BREAKS)
        steps.append(mk + ["-C", spi, ccv])
        for m in SPI_REGRESS:
            if not os.path.isfile(os.path.join(spi, f"{m}.c")):
                continue                 # not in this tree (refint after 5e90e0914cf)
            steps.append(["install", "-D", "-m", "755", os.path.join(spi, f"{m}.so"),
                          os.path.join(tmp_prefix, REGRESS_LIB, f"{m}.so")])
    from . import sandbox
    lim = asdict(sandbox.Profile.BUILD.limits)
    return {
        "schema": SCHEMA, "profile": "build",
        "base_sha": base_inst.sha, "base_install_digest": base_inst.install_digest,
        "base_install_key": os.path.basename(base_inst.prefix.rstrip(os.sep)),
        "flags": list(flags), "flags_digest": builds.flags_digest(list(flags)),
        "ptree": ptree, "prefix": tmp_prefix, "scratch": scratch,
        "rw": [ptree, tmp_prefix, scratch], "ro": list(RO), "exec_under": ["/usr"],
        "net": "none", "resolve_unix": "denied", "ccache_mode": "disabled", "cc": cc,
        "bins": list(sandbox.Profile.BUILD.bins),
        "bin_trees": list(sandbox.Profile.BUILD.bin_trees),
        "rw_disk_bytes": sandbox.Profile.BUILD.limits.rw_disk_bytes,
        "env": {"PATH": "/usr/bin:/bin", "HOME": scratch, "TMPDIR": scratch, "LC_ALL": "C",
                "CCACHE_DISABLE": "1"},
        "steps": steps, "limits": lim,
    }


def classify_build(rc: int | None, log: bytes, host: dict) -> str:
    """ok | build_failed | infra | timeout | resource, from host-observed facts only.
    `log` is accepted for hashing by the caller and deliberately not read here."""
    st = host.get("sandbox_status")
    if st == "timeout":
        return "timeout"
    if st == "resource" or host.get("enospc"):
        return "resource"
    if st == "setup_error" or host.get("signal_sent"):
        return "infra"
    if rc == 0 and st == "ok":
        return "ok"
    return "build_failed"


def build_section(spec: dict, rc: int | None, log: bytes, host: dict, *, install_key: str,
                  install_digest: str | None, base_built: bool, sandbox_info: dict,
                  wall_s: float) -> dict:
    """item["build"] (design 6.7): hashes and classes only, no log text."""
    cls = classify_build(rc, log, host)
    return {"ok": cls == "ok", "class": cls, "install_key": install_key,
            "install_digest": install_digest,
            "base_install_digest": spec["base_install_digest"],
            "flags_digest": spec["flags_digest"], "build_profile": spec["profile"],
            "ccache_mode": spec["ccache_mode"], "regress_layout": REGRESS_LAYOUT,
            "wall_s": round(float(wall_s), 2),
            "log_sha256": hashlib.sha256(log).hexdigest(), "base_built": bool(base_built),
            "sandbox": {k: sandbox_info.get(k) for k in ("backend", "landlock_abi", "mountns",
                                                          "limits")}}


def validate_install(tmp_prefix: str) -> list[str]:
    """Problems with a built prefix (empty list = acceptable). Never follows symlinks and
    never executes anything."""
    probs: list[str] = []
    try:
        st0 = os.lstat(tmp_prefix)
    except OSError as e:
        return [f"prefix: {e.strerror}"]
    if not stat.S_ISDIR(st0.st_mode):
        return ["prefix is not a directory (or is a symlink)"]
    inodes: dict[tuple[int, int], list] = {}
    stack = [""]
    while stack:
        rel_dir = stack.pop()
        full_dir = os.path.join(tmp_prefix, rel_dir)
        try:
            names = sorted(os.listdir(full_dir))
        except OSError as e:
            probs.append(f"{rel_dir or '.'}: unreadable ({e.strerror})")
            continue
        for name in names:
            rel = os.path.join(rel_dir, name) if rel_dir else name
            full = os.path.join(tmp_prefix, rel)
            st = os.lstat(full)
            top = rel.split(os.sep, 1)[0]
            if not rel_dir and name not in TOP_LEVEL:
                probs.append(f"{rel}: unexpected top-level entry")
            if name in FORGED_NAMES:
                probs.append(f"{rel}: install metadata written by the build (forged)")
            m = st.st_mode
            if stat.S_ISLNK(m):
                tgt = os.readlink(full)
                if os.path.isabs(tgt) or "/" in tgt or tgt in (".", ".."):
                    probs.append(f"{rel}: symlink leaves its directory ({tgt!r})")
                continue
            if m & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
                probs.append(f"{rel}: setuid/setgid/sticky bit")
            if m & stat.S_IWOTH:
                probs.append(f"{rel}: world-writable")
            if stat.S_ISDIR(m):
                stack.append(rel)
            elif stat.S_ISREG(m):
                if m & 0o111 and top not in EXEC_TOPS:
                    probs.append(f"{rel}: exec bit outside bin/ and lib/")
                if st.st_nlink > 1:
                    inodes.setdefault((st.st_dev, st.st_ino), [st.st_nlink]).append(rel)
            else:
                probs.append(f"{rel}: special file")
    for (_dev, _ino), v in sorted(inodes.items(), key=lambda kv: kv[1][1]):
        nlink, paths = v[0], v[1:]
        if nlink > len(paths):
            probs.append(f"{paths[0]}: hard link to a file outside the prefix "
                         f"({nlink} links, {len(paths)} inside)")
    for r in REQUIRED:
        try:
            st = os.lstat(os.path.join(tmp_prefix, r))
            if not stat.S_ISREG(st.st_mode) or not st.st_mode & 0o100:
                probs.append(f"{r}: not an executable regular file")
        except OSError:
            probs.append(f"{r}: missing")
    return probs


# ------------------------------------------------------------------ L0 overlay (design 6.3 step 2)
OVERLAY_MODES = {"100644": 0o644, "100755": 0o755}


def overlay_plan(raw: bytes) -> list[tuple[str, str, str]]:
    """Pure: `git diff-tree -r -z --no-renames --raw base P` output -> [(status, path, mode)].
    Only M/A of regular files (100644/100755) and D are overlaid; a symlink, gitlink, type
    change or a path that leaves the tree refuses the whole patch (ValueError)."""
    from . import patches
    out = []
    parts = raw.split(b"\0")
    i = 0
    while i < len(parts) - 1:
        meta, path = parts[i], parts[i + 1]
        i += 2
        f = meta.decode("ascii", "replace").lstrip(":").split()
        if len(f) != 5:
            raise ValueError(f"overlay: unparsable diff-tree record {meta[:60]!r}")
        _old_mode, new_mode, _a, _b, status = f
        p = path.decode("utf-8", "surrogateescape")
        try:
            patches._check_path(p)
        except patches._Bad as e:
            raise ValueError(f"overlay: {p!r}: {e}") from None
        if status == "D":
            out.append(("D", p, ""))
        elif status in ("M", "A") and new_mode in OVERLAY_MODES:
            out.append((status, p, new_mode))
        else:
            raise ValueError(f"overlay: {p!r}: status {status} mode {new_mode} not overlaid")
    return out


def _no_symlink_parent(ptree: str, rel: str) -> None:
    cur = ptree
    for comp in rel.split("/")[:-1]:
        cur = os.path.join(cur, comp)
        if os.path.islink(cur):
            raise ValueError(f"overlay: {rel!r} passes through a symlink in the tree")


def overlay(ptree: str, base: str, ptree_id: str, *, pstate: str, origin: str | None = None,
            plan: list | None = None) -> list[tuple[str, str, str]]:
    """Write tree P over the snapshot of base (design 6.3 step 2): M/A files from the blob in
    P, opened O_EXCL|O_NOFOLLOW after an unlink; D unlinked. Never follows a symlink of the
    tree. Returns the plan applied."""
    import subprocess
    from . import patches
    origin = os.path.abspath(origin or builds._origin())
    if plan is None:
        r = subprocess.run(["git", "-C", origin, *patches._GIT_CFG, "diff-tree", "-r", "-z",
                            "--no-renames", "--raw", base, ptree_id], capture_output=True,
                           timeout=120, env=patches.pstate_env(pstate, origin))
        if r.returncode != 0:
            raise ValueError(f"overlay: diff-tree: {r.stderr.decode(errors='replace')[:300]}")
        plan = overlay_plan(r.stdout)
    for status, rel, mode in plan:
        _no_symlink_parent(ptree, rel)
        full = os.path.join(ptree, rel)
        if os.path.lexists(full):
            if os.path.isdir(full) and not os.path.islink(full):
                raise ValueError(f"overlay: {rel!r} is a directory in the tree")
            os.unlink(full)
        if status == "D":
            continue
        data = patches.blob_at(ptree_id, rel, pstate=pstate, origin=origin)
        if data is None:
            raise ValueError(f"overlay: {rel!r} has no blob in P")
        os.makedirs(os.path.dirname(full), exist_ok=True)
        fd = os.open(full, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     OVERLAY_MODES[mode])
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    return plan


def compila_argv(root: str, spec_path: str, *, name: str = COMPILA_NAME) -> list[str]:
    """Design-e2 6.3 step 3: the argv the host starts (compila outside the sandbox: it needs
    the D-Bus socket and its slot locks; the sandbox is inside, in main). No shell."""
    for p in (root, spec_path):
        if not os.path.isabs(p):
            raise ValueError(f"{p!r} must be absolute")
    if not os.path.isfile(os.path.join(root, "pg_claim_gate", "buildbox.py")):
        raise ValueError(f"{root} is not a report-gate tree")
    return ["compila", "-n", name, "--", "python3", "-I", "-B", "-c", _LAUNCH, root, spec_path]


def run_under_compila(spec_path: str, *, root: str | None = None, timeout_s: float = 2400.0):
    """Start one build under compila (out of the jail only; never run in a test). Returns the
    CompletedProcess; its output holds one JSON line per step (main)."""
    import subprocess
    root = root or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return subprocess.run(compila_argv(root, os.path.abspath(spec_path)), capture_output=True,
                          timeout=timeout_s, start_new_session=True)


TAIL_BYTES = 4096


def output_tail(text, limit: int = TAIL_BYTES) -> str:
    """The last `limit` bytes of a step's captured stdout+stderr as text (round r17h). The text
    is untrusted (a patched Makefile writes it): it goes to build.out, the pilot record and
    kit.log only, never into a verdict (build_section keeps log_sha256 only)."""
    if isinstance(text, str):
        text = text.encode(errors="replace")
    return (text or b"")[-limit:].decode(errors="replace")


def main(argv: list[str] | None = None) -> int:
    """Run one build spec inside sandbox Profile.BUILD (its toolchain bound back, exec in the
    ptree, the rw-disk watchdog over ptree and prefix). Only under compila (design 6.3,
    compila_argv); NOT RUN in the jail. argv: <SPEC.json>."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 1:
        print("usage: buildbox SPEC.json", file=sys.stderr)
        return 2
    with open(argv[0]) as f:
        spec = json.load(f)
    if spec.get("schema") != SCHEMA:
        print("not a buildbox spec", file=sys.stderr)
        return 2
    from . import sandbox
    rc = 0
    for step in spec["steps"]:
        r = sandbox.run(step, workdir=spec["scratch"], ro=spec["ro"],
                        rw=[spec["ptree"], spec["prefix"]], env=spec["env"],
                        profile=sandbox.Profile.BUILD)
        rec = {"step": step[:3], "cmd": " ".join(step)[:300], "status": r.status,
               "returncode": r.returncode, "mountns": getattr(r, "mountns", None),
               "notes": list(r.notes)[:4]}
        failed = r.status != "ok" or r.returncode != 0
        if failed:      # round r17h: the cause of a failed step was lost (night A: rc 2, no text)
            rec.update(output_tail=output_tail(getattr(r, "output", "")),
                       truncated=bool(getattr(r, "truncated", False)))
        sys.stdout.write(json.dumps(rec) + "\n")
        if failed:
            rc = 1
            break
    return rc


# ------------------------------------------------------------------ round r29e W3: the real path
RECHECK_PATHS = frozenset({"configure", "configure.ac"})


def host_facts(rc: int | None, steps: list, *, timed_out: bool = False) -> dict:
    """What the HOST saw of one build (design 6.3 classification): the first step whose sandbox
    status is not ok, a compila that ran no step (setup_error), the host's own timeout. Never
    the log's text."""
    if timed_out:
        return {"sandbox_status": "timeout", "signal_sent": True}
    bad = next((st.get("status") for st in steps if st.get("status") not in (None, "ok")), None)
    if bad:
        return {"sandbox_status": bad}
    if not steps:
        return {"sandbox_status": "setup_error" if rc else "ok"}
    return {"sandbox_status": "ok"}


def untrusted_log_path(key: str) -> str:
    """inst-untrusted/<key>.build.log: the patched build's output, untrusted text kept beside
    the install (outside its prefix) so a reuse hands back the same bytes (log_sha256)."""
    from . import patches
    return patches.untrusted_dir(key) + ".build.log"


def failed_log_path(key: str) -> str:
    """inst-untrusted/<key>.failed.build.log (round r30a): the output of a patched build that
    did not finish as ok. Before r30a it was kept only with out_dir, so the real path lost it
    and a false DOES_NOT_BUILD (Hou pilot, master) left nothing to diagnose but its sha256.
    Untrusted text, never read into a verdict; overwritten by the next attempt."""
    from . import patches
    return patches.untrusted_dir(key) + ".failed.build.log"


def patched_build(it: dict, base_inst, *, pstate: str, contrib=None, timeout_s: float = 2400.0,
                  snapshot=None, run=None, out_dir: str | None = None) -> dict:
    """Round r29e W3 (design-e2 6.3): one patched build of item it on the HELD base install.

    Reuse first: a finalized inst-untrusted/<key> of this base install (two mails with the same
    resulting tree, a rerun) comes back with its recorded section and log bytes, unbuilt.
    Otherwise: builds.base_snapshot (the warm tree built at base and copied under one lane
    lock), overlay of tree P, build_spec on the base's flags (config.status --recheck when P
    touches configure), run_under_compila, host_facts, build_section, validate_install +
    finalize_untrusted. The ptree, scratch, spec and any tmp prefix are removed. Returns
    {"build": section, "log": bytes, "install": Install | None, "reused": bool}. A base tree
    that does not build or a machine failure before L3 is the host's: class infra/timeout,
    never DOES_NOT_BUILD."""
    import subprocess
    import shutil
    import time
    from . import patches
    snapshot = snapshot or builds.base_snapshot
    run = run or run_under_compila
    tree = (it.get("apply") or {}).get("tree") or ""
    base_sha = it.get("base_sha") or base_inst.sha
    if base_sha != base_inst.sha:
        raise ValueError("the held base install is not the item's base")
    contrib = [c for c in (base_inst.contrib if contrib is None else contrib) if c != "spi"]
    key = patches.untrusted_key(base_sha, base_inst.flags_digest, tree)
    have = patches.load_untrusted(key)
    if have is not None and have.meta.get("base_install_digest") != base_inst.install_digest:
        # Finalized against an earlier install of the same base (rebuilt since): stale, never
        # reused and never a reason for finalize_untrusted to refuse this build (review r29e #3).
        shutil.rmtree(patches.untrusted_dir(key))
        have = None
    if have is not None and (have.meta.get("build_section") or {}).get(
            "regress_layout") != REGRESS_LAYOUT:
        # built before round r29f: its REGRESS_LIB lacks the spi modules; never reused
        shutil.rmtree(patches.untrusted_dir(key))
        have = None
    if have is not None and isinstance(have.meta.get("build_section"), dict):
        try:
            with open(untrusted_log_path(key), "rb") as f:
                log = f.read()
        except OSError:
            log = None
        if log is not None:
            return {"build": dict(have.meta["build_section"]), "log": log, "install": have,
                    "reused": True}
    ptree = builds._p("ptrees", key)
    scratch = ptree + ".scratch"
    tmp_prefix = patches.untrusted_dir(key) + ".tmp"
    spec_path = ptree + ".spec.json"
    for d in (ptree, scratch, tmp_prefix):
        if os.path.lexists(d):
            shutil.rmtree(d)
    t0 = time.monotonic()
    sb = {"backend": "sandbox.Profile.BUILD", "landlock_abi": None, "mountns": None,
          "limits": None}

    def host_only(cls: str, why: str) -> dict:
        return {"build": {"ok": False, "class": cls, "install_key": key, "install_digest": None,
                          "base_install_digest": base_inst.install_digest,
                          "flags_digest": base_inst.flags_digest, "build_profile": "build",
                          "ccache_mode": "disabled", "wall_s": round(time.monotonic() - t0, 2),
                          "base_built": True, "sandbox": sb, "why": why[:300]},
                "log": b"", "install": None, "reused": False}
    try:
        try:
            snapshot(base_sha, ptree, flavor=base_inst.flavor, contrib=contrib)
        except builds.BuildTimeout as e:
            return host_only("timeout", f"base tree: {e.stage}: {e.reason}")
        except (builds.BuildError, builds.BuildInfraError) as e:
            return host_only("infra", f"base tree: {type(e).__name__}: {str(e)[:200]}")
        plan = overlay(ptree, base_sha, tree, pstate=pstate)
        recheck = any(rel in RECHECK_PATHS for _st, rel, _m in plan)
        os.makedirs(scratch, mode=0o700)
        os.makedirs(tmp_prefix, mode=0o700)
        spec = build_spec(base_inst, ptree, tmp_prefix, base_inst.flags, scratch=scratch,
                          contrib=contrib, recheck=recheck)
        with open(spec_path, "w") as f:
            json.dump(spec, f, indent=1)
        timed_out = False
        try:
            p = run(spec_path, timeout_s=timeout_s)
            rc, stdout, stderr = p.returncode, p.stdout or b"", p.stderr or b""
        except subprocess.TimeoutExpired as e:
            timed_out, rc = True, None
            stdout, stderr = e.stdout or b"", e.stderr or b""
        steps = []
        for ln in stdout.decode(errors="replace").splitlines():
            if ln.startswith("{"):
                try:
                    steps.append(json.loads(ln))
                except ValueError:
                    pass
        log = stdout + b"\n--- stderr\n" + stderr
        host = host_facts(rc, steps, timed_out=timed_out)
        try:
            from . import sandbox
            sb["landlock_abi"] = sandbox.landlock_abi()
        except Exception:      # noqa: BLE001 - recorded as unknown, never a class
            pass
        sb["mountns"] = next((st.get("mountns") for st in steps if "mountns" in st), None)
        sb["limits"] = spec["limits"]
        section = build_section(spec, rc, log, host, install_key=key, install_digest=None,
                                base_built=True, sandbox_info=sb,
                                wall_s=time.monotonic() - t0)
        section["recheck"] = recheck
        inst = None
        if section["class"] == "ok":
            try:
                inst = patches.finalize_untrusted(tmp_prefix, base_inst, key=key,
                                                  patch_tree=tree, build=section)
                section["install_digest"] = inst.install_digest
                with open(untrusted_log_path(key), "wb") as f:
                    f.write(log)
            except patches.UntrustedInstallError as e:
                # the host refuses what the build installed (design 6.3 step 4): DOES_NOT_BUILD
                section["ok"], section["class"] = False, "build_failed"
                section["install_refused"] = str(e)[:300]
        if section["class"] != "ok":
            with open(failed_log_path(key), "wb") as f:
                f.write(log)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
            with open(os.path.join(out_dir, f"{key}.build.out"), "wb") as f:
                f.write(log)
        return {"build": section, "log": log, "install": inst, "reused": False}
    finally:
        for d in (ptree, scratch, tmp_prefix):
            shutil.rmtree(d, ignore_errors=True)
        try:
            os.unlink(spec_path)
        except OSError:
            pass

