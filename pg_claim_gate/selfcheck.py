# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""The kits' in-sandbox preflight items (round 8). Shared by hard-run/afuera.sh (E1) and
hard-run-e2/noche-a.sh (E2):

    python3 -I pg_claim_gate/selfcheck.py OUTDIR [--nice-failed]

runs two real sandbox.run() calls and prints one TSV line per item (STATUS, item, detail):

* sandbox_selfrun: a trivial run (print LIVE_OK) must end ok with its mount ns. On any other
  end the line names the limit that fired (SandboxResult.limit: name, configured, observed,
  phase, elapsed_s) and the first note; OUTDIR/sandbox_selfrun.txt and .json keep it all.
* exec_guard: D-X12 tested as it is enforced, inside the sandbox: memfd_create with flags 0,
  MFD_EXEC and MFD_NOEXEC_SEAL|MFD_ALLOW_SEALING must each fail with ENOSYS, execveat of a
  readable program with EPERM, while a plain execve of a bound-back program still runs; the
  target must show Seccomp 2 and NoNewPrivs 1. Anything else is FAIL; no option accepts it.
* memfd_noexec (INFO): vm.memfd_noexec as the host and the sandbox's PID ns read it. It is
  not a layer and is never written: the kernel lets only the global root write that sysctl
  (a user-namespace root got 'Permission denied' outside the jail, 2026-11-06), and value 2
  would only force MFD_NOEXEC_SEAL, which ld.so still runs. The guard is exec_guard's rule.
* sandbox_notes (INFO): the selfrun's exec and program-directory notes.

Round 7 gated the preflight on writing vm.memfd_noexec=2 (impossible unprivileged, by kernel
design) and printed a fixed 'memfd_create refused' note that nothing measured.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import time

if __package__:
    from . import sandbox
else:  # run as a script: python3 -I pg_claim_gate/selfcheck.py
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from pg_claim_gate import sandbox  # noqa: E402

# memfd_create flags: 0, MFD_EXEC (0x10), MFD_NOEXEC_SEAL|MFD_ALLOW_SEALING (0x8|0x2)
MEMFD_FLAGS = (0x0, 0x10, 0xa)
ENOSYS, EPERM = 38, 1
CONTROL_RC = 7

# The target of the exec_guard run. Nothing is executed from a memfd: creating one at all is
# the failure. execveat and the control run /bin/sh (DEFAULT_BINS: bound back in every run).
PROBE = r'''
import ctypes, os
print("PROBE_START", flush=True)
for flags in (0x0, 0x10, 0xa):
    try:
        fd = os.memfd_create("pcg-probe", flags)
    except OSError as e:
        print(f"MEMFD {flags:#x} ERRNO {e.errno}", flush=True)
    else:
        os.close(fd)
        print(f"MEMFD {flags:#x} CREATED", flush=True)
def child(fn):
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            fn()
            err = 0
        except OSError as e:
            err = e.errno or -1
        os.write(w, str(err).encode())
        os._exit(127)
    os.close(w)
    got = os.read(r, 64).decode()
    os.close(r)
    rc = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    return f"ERRNO {got}" if got else f"RAN rc {rc}"
def at():
    fd = os.open("/bin/sh", os.O_RDONLY)
    libc = ctypes.CDLL(None, use_errno=True)
    argv = (ctypes.c_char_p * 4)(b"sh", b"-c", b"exit 7", None)
    envp = (ctypes.c_char_p * 1)(None)
    libc.syscall(322, fd, b"", argv, envp, 0x1000)
    raise OSError(ctypes.get_errno(), "execveat")
print("EXECVEAT", child(at), flush=True)
print("CONTROL_EXEC", child(lambda: os.execv("/bin/sh", ["sh", "-c", "exit 7"])), flush=True)
with open("/proc/self/status") as f:
    for ln in f:
        if ln.startswith(("Seccomp:", "NoNewPrivs:")):
            print(ln.split(":")[0].upper(), ln.split()[1], flush=True)
try:
    with open("/proc/sys/vm/memfd_noexec") as f:
        v = f.read().strip()
except OSError as e:
    v = f"unreadable({e.errno})"
print("MEMFD_NOEXEC", v, flush=True)
print("PROBE_END", flush=True)
'''

NICE_HINT = "host runs at nice 19 (host_nice FAIL): timing results are not trustworthy " \
            "until reniced"


def one_line(s: str, n: int = 300) -> str:
    return " ".join(s.split())[:n]


# ------------------------------------------------------------------ pure parts (unit-tested)
def parse_probe(output: str) -> dict:
    """The probe's lines as a dict: memfd {flags: 'ERRNO n'|'CREATED'}, execveat, control,
    seccomp, nonewprivs, memfd_noexec, start, end."""
    got: dict = {"memfd": {}, "start": False, "end": False}
    for ln in output.splitlines():
        w = ln.split()
        if not w:
            continue
        if w[0] == "PROBE_START":
            got["start"] = True
        elif w[0] == "PROBE_END":
            got["end"] = True
        elif w[0] == "MEMFD" and len(w) >= 3:
            try:
                got["memfd"][int(w[1], 16)] = " ".join(w[2:])
            except ValueError:
                continue
        elif w[0] in ("EXECVEAT", "CONTROL_EXEC", "SECCOMP", "NONEWPRIVS", "MEMFD_NOEXEC"):
            got[w[0].lower()] = " ".join(w[1:])
    return got


def probe_verdict(output: str) -> tuple[bool, list[str]]:
    """Does the probe output show D-X12 holding? (ok, reasons). Every expected refusal must
    carry its exact errno; a missing line is a failure."""
    p = parse_probe(output)
    bad = []
    if not (p["start"] and p["end"]):
        bad.append("probe did not complete (no PROBE_START/PROBE_END)")
    for fl in MEMFD_FLAGS:
        v = p["memfd"].get(fl)
        if v != f"ERRNO {ENOSYS}":
            bad.append(f"memfd_create({fl:#x}): {v or 'no line'} (want ERRNO {ENOSYS})")
    if p.get("execveat") != f"ERRNO {EPERM}":
        bad.append(f"execveat: {p.get('execveat') or 'no line'} (want ERRNO {EPERM})")
    if p.get("control_exec") != f"RAN rc {CONTROL_RC}":
        bad.append(f"control execve: {p.get('control_exec') or 'no line'} "
                   f"(want RAN rc {CONTROL_RC})")
    if p.get("seccomp") != "2":
        bad.append(f"Seccomp {p.get('seccomp') or '?'} (want 2)")
    if p.get("nonewprivs") != "1":
        bad.append(f"NoNewPrivs {p.get('nonewprivs') or '?'} (want 1)")
    return not bad, bad


def limit_text(limit: dict | None) -> str:
    """'mem_bytes configured=N observed=rss:a,tmpfs:b phase=setup elapsed_s=t' or 'none'."""
    if not limit:
        return "none"
    obs = limit.get("observed") or {}
    o = ",".join(f"{k}:{v}" for k, v in obs.items()) if isinstance(obs, dict) else str(obs)
    return (f"{limit.get('name')} configured={limit.get('configured')} observed={o} "
            f"phase={limit.get('phase')} elapsed_s={limit.get('elapsed_s')}")


def _setup_line(r: sandbox.SandboxResult) -> str:
    """For a refused run: the first output line (the refusal's cause, e.g. unshare's) and the
    sandbox's setup_error line."""
    lines = [ln for ln in r.output.splitlines() if ln.strip()]
    err = [ln for ln in lines if "@@pcg-sandbox setup_error" in ln]
    if not err:
        return ""
    first = lines[0] if lines[0] != err[-1] else ""
    return one_line(" | ".join(x for x in (first, err[-1]) if x), 300)


def detail_lines(r: sandbox.SandboxResult) -> list[str]:
    """The selfrun detail file: STATUS, MOUNTNS, ABI, ELAPSED_S, LIMIT, every NOTE, OUT."""
    out = [f"STATUS {r.status}", f"MOUNTNS {r.mountns}", f"ABI {r.landlock_abi}",
           f"ELAPSED_S {r.wall_s}", f"LIMIT {limit_text(r.limit)}"]
    out += [f"NOTE {n}" for n in r.notes]
    out.append("OUT " + r.output.strip()[-300:].replace("\n", " | "))
    return out


def selfrun_item(r: sandbox.SandboxResult, nice_failed: bool = False) -> tuple[str, str]:
    head = f"STATUS {r.status} MOUNTNS {r.mountns} ABI {r.landlock_abi} ELAPSED_S {r.wall_s}"
    if r.status == "ok" and r.mountns and "LIVE_OK" in r.output:
        return "PASS", head
    det = f"{head} LIMIT {limit_text(r.limit)}"
    if r.notes:
        det += f" NOTE {r.notes[0]}"
    s = _setup_line(r)
    if s:
        det += f" SETUP {s}"
    if nice_failed and r.status in ("timeout", "resource"):
        det += f" ({NICE_HINT})"
    return "FAIL", one_line(det, 600)


def exec_guard_item(r: sandbox.SandboxResult) -> tuple[str, str]:
    if r.status != "ok" or not r.mountns:
        det = (f"STATUS {r.status} MOUNTNS {r.mountns} LIMIT {limit_text(r.limit)}: the probe "
               "did not run in the hardened sandbox")
        s = _setup_line(r)
        return "FAIL", one_line(det + (f" SETUP {s}" if s else ""), 600)
    ok, bad = probe_verdict(r.output)
    if ok:
        return "PASS", ("in the sandbox: memfd_create(0, MFD_EXEC, MFD_NOEXEC_SEAL) ENOSYS; "
                        "execveat EPERM; plain execve runs; Seccomp 2, NoNewPrivs 1")
    return "FAIL", one_line("D-X12 does not hold in the sandbox: " + "; ".join(bad), 600)


def memfd_info(host: str, in_sandbox: str) -> str:
    return (f"host {host}; sandbox pid ns {in_sandbox} (both read only). Not a layer and never "
            "written: only the global root may write vm.memfd_noexec (a user-ns root gets "
            "EACCES); the guard is the seccomp rule exec_guard tests")


# ------------------------------------------------------------------ the real runs
def _run(argv: list[str]) -> sandbox.SandboxResult:
    w = tempfile.mkdtemp(prefix="pcg-preflight-", dir="/dev/shm")
    try:
        return sandbox.run(argv, workdir=w, limits=sandbox.Limits(wall_s=60))
    finally:
        shutil.rmtree(w, ignore_errors=True)


def _write(path: str, text: str) -> None:
    with open(path, "w") as f:
        f.write(text)


def _host_memfd() -> str:
    try:
        with open("/proc/sys/vm/memfd_noexec") as f:
            return f.read().strip()
    except OSError as e:
        return f"unreadable ({os.strerror(e.errno) if e.errno else e})"


def main(argv: list[str]) -> int:
    if not argv or argv[0].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    out, nice_failed = argv[0], "--nice-failed" in argv[1:]
    os.makedirs(out, exist_ok=True)
    utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    rows = []

    r = _run([sys.executable, "-I", "-B", "-c", 'print("LIVE_OK")'])
    st, det = selfrun_item(r, nice_failed)
    _write(os.path.join(out, "sandbox_selfrun.txt"), "\n".join(detail_lines(r)) + "\n")
    _write(os.path.join(out, "sandbox_selfrun.json"), json.dumps(
        {"utc": utc, "item": "sandbox_selfrun", "status": st, "detail": det,
         "result": r.to_dict()}, indent=1, sort_keys=True) + "\n")
    rows.append((st, "sandbox_selfrun", det))

    g = _run([sys.executable, "-I", "-B", "-c", PROBE])
    gst, gdet = exec_guard_item(g)
    _write(os.path.join(out, "exec_guard.txt"), "\n".join(detail_lines(g)) + "\n")
    _write(os.path.join(out, "exec_guard.json"), json.dumps(
        {"utc": utc, "item": "exec_guard", "status": gst, "detail": gdet,
         "probe": {k: (v if k != "memfd" else {hex(f): x for f, x in v.items()})
                   for k, v in parse_probe(g.output).items()},
         "result": g.to_dict()}, indent=1, sort_keys=True) + "\n")
    rows.append((gst, "exec_guard", gdet))

    inside = parse_probe(g.output).get("memfd_noexec") or "not read (probe did not run)"
    rows.append(("INFO", "memfd_noexec", memfd_info(_host_memfd(), inside)))
    if st == "PASS":
        rows.append(("INFO", "sandbox_notes", one_line(" ".join(
            f"NOTE {n}" for n in r.notes if n.startswith(("exec:", "program dirs"))))))
    for row in rows:
        print("\t".join(row))
    return 0 if st == gst == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
