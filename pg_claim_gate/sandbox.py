# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Sandbox for hostile report content.

Everything a report brings (SQL, specs) is hostile by definition. A sandboxed run gets, in
the kernel (never by a string filter):

* its own user, mount, network, PID, IPC and UTS namespaces. The network namespace is empty
  (only a down loopback); the PID namespace is killed as a whole when the run ends;
* a private view of the host file system (mount layer, built by PID 1 of the namespaces
  before anything of the report runs):
  - /proc is a fresh procfs for the PID namespace: host processes and their command lines
    are not visible;
  - /run, /tmp, /var/tmp and /dev/shm are empty (no podman, D-Bus or other session sockets,
    no other run's cluster), and so is the parent directory of the work directory;
  - the work directory is a tmpfs with a kernel size cap (``Limits.disk_bytes``: ENOSPC in
    the kernel, the host watchdog stays as a backstop) mounted noexec,nosuid,nodev, so a file
    the run writes can never be mapped executable (no lo_export + LOAD of a planted .so);
  - the host work directory is never visible inside: PID 1 copies its regular files in before
    the run and streams the resulting tree back through a pipe afterwards; the host rebuilds
    it (directories and regular files only, never a link);
  - /usr/bin, /usr/sbin, /usr/libexec, /bin, /sbin (and /usr/local/{bin,sbin}) are empty
    read-only tmpfs; only the programs the run needs are bound back, as few as it allows
    (D4-LDSO), each for a reason: the Python interpreter (sys.executable: PID 1 and the target
    script's interpreter), /bin/sh (DEFAULT_BINS: initdb's popen() and system()) and, for a
    sanitizer run only, llvm-symbolizer and addr2line (run.SAN_BINS: the ASan/UBSan runtime
    starts one for stack frames); links on the way are recreated (executables among the
    libraries remain, see below);
  - vm.memfd_noexec is read and recorded, never written: the kernel lets only the global root
    write it (sysctl permission checks the global root uid, never a user-namespace root), so it
    is not a layer here; seccomp's memfd_create rule below is the guard (round 8).
  If any step of the mount layer cannot be done (for example under a Landlock domain that
  forbids mount operations), the run is refused with status ``setup_error``: it never runs
  with less isolation than described here;
* Landlock, stacked on top (ABI >= 9 or the run is refused): read-only access only to the
  listed paths, writes only beneath the work directory; execute only beneath the program and
  library trees (never the work directory of a noexec profile, /etc, /proc, /sys or /dev);
  pathname UNIX sockets only beneath ``sock/`` of the work directory; no TCP bind/connect and
  no UDP bind/send (ABI >= 10); no signals and no abstract UNIX sockets towards anything
  outside the domain;
* seccomp: socket()/socketpair() only for AF_UNIX, AF_INET, AF_INET6, AF_NETLINK (no AF_VSOCK:
  it reaches the host's vsock transports from any namespace), and for AF_INET/AF_INET6 only
  TCP streams and UDP datagrams (no MPTCP, ping, SCTP or raw socket: Landlock's network rules
  see TCP only), NETLINK_ROUTE only; no io_uring; no memfd_create (a memfd is a file on no
  file system: executable, it is a program Landlock never sees; sealed MFD_NOEXEC_SEAL, ld.so
  still maps and runs it); no execveat; no kernel key store (keyctl, add_key, request_key:
  a run inherits its starter's session keyring); scheduling, priority and rlimit calls only
  on the caller itself, and no F_SETOWN (no acting on another process by pid or by uid);
* resource limits: CPU seconds, address space, processes, file size, open files, plus a
  wall-clock timeout, a cap on captured output (truncated and annotated) and a host-memory
  watchdog: summed RSS of the run's processes PLUS the bytes its tmpfs holds (tmpfs pages are
  host RAM charged to the user, invisible in any RSS) against ``Limits.mem_bytes``;
* the target runs unprivileged (in a nested user namespace with no mapping, uid 65534 as
  seen from inside, no capabilities, no_new_privs) from an installation it can only read.

Native code is assumed to run (a superuser LANGUAGE C function over an installed library,
LANGUAGE internal with mismatched types: neither needs a file the run wrote). What holds
against it is the list above, all in the kernel: no host socket (pathname, abstract, vsock),
no network, no host file outside the read-only allowlist, nothing written outside the work
directory, no host process visible or signalled, capped disk, memory, processes and time,
and every process dies with the PID namespace. What does NOT hold: that no program can run.
Native code runs any code it likes inside its own process (anonymous executable mappings need
no file), and it can start, through the ELF loader (ld.so <file>), any ELF executable that is
readable inside: the installation's own bin directory, the ``bins`` bound back, and the
executables that live among the libraries the run must read (/usr/lib, /usr/lib64: about 290
on the calibration host, /usr/lib/systemd/* among them). Emptying the program directories
removes the ordinary programs, not that residue. Every such program runs inside the same
containment: namespaces, Landlock, seccomp, no_new_privs and rlimits are inherited across
execve. This is an accepted residue (D4-LDSO, contract.md 2.1 P4 and section 5), not a defect
beyond that; the server and psql may execve only postgres, psql and ld.so (plus the two
symbolizers in a sanitizer run; runner_inner.exec_allowlist). Results of superuser runs are
evidence class ``symptom`` for that reason (oracles.py).

Two backends:

``local``   unshare -U -m -n -p + mount layer + Landlock + rlimits. Needs no root, no
            daemon, no image. This is what runs on the calibration machine.
``podman``  podman rootless --network=none --read-only, the work directory on a sized
            noexec tmpfs, the same inner PID 1 (copy-in, Landlock, export). For the public
            demo image; selected with PCG_SANDBOX=podman. NOT RUN on the calibration machine.

What proves the sandbox is the negative-control suite (tests/test_sandbox.py), not the
name of the tool: each control must FAIL inside, and the suite fails if any succeeds.
"""
from __future__ import annotations

import ctypes
import fcntl
import json
import os
import resource
import select
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field, asdict

# ---------------------------------------------------------------- Landlock ABI
_SYS_CREATE, _SYS_ADD_RULE, _SYS_RESTRICT = 444, 445, 446
_RULE_PATH_BENEATH = 1
_FS = {
    "execute": 1 << 0, "write_file": 1 << 1, "read_file": 1 << 2, "read_dir": 1 << 3,
    "remove_dir": 1 << 4, "remove_file": 1 << 5, "make_char": 1 << 6, "make_dir": 1 << 7,
    "make_reg": 1 << 8, "make_sock": 1 << 9, "make_fifo": 1 << 10, "make_block": 1 << 11,
    "make_sym": 1 << 12, "refer": 1 << 13, "truncate": 1 << 14, "ioctl_dev": 1 << 15,
    "resolve_unix": 1 << 16,       # ABI 9 (linux/landlock.h: LANDLOCK_ACCESS_FS_RESOLVE_UNIX)
}
_NET_BIND_TCP, _NET_CONNECT_TCP = 1 << 0, 1 << 1
_NET_BIND_UDP, _NET_CONNECT_SEND_UDP = 1 << 2, 1 << 3   # ABI 10
_SCOPE_ABSTRACT_UNIX, _SCOPE_SIGNAL = 1 << 0, 1 << 1
_FS_RO = _FS["execute"] | _FS["read_file"] | _FS["read_dir"]
_FS_READ = _FS["read_file"] | _FS["read_dir"]
_FILE_ONLY = (_FS["execute"] | _FS["write_file"] | _FS["read_file"] | _FS["truncate"]
              | _FS["ioctl_dev"])


def _fs_handled(abi: int) -> int:
    bits = (1 << 13) - 1                      # ABI 1
    if abi >= 2:
        bits |= _FS["refer"]
    if abi >= 3:
        bits |= _FS["truncate"]
    if abi >= 5:
        bits |= _FS["ioctl_dev"]
    if abi >= 9:
        bits |= _FS["resolve_unix"]
    return bits


def _net_handled(abi: int) -> int:
    bits = _NET_BIND_TCP | _NET_CONNECT_TCP   # ABI 4
    if abi >= 10:
        bits |= _NET_BIND_UDP | _NET_CONNECT_SEND_UDP
    return bits


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64),
                ("handled_access_net", ctypes.c_uint64),
                ("scoped", ctypes.c_uint64)]


def _path_beneath(access: int, fd: int) -> ctypes.Array:
    # struct landlock_path_beneath_attr is __attribute__((packed)): u64 + s32 = 12 bytes
    return ctypes.create_string_buffer(struct.pack("<Qi", access, fd), 12)


def require_no_new_privs(libc=None) -> None:
    """Set no_new_privs on THIS process and check that it is set; raise if not (round 9).

    landlock_restrict_self and a seccomp filter both need it (or CAP_SYS_ADMIN in the user
    namespace). The layers set it themselves instead of trusting each caller to have done so:
    round 9 found the order was a hidden contract that only the sandbox's PID 1 kept, and every
    test harness that forked a child without it got EPERM outside the agent jail (where
    no_new_privs was not inherited). Idempotent; it can only tighten, never loosen."""
    libc = libc or ctypes.CDLL(None, use_errno=True)
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS)")
    if libc.prctl(_PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1:
        raise OSError("no_new_privs is not set after PR_SET_NO_NEW_PRIVS: refusing to sandbox")


def landlock_abi() -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    r = libc.syscall(_SYS_CREATE, None, ctypes.c_size_t(0), ctypes.c_uint32(1))
    return int(r) if r > 0 else 0


def apply_landlock(ro: list[str], rw: list[str], unix: list[str] = (), *,
                   rw_exec: bool = False, noexec_ro: list[str] | None = None) -> int:
    """Restrict THIS process (and its future children) to ro/rw paths. Returns the ABI.

    ``unix``: directories beneath which pathname UNIX sockets may be looked up (connect);
    with ABI >= 9 every other pathname socket is refused in the kernel (EACCES). rw paths do
    not grant socket lookup. With ABI >= 10, UDP bind and send are refused as well.
    ``rw_exec``: whether files beneath rw paths may be executed (only the BUILD profile; a
    planted program in the work directory is refused with EACCES otherwise, a second layer
    to the noexec mount). ``noexec_ro`` (default ``NOEXEC_RO``): read-only paths that hold no
    program, granted read without execute.

    Raises if Landlock is unavailable: a sandbox that silently degrades is worse than
    none (it would let a claim read the host and still call the run sandboxed).

    Sets no_new_privs first (require_no_new_privs): the caller need not have done it."""
    libc = ctypes.CDLL(None, use_errno=True)
    abi = landlock_abi()
    if abi < 9:
        # Below 9 there is no RESOLVE_UNIX: every host socket outside the hidden dirs
        # (~/.cache/ibus/dbus-*, a sibling run outside /dev/shm) would stay connectable.
        raise OSError(f"Landlock ABI {abi} < 9: no pathname UNIX socket restriction, "
                      "refusing to sandbox")
    handled = _fs_handled(abi)
    attr = _RulesetAttr(handled, _net_handled(abi),
                        (_SCOPE_ABSTRACT_UNIX | _SCOPE_SIGNAL) if abi >= 6 else 0)
    size = ctypes.sizeof(_RulesetAttr) if abi >= 6 else 16
    fd = libc.syscall(_SYS_CREATE, ctypes.byref(attr), ctypes.c_size_t(size), ctypes.c_uint32(0))
    if fd < 0:
        raise OSError(ctypes.get_errno(), "landlock_create_ruleset")

    def add(path: str, access: int, *, dir_only: bool = False) -> None:
        try:
            pfd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        except FileNotFoundError:
            if dir_only:
                raise
            return
        try:
            if not os.path.isdir(path):
                if dir_only:
                    raise OSError(f"landlock: {path} is not a directory")
                access &= _FILE_ONLY
            rule = _path_beneath(access & handled, pfd)
            if access & handled and \
                    libc.syscall(_SYS_ADD_RULE, fd, _RULE_PATH_BENEATH, rule, 0) != 0:
                raise OSError(ctypes.get_errno(), f"landlock_add_rule {path}")
        finally:
            os.close(pfd)

    noexec_ro = NOEXEC_RO if noexec_ro is None else noexec_ro
    try:
        for p in ro:
            add(p, _FS_READ if any(_under(p, q) for q in noexec_ro) else _FS_RO)
        for p in rw:
            add(p, handled & ~_FS["resolve_unix"] & ~(0 if rw_exec else _FS["execute"]))
        if abi >= 9:
            for p in unix:
                add(p, _FS["resolve_unix"], dir_only=True)
        require_no_new_privs(libc)
        if libc.syscall(_SYS_RESTRICT, fd, 0) != 0:
            raise OSError(ctypes.get_errno(), "landlock_restrict_self")
    finally:
        os.close(fd)
    return abi


# ---------------------------------------------------------------- seccomp (socket families)
# Landlock and the empty network namespace do not cover every address family: AF_VSOCK, for
# one, reaches the host's vsock transports from any namespace (round 2: ECONNRESET, not EACCES,
# under every layer). A small seccomp filter allows socket()/socketpair() only for the
# families the run needs and refuses io_uring (its IORING_OP_SOCKET would skip the filter).
_AUDIT_ARCH_X86_64 = 0xC000003E
_X32_BIT = 0x40000000
_NR = {"socket": 41, "socketpair": 53, "io_uring_setup": 425, "io_uring_enter": 426,
       "io_uring_register": 427, "memfd_create": 319, "execveat": 322,
       "add_key": 248, "request_key": 249, "keyctl": 250,
       "getpriority": 140, "setpriority": 141, "ioprio_set": 251, "ioprio_get": 252,
       "sched_setparam": 142, "sched_getparam": 143, "sched_setscheduler": 144,
       "sched_getscheduler": 145, "sched_rr_get_interval": 148, "sched_setaffinity": 203,
       "sched_getaffinity": 204, "sched_setattr": 314, "sched_getattr": 315, "prlimit64": 302,
       "fcntl": 72}
# memfd_create is refused outright (ENOSYS: nothing the run needs creates one; PostgreSQL
# does not call it). An executable memfd is a program on no file system, which Landlock (it
# lets internal mounts through) never sees; and a sealed MFD_NOEXEC_SEAL memfd, which execve
# refuses, can still be mapped PROT_EXEC and run by ld.so (ld.so /proc/self/fd/N: round-3
# attack, hard/r3/attack-native). vm.memfd_noexec=2 only forces that same seal, so it is not
# enough. execveat is refused outright too (EPERM): glibc's fexecve() then falls back to
# execve(/proc/self/fd/N), which Landlock checks as a path.
ALLOWED_FAMILIES = {"AF_UNIX": 1, "AF_INET": 2, "AF_INET6": 10, "AF_NETLINK": 16}
# AF_INET/AF_INET6: only SOCK_STREAM with protocol 0/IPPROTO_TCP and SOCK_DGRAM with 0/
# IPPROTO_UDP. Landlock's TCP rules look at TCP sockets only: an IPPROTO_MPTCP (262) stream
# connected to a host loopback listener under Landlock alone (round-3 attack, lens-native),
# and ping, SCTP, UDP-Lite or raw sockets are not covered by any Landlock rule. AF_NETLINK:
# only NETLINK_ROUTE (what getaddrinfo uses).
INET_PROTOCOLS = {1: (0, 6), 2: (0, 17)}       # SOCK_STREAM: TCP; SOCK_DGRAM: UDP
NETLINK_PROTOCOLS = (0,)
# The kernel key store is refused outright (ENOSYS): a run inherits the session keyring of
# whoever started it (and every process of the uid reaches the user keyring), and no layer
# above covers keyctl. Round-3 attack: a child under Landlock + seccomp read a key the
# harness had added to its session keyring. PostgreSQL never calls these.
KEY_SYSCALLS = ("add_key", "request_key", "keyctl")
# Acting on another process by pid or by uid: Landlock's signal scope does not cover
# setpriority, sched_setaffinity and their kin, nor F_SETOWN (SIGIO to a chosen pid), and
# PRIO_USER / IOPRIO_WHO_USER reach every process of the uid. The PID namespace hides host
# pids, but these calls are allowed only on the caller itself (pid 0 / PRIO_PROCESS 0),
# so the layers hold without it too. F_SETOWN / F_SETOWN_EX are refused (EPERM).
PID0_SYSCALLS = ("sched_setparam", "sched_getparam", "sched_setscheduler",
                 "sched_getscheduler", "sched_rr_get_interval", "sched_setaffinity",
                 "sched_getaffinity", "sched_setattr", "sched_getattr", "prlimit64")
PRIO_SYSCALLS = {"getpriority": 0, "setpriority": 0,       # PRIO_PROCESS
                 "ioprio_set": 1, "ioprio_get": 1}          # IOPRIO_WHO_PROCESS
F_SETOWN, F_SETOWN_EX = 8, 15
_RET_ALLOW, _RET_KILL_PROCESS = 0x7FFF0000, 0x80000000
_RET_ERRNO = 0x00050000
_EAFNOSUPPORT, _ENOSYS, _EACCES, _EPERM = 97, 38, 13, 1
_EPROTONOSUPPORT, _ESOCKTNOSUPPORT = 93, 94
_PR_SET_SECCOMP, _SECCOMP_MODE_FILTER = 22, 2


def seccomp_program() -> list[tuple[int, int, int, int]]:
    """The BPF program as (code, jt, jf, k). x86_64 only; anything else is killed."""
    LD, JEQ, JGE, RET, AND = 0x20, 0x15, 0x35, 0x06, 0x54
    ARG = [16 + 8 * i for i in range(6)]                        # args[i], low 32 bits
    prog: list = []
    labels: dict = {}
    fix: list = []

    def jmp(code, k, t=None, f=None):
        fix.append((len(prog), t, f))
        prog.append([code, 0, 0, k])

    def ret(label, value):
        labels[label] = len(prog)
        prog.append([RET, 0, 0, value])
    prog.append([LD, 0, 0, 4])                                  # seccomp_data.arch
    jmp(JEQ, _AUDIT_ARCH_X86_64, t="nr")
    prog.append([RET, 0, 0, _RET_KILL_PROCESS])
    labels["nr"] = len(prog)
    prog.append([LD, 0, 0, 0])                                  # seccomp_data.nr
    jmp(JGE, _X32_BIT, t="enosys")
    jmp(JEQ, _NR["socket"], t="family")
    jmp(JEQ, _NR["socketpair"], t="family")
    for k in ("io_uring_setup", "io_uring_enter", "io_uring_register", "memfd_create",
              *KEY_SYSCALLS):
        jmp(JEQ, _NR[k], t="enosys")
    jmp(JEQ, _NR["execveat"], t="eperm")
    for k in PID0_SYSCALLS:
        jmp(JEQ, _NR[k], t="pid0")
    for k, which in PRIO_SYSCALLS.items():
        jmp(JEQ, _NR[k], t=f"which{which}")
    jmp(JEQ, _NR["fcntl"], t="fcntl")
    jmp(JEQ, 0, t="allow", f="allow")
    labels["family"] = len(prog)
    prog.append([LD, 0, 0, ARG[0]])
    jmp(JEQ, ALLOWED_FAMILIES["AF_UNIX"], t="allow")
    jmp(JEQ, ALLOWED_FAMILIES["AF_INET"], t="inet")
    jmp(JEQ, ALLOWED_FAMILIES["AF_INET6"], t="inet")
    jmp(JEQ, ALLOWED_FAMILIES["AF_NETLINK"], t="netlink", f="eafnosupport")
    labels["netlink"] = len(prog)
    prog.append([LD, 0, 0, ARG[2]])
    for proto in NETLINK_PROTOCOLS:
        jmp(JEQ, proto, t="allow")
    jmp(JEQ, 0, t="eprotonosupport", f="eprotonosupport")
    labels["inet"] = len(prog)
    prog.append([LD, 0, 0, ARG[1]])
    prog.append([AND, 0, 0, 0xF])                               # SOCK_TYPE_MASK
    for typ in INET_PROTOCOLS:
        jmp(JEQ, typ, t=f"type{typ}")
    jmp(JEQ, 0, t="esocktnosupport", f="esocktnosupport")
    for typ, protos in INET_PROTOCOLS.items():
        labels[f"type{typ}"] = len(prog)
        prog.append([LD, 0, 0, ARG[2]])
        for proto in protos:
            jmp(JEQ, proto, t="allow")
        jmp(JEQ, 0, t="eprotonosupport", f="eprotonosupport")
    labels["pid0"] = len(prog)
    prog.append([LD, 0, 0, ARG[0]])
    jmp(JEQ, 0, t="allow", f="eperm")
    for which in sorted(set(PRIO_SYSCALLS.values())):
        labels[f"which{which}"] = len(prog)
        prog.append([LD, 0, 0, ARG[0]])
        jmp(JEQ, which, f="eperm")
        prog.append([LD, 0, 0, ARG[1]])
        jmp(JEQ, 0, t="allow", f="eperm")
    labels["fcntl"] = len(prog)
    prog.append([LD, 0, 0, ARG[1]])
    jmp(JEQ, F_SETOWN, t="eperm")
    jmp(JEQ, F_SETOWN_EX, t="eperm", f="allow")
    ret("allow", _RET_ALLOW)                                    # returns last: BPF jumps
    ret("eperm", _RET_ERRNO | _EPERM)                           # only go forward
    ret("enosys", _RET_ERRNO | _ENOSYS)
    ret("eafnosupport", _RET_ERRNO | _EAFNOSUPPORT)
    ret("eprotonosupport", _RET_ERRNO | _EPROTONOSUPPORT)
    ret("esocktnosupport", _RET_ERRNO | _ESOCKTNOSUPPORT)
    for i, t, f in fix:
        prog[i][1] = labels[t] - i - 1 if t else 0
        prog[i][2] = labels[f] - i - 1 if f else 0
        if not (0 <= prog[i][1] < 256 and 0 <= prog[i][2] < 256):
            raise ValueError("seccomp program: jump out of range")
    return [tuple(x) for x in prog]


def apply_seccomp() -> None:
    """Install the socket-family filter on THIS process (inherited by every child and kept
    across execve). Needs no_new_privs. Raises where it cannot be installed: no silent
    degradation."""
    if os.uname().machine != "x86_64":
        raise OSError(f"seccomp filter is written for x86_64, not {os.uname().machine}")
    prog = seccomp_program()
    raw = b"".join(struct.pack("<HBBI", *ins) for ins in prog)
    filt = ctypes.create_string_buffer(raw, len(raw))

    class _Fprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
    fprog = _Fprog(len(prog), ctypes.cast(filt, ctypes.c_void_p))
    libc = ctypes.CDLL(None, use_errno=True)
    require_no_new_privs(libc)
    if libc.prctl(_PR_SET_SECCOMP, _SECCOMP_MODE_FILTER, ctypes.byref(fprog), 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_SECCOMP)")


def apply_kernel_layers(ro: list[str], rw: list[str], unix: list[str] = (), *,
                        rw_exec: bool = False) -> int:
    """The in-process layers of a sandboxed target: Landlock, then the seccomp filter.
    Returns the Landlock ABI."""
    abi = apply_landlock(ro, rw, unix, rw_exec=rw_exec)
    apply_seccomp()
    return abi


# ---------------------------------------------------------------- limits and profiles
DEFAULT_RO = ["/usr", "/etc", "/lib", "/lib64", "/bin", "/sbin", "/proc", "/sys/devices/system/cpu",
              "/dev/urandom", "/dev/random", "/dev/zero"]
DEFAULT_RW_DEV = ["/dev/null"]
# read-only paths that hold no program: read, never execute (Landlock)
NOEXEC_RO = ["/etc", "/proc", "/sys", "/dev"]
# Program directories the mount layer replaces with an empty read-only tmpfs; the run's
# ``bins`` are bound back on top (D-X12: the ELF loader then has no other host program to
# start). A listed directory that is a symlink (/bin -> usr/bin) is covered by its target.
BIN_DIRS = ["/usr/bin", "/usr/sbin", "/usr/libexec", "/usr/local/bin", "/usr/local/sbin",
            "/bin", "/sbin"]
# Programs every run gets back: the shell (initdb's popen and system() need /bin/sh).
DEFAULT_BINS = ["/bin/sh"]
# Host directories the mount layer replaces with an empty directory: they hold the session's
# sockets (podman, D-Bus, the user's daemons) and other runs' work directories.
HIDE_DIRS = ["/run", "/tmp", "/var/tmp", "/dev/shm"]
STOP_GRACE_S = 10.0      # SIGTERM to PID 1 -> SIGKILL of the whole namespace
# Time PID 1 gets to stream the work directory back after the run. Round r17k: a backstop only.
# Before r17k the host slept 20 ms whenever no pipe had data, so the export crossed the 64 KiB
# pipe at one pipe-full per wake-up (2-9 MB/s measured, hard/r17k/logs/export-stall-before.log)
# and a run's whole work dir (its PostgreSQL data directory too, ~70 MB) took 30-60 s; the K1
# negative's "runner wrote no result" runs were this grace firing (hard/r17k/cause.md).
EXPORT_GRACE_S = 60.0
# Round r17k: the export pipe is widened to this (F_SETPIPE_SZ, best effort). A new pipe holds
# 64 KiB, but only 8 KiB once its user holds more than fs.pipe-user-pages-soft pages of pipe
# buffers in all (16384 pages: about 1024 pipes), and then the kernel also refuses to widen it
# (EPERM): so it was in the agent jail on 2026-11-17 (hard/r17k/logs/pipe-quota.log). The poll()
# wait below is what makes the export fast; a wider pipe only saves wake-ups.
EXPORT_PIPE_BYTES = 1 << 20
# Round r17k: the host's longest wait when no pipe has data. It is a poll() timeout now, so data
# on any pipe wakes the host at once; the loop's other checks keep their former 20 ms cadence.
POLL_S = 0.02
_STATUS_CAP = 1 << 16
# Round 12 (D12-CAPFACT a): PID 1 samples the work tmpfs this often while the target runs (the
# host watchdog ticks once a second); its high-water mark and lowest free space go to the
# host in the exit record. No unprivileged kernel signal of ENOSPC exists for tmpfs (no
# per-mount error counter; fanotify FAN_FS_ERROR needs CAP_SYS_ADMIN and is ext4-only;
# statfs/statvfs give only the current state), so sampling is the only fact: a write that
# fails and frees its space between two samples is still missed (then only an allowlisted
# server record can say so, run.cap_site).
PID1_TICK_S = 0.05
# the work tmpfs's inode cap (nr_inodes=); ENOSPC when it runs out, like the size cap
WORK_NR_INODES = 1 << 17
_HDR_CAP = 1 << 13


# Host memory (round 3). The work directory's tmpfs is host RAM charged to the user (and
# swappable), not disk, and no RSS shows it. Measured on the calibration host (31 GiB RAM,
# 4.4 GiB available and 21 GiB swap free at the time, two run slots), hybrid runs on
# PostgreSQL 19beta2: a 3-step claim peaked at 126 MiB summed RSS / 47 MiB work dir; a 2M-row
# insert plus two indexes at 381 MiB / 750 MiB (hard/r3/sandbox/meas_mem.log). Defaults:
# disk 1 GiB (the bulk claim with 25% margin), RSS 2 GiB, and mem_bytes 2 GiB for RSS plus
# tmpfs bytes together: two slots charge the host at most 4 GiB, inside what was available
# without touching swap. Round 2 had disk 2 GiB + RSS 6 GiB = 8 GiB per run, 16 GiB for two.
@dataclass
class Limits:
    wall_s: float = 120.0          # whole run, wall clock
    cpu_s: int = 300               # RLIMIT_CPU per process
    as_bytes: int | None = 8 << 30 # RLIMIT_AS per process; None for ASan builds (the shadow
                                   # reservation dies under any RLIMIT_AS), rss_bytes still applies
    rss_bytes: int = 2 << 30       # watchdog: summed RSS of every process in the sandbox
    nproc: int = 128               # RLIMIT_NPROC (counted per user namespace)
    fsize: int = 1 << 30           # RLIMIT_FSIZE: largest single file
    nofile: int = 1024
    out_bytes: int = 4 << 20       # captured stdout+stderr cap
    disk_bytes: int = 1 << 30      # size= of the work directory's tmpfs (kernel cap)
    mem_bytes: int = 2 << 30       # watchdog: summed RSS + bytes held by the run's tmpfs
    # E2 WP4: bytes the run may ADD under its extra rw paths on host disk (BUILD: the ptree and
    # the tmp prefix live on btrfs, not on the capped tmpfs); None = not watched (RUN has none)
    rw_disk_bytes: int | None = None


@dataclass(frozen=True)
class Profile:
    """A named set of limits plus the mount policy of the writable area.

    RUN: reproducers (default). The work directory is noexec.
    BUILD: compiling patched trees (L3, design-e2 6.3). configure and make run programs they
    just built in the tree, so the writable area cannot be noexec there (Landlock rw_exec;
    the ptree is a host-disk path, not remounted). The mount layer still empties the host
    program directories; BUILD binds back its toolchain: ``bins`` (programs, by name or
    path) and ``bin_trees`` (whole directories beneath a program directory, read-only:
    /usr/libexec/gcc holds cc1, collect2, lto-wrapper and the LTO plugin). Nothing under the
    home directory is a program of the build (the lane trees' CC is a ccache wrapper there:
    buildbox overrides CC on the make command line). The ptree and the tmp prefix live on
    host disk (btrfs reflink), not on the capped tmpfs: Limits.rw_disk_bytes caps what the
    build adds there (host watchdog, every RW_DOG_S)."""
    name: str
    limits: Limits
    noexec_work: bool = True
    bins: tuple = ()
    bin_trees: tuple = ()


# What `make`, `make install` and an incremental PostgreSQL build run (GNU make recipes,
# configure's config.status --recheck, the Perl/flex/bison generators, gcc's driver and
# binutils). A name missing on a host is dropped by resolve_bins; tests list the misses.
BUILD_BINS = ("sh", "bash", "make", "gmake", "cc", "gcc", "cpp", "as", "ld", "ld.bfd", "ar",
              "ranlib", "nm", "strip", "objcopy", "perl", "flex", "bison", "m4", "sed", "awk",
              "gawk", "grep", "egrep", "fgrep", "mkdir", "rm", "cp", "mv", "ln", "cat", "chmod",
              "touch", "sort", "tr", "expr", "dirname", "basename", "cmp", "diff", "test", "[",
              "echo", "printf", "true", "false", "uname", "date", "install", "find", "xargs",
              "head", "tail", "wc", "tee", "env", "readlink", "realpath", "mktemp", "sleep",
              "ls", "pwd", "id", "rmdir", "cut", "uniq", "msgfmt", "pkg-config", "pkgconf")
BUILD_BIN_TREES = ("/usr/libexec/gcc",)
RW_DOG_S = 5.0

Profile.RUN = Profile("run", Limits())
# BUILD's 10 GiB tmpfs is host RAM too (mem_bytes counts it); no E1/F1 path uses BUILD.
# rw_disk_bytes 8 GiB: a full PostgreSQL build plus contrib and install adds about 1.5 GiB to
# a fresh tree (model, NOT VERIFIED), an incremental one far less.
Profile.BUILD = Profile("build", Limits(wall_s=1800.0, nproc=512, disk_bytes=10 << 30,
                                        fsize=2 << 30, as_bytes=None, rss_bytes=6 << 30,
                                        mem_bytes=16 << 30, rw_disk_bytes=8 << 30),
                        noexec_work=False, bins=BUILD_BINS, bin_trees=BUILD_BIN_TREES)


@dataclass
class SandboxResult:
    returncode: int | None
    status: str                    # ok | timeout | resource | setup_error
    output: str
    truncated: bool
    wall_s: float
    backend: str
    landlock_abi: int = 0
    notes: list[str] = field(default_factory=list)
    mountns: bool = False
    # the limit that stopped the run, when one did (round 8): name (a Limits field, or
    # disk_blind), configured value, observed values, elapsed_s and phase (setup|run|export)
    limit: dict | None = None
    # round 12: the work tmpfs high-water marks (bytes used) seen by PID 1 (every PID1_TICK_S
    # and at the end) and by the host watchdog (every tick), PID 1's lowest free space and
    # sample count; None when nothing was measured
    disk_hwm: dict | None = None
    # round r17k: seconds from PID 1's exit record to the end of its export stream (EOF, or the
    # end of the run when the stream was cut); None when no exit record arrived
    export_s: float | None = None

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------- host-side watchdogs
def _descendants_rss(root: int) -> int:
    """Summed RSS (bytes) of root and all its descendants, read from the host's /proc."""
    children: dict[int, list[int]] = {}
    rss: dict[int, int] = {}
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/stat") as f:
                fields = f.read().rsplit(")", 1)[1].split()
            pid, ppid = int(d), int(fields[1])
            children.setdefault(ppid, []).append(pid)
            rss[pid] = int(fields[21]) * os.sysconf("SC_PAGE_SIZE")
        except (OSError, IndexError, ValueError):
            continue
    total, stack = 0, [root]
    while stack:
        pid = stack.pop()
        total += rss.get(pid, 0)
        stack.extend(children.get(pid, ()))
    return total


def _children(ppid: int) -> list[int]:
    out = []
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                with open(f"/proc/{d}/stat") as f:
                    if int(f.read().rsplit(")", 1)[1].split()[1]) == ppid:
                        out.append(int(d))
            except (OSError, IndexError, ValueError):
                continue
    return out


def _du(path: str) -> int | None:
    """Bytes under path, or None when some directory cannot be read: what the watchdog
    cannot see is a breach (a run that makes a directory unreadable hides its size)."""
    total, blind = 0, []
    for root, _dirs, files in os.walk(path, onerror=blind.append):
        for f in files:
            try:
                st = os.lstat(os.path.join(root, f))
            except FileNotFoundError:
                continue
            except OSError:
                return None
            total += max(st.st_size, st.st_blocks * 512)
    if any(not isinstance(e, FileNotFoundError) for e in blind):
        return None
    return total


def _tmpfs_used(path: str) -> int:
    """Bytes the file system at path holds (statvfs: unlinked-but-open files included, which
    no walk of the tree sees). 0 when it cannot be reached yet."""
    try:
        st = os.statvfs(path)
    except OSError:
        return 0
    return max(st.f_blocks - st.f_bfree, 0) * st.f_frsize


def host_limit(rss: int, tmpfs: int, limits: Limits) -> dict | None:
    """Watchdog decision on host memory: the limit that fired (name, configured, observed,
    note), else None."""
    seen = {"rss": rss, "tmpfs": tmpfs}
    if rss > limits.rss_bytes:
        return {"name": "rss_bytes", "configured": limits.rss_bytes, "observed": seen,
                "note": f"resident memory exceeded {limits.rss_bytes} bytes; run stopped"}
    if rss + tmpfs > limits.mem_bytes:
        return {"name": "mem_bytes", "configured": limits.mem_bytes, "observed": seen,
                "note": (f"host memory (resident {rss} + work dir tmpfs {tmpfs} bytes) exceeded "
                         f"{limits.mem_bytes} bytes; run stopped")}
    return None


def host_charge(rss: int, tmpfs: int, limits: Limits) -> str | None:
    """Watchdog decision on host memory: a note when the run must stop, else None."""
    lim = host_limit(rss, tmpfs, limits)
    return lim["note"] if lim else None


def work_tmpfs_view(path: str, host_dev: int | None, setup_ok: bool,
                    cap: int) -> tuple[int | None, str | None]:
    """What the host watchdog may measure at path (/proc/PID1/root + work dir), round 8.

    (bytes, None): path is the run's capped tmpfs; bytes is what it holds.
    (None, None): nothing to measure this tick: path cannot be reached, or PID 1 has not
      reported setup ok and path is still the host file system (the capped tmpfs is not bound
      yet; nothing of the run has started). Round 7 measured the host file system here: a host
      /dev/shm holding 5 GB stopped a trivial run with a false mem_bytes 'resource'.
    (None, error): after setup ok, path is the host file system or a file system larger than
      the cap: the watchdog cannot see the capped tmpfs. The caller refuses the run
      (setup_error), it never keeps running unwatched.
    host_dev None (no host device recorded): measured as before."""
    try:
        st = os.stat(path)
        vfs = os.statvfs(path)
    except OSError:
        return None, None
    size = vfs.f_blocks * vfs.f_frsize
    wrong = None
    if host_dev is not None and st.st_dev == host_dev:
        wrong = "is still the host file system"
    elif host_dev is not None and size > cap + (1 << 20):
        wrong = f"is a file system of {size} bytes, larger than the cap {cap}"
    if wrong:
        if not setup_ok:
            return None, None
        return None, (f"watchdog cannot see the capped work tmpfs: {path} {wrong} after setup; "
                      "run refused")
    return max(vfs.f_blocks - vfs.f_bfree, 0) * vfs.f_frsize, None


def full_threshold(cap: int) -> int:
    """Free bytes below which the work tmpfs counts as full (watchdog, PID 1, host)."""
    return min(1 << 20, max(int(cap) // 64, 1))


class TmpfsMeter:
    """PID 1's measure of the work tmpfs (round 12, D12-CAPFACT a): the high-water mark of
    the bytes it holds and the lowest free space, over every sample; round 13 (NEW-R12-4) also
    the lowest count of free inodes and the inode total (statvfs f_ffree / f_files, the same
    call), so an ENOSPC from the inode cap can be told from one of the size cap."""

    def __init__(self, path: str, cap: int):
        self.path, self.cap = path, int(cap)
        self.hwm, self.min_free, self.samples, self.errors = 0, None, 0, 0
        self.min_ffree, self.files = None, 0

    def sample(self) -> None:
        try:
            st = os.statvfs(self.path)
        except OSError:
            self.errors += 1
            return
        self.samples += 1
        self.hwm = max(self.hwm, max(st.f_blocks - st.f_bfree, 0) * st.f_frsize)
        free = st.f_bavail * st.f_frsize
        self.min_free = free if self.min_free is None else min(self.min_free, free)
        files, ff = getattr(st, "f_files", None), getattr(st, "f_ffree", None)
        if type(files) is int and type(ff) is int:      # os.statvfs_result fields are ints
            self.files = max(self.files, files)
            self.min_ffree = ff if self.min_ffree is None else min(self.min_ffree, ff)

    def report(self) -> dict:
        return {"hwm": self.hwm, "min_free": self.min_free, "samples": self.samples,
                "errors": self.errors, "tick_s": PID1_TICK_S, "min_ffree": self.min_ffree,
                "files": self.files}


def hwm_full(rep, cap: int) -> bool:
    """True when PID 1's exit record says a sample saw the work tmpfs at its full threshold
    (lowest free space below full_threshold). Only whole numbers count."""
    if not isinstance(rep, dict):
        return False
    mf = rep.get("min_free")
    return type(mf) is int and mf >= 0 and mf < full_threshold(cap)


def inodes_full(rep) -> bool:
    """Round 13 (NEW-R12-4): True when PID 1's report says a sample saw the work tmpfs with
    fewer free inodes than 1/1024 of its inode cap (at least 1). Only whole numbers count. A
    label fact only: it never changes a run's status (the size cap's rule, hwm_full, does)."""
    if not isinstance(rep, dict):
        return False
    mf, files = rep.get("min_ffree"), rep.get("files")
    return (type(mf) is int and type(files) is int and files > 0 and 0 <= mf
            and mf < max(files // 1024, 1))


def pid1_disk_report(rec) -> dict:
    """The whole-number fields of the disk_hwm report in PID 1's exit record ({} if none)."""
    rep = rec.get("disk_hwm") if isinstance(rec, dict) else None
    if not isinstance(rep, dict):
        return {}
    return {k: rep[k] for k in ("hwm", "min_free", "samples", "errors", "min_ffree", "files")
            if type(rep.get(k)) is int}


def pid1_disk_fact(rec, cap: int) -> tuple[str, dict] | None:
    """(note, limit) when PID 1's exit record (written by the sandbox's own PID 1 on a status
    fd the target never inherits) says the work tmpfs was full: at the end (disk_full) or, round
    12 (D12-CAPFACT a), at one of its samples (high-water: the space may be free again at the
    end, an aborted write frees what it wrote). None otherwise."""
    if not isinstance(rec, dict):
        return None
    if rec.get("disk_full") is True:
        return (f"work dir reached its size cap ({cap} bytes)",
                {"name": "disk_bytes", "configured": cap,
                 "observed": {"reported_by": "PID 1 (ENOSPC)"}})
    rep = pid1_disk_report(rec)
    if hwm_full(rep, cap):
        return (f"work dir reached its size cap ({cap} bytes) at a PID 1 sample (high-water "
                f"{rep.get('hwm')} bytes)",
                {"name": "disk_bytes", "configured": cap,
                 "observed": {"reported_by": "PID 1 (high-water sample)",
                              "tmpfs_hwm": rep.get("hwm"), "min_free": rep.get("min_free")}})
    return None


def _wait_target(pid: int, meter: TmpfsMeter, tick: float) -> int:
    """PID 1: reap children until the target exits, sampling meter before, every tick and at
    the target's exit; the target's exit code (0 if it is gone). SIGTERM raises _Stop."""
    meter.sample()
    while True:
        try:
            wpid, st = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            meter.sample()
            return 0
        if wpid == pid:
            meter.sample()
            return os.waitstatus_to_exitcode(st)
        if wpid == 0:
            time.sleep(tick)
            meter.sample()


def _disk_state(path: str, cap: int) -> str | None:
    """'full' when the tmpfs at path is (almost) out of space, 'blind' when part of it cannot
    be measured, None when it is fine or cannot be reached yet."""
    try:
        st = os.statvfs(path)
    except OSError:
        return None
    if st.f_bavail * st.f_frsize < full_threshold(cap):
        return "full"
    if _du(path) is None:
        return "blind"
    return None


# ---------------------------------------------------------------- the run (host side)
def run(argv: list[str], *, workdir: str, ro: list[str] = (), rw: list[str] = (),
        limits: Limits | None = None, env: dict | None = None, stdin_path: str | None = None,
        backend: str | None = None, profile: Profile | None = None,
        unix_dirs: list[str] | None = None, bins: list[str] = (),
        export_skip: tuple = ()) -> SandboxResult:
    """Run argv inside the sandbox. ``workdir`` is the run's writable directory (PGDATA,
    sockets, outputs); after the run it holds the tree the run left (regular files and
    directories only). ``unix_dirs`` (default ``<workdir>/sock``) are the only places where
    a pathname UNIX socket can be reached. ``limits`` overrides ``profile.limits``.
    ``bins``: programs (names looked up in /usr/bin:/bin, or absolute paths) the run needs
    from the host program directories, on top of argv[0], the Python interpreter and
    ``DEFAULT_BINS``; every other program there is invisible inside.
    ``export_skip``: names of entries directly under ``workdir`` that PID 1 does not export
    (round r17k: run.py leaves out the PostgreSQL data directory, which the host never reads);
    the host copy then has no such entry. Each must be one plain path component."""
    profile = profile or Profile.RUN
    export_skip = sorted(set(export_skip))
    for n in export_skip:
        if not isinstance(n, str) or not n or n in (".", "..") or "/" in n or "\0" in n:
            raise ValueError(f"export_skip: not a plain name: {n!r}")
    limits = limits or profile.limits
    backend = backend or os.environ.get("PCG_SANDBOX", "local")
    if backend not in ("local", "podman"):
        raise ValueError(f"unknown sandbox backend {backend!r}")
    workdir = os.path.abspath(workdir)
    os.makedirs(workdir, exist_ok=True)
    if unix_dirs is None:
        unix_dirs = [os.path.join(workdir, "sock")]
    for u in unix_dirs:
        if u == workdir or u.startswith(workdir + "/"):
            os.makedirs(u, exist_ok=True)
    keep_bins = resolve_bins([argv[0], sys.executable, *DEFAULT_BINS, *profile.bins, *bins])
    spec = {
        "argv": list(argv),
        "workdir": workdir,
        "ro": DEFAULT_RO + list(ro),
        "rw": DEFAULT_RW_DEV + list(rw),
        "unix": list(unix_dirs),
        "limits": asdict(limits),
        "noexec": profile.noexec_work,
        "env": env or {},
        "cwd": workdir,
        "hide": HIDE_DIRS,
        "bins": keep_bins,
        "bin_dirs": BIN_DIRS,
        "bin_trees": resolve_trees(profile.bin_trees),
        "export_skip": export_skip,
    }
    try:
        spool_dir()
    except OSError as e:
        return SandboxResult(None, "setup_error", f"@@pcg-sandbox setup_error spool: {e}",
                             False, 0.0, backend, 0, [f"spool: {e}"[:500]], False)
    if backend == "podman":
        return _run_podman(spec, limits=limits, stdin_path=stdin_path)
    st_r, st_w = os.pipe()
    ex_r, ex_w = os.pipe()
    _widen_pipe(ex_w)
    spec.update(mode="local", status_fd=st_w, export_fd=ex_w)
    spec_path = os.path.join(workdir, ".sandbox-spec.json")
    with open(spec_path, "w") as f:
        json.dump(spec, f)
    # --map-root-user: PID 1 needs CAP_SYS_ADMIN in the new user namespace to build the mount
    # layer; the target then drops to a nested, unmapped user namespace (see _inner).
    cmd = ["unshare", "--user", "--map-root-user", "--mount", "--propagation", "private",
           "--mount-proc", "--net", "--pid", "--ipc", "--uts", "--fork", "--kill-child",
           sys.executable, "-I", "-B", os.path.abspath(__file__), "--inner", spec_path]
    work_dev = os.stat(workdir).st_dev        # the host file system under the work dir
    t0 = time.monotonic()
    stdin = open(stdin_path, "rb") if stdin_path else subprocess.DEVNULL
    try:
        p = subprocess.Popen(cmd, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             start_new_session=True, pass_fds=(st_w, ex_w),
                             env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
    finally:
        os.close(st_w)
        os.close(ex_w)
        if stdin_path:
            stdin.close()
    return _supervise(p, limits, backend="local", t0=t0, workdir=workdir,
                      status_fd=st_r, export_fd=ex_r, rw_watch=host_rw(list(rw)),
                      work_dev=work_dev)


def _widen_pipe(fd: int) -> int | None:
    """Round r17k: ask for an EXPORT_PIPE_BYTES pipe; the size the pipe has, None if unknown.
    Best effort: the kernel may refuse (pipe-user-pages quota) and the export is correct with
    the default size, only with more wake-ups."""
    try:
        fcntl.fcntl(fd, getattr(fcntl, "F_SETPIPE_SZ", 1031), EXPORT_PIPE_BYTES)
    except OSError:
        pass
    try:
        return fcntl.fcntl(fd, getattr(fcntl, "F_GETPIPE_SZ", 1032))
    except OSError:
        return None


def host_rw(rw: list) -> list:
    """The extra rw paths whose growth the host watches: host-disk directories (never /dev)."""
    return [p for p in rw if not p.startswith("/dev/") and os.path.isdir(p)]


def _rw_bytes(paths: list) -> int | None:
    total = 0
    for p in paths:
        n = _du(p)
        if n is None:
            return None
        total += n
    return total


def _supervise(p: subprocess.Popen, limits: Limits, *, backend: str, t0: float,
               workdir: str | None = None, status_fd: int | None = None,
               export_fd: int | None = None, rw_watch: list = (),
               work_dev: int | None = None) -> SandboxResult:
    """Drive one sandboxed process: stream its output with the cap, enforce the wall clock
    and the watchdogs, collect PID 1's status records and its export of the work directory.
    Shared by both backends; with no status channel (tests) it only pumps and caps."""
    os.set_blocking(p.stdout.fileno(), False)
    for fd in (status_fd, export_fd):
        if fd is not None:
            os.set_blocking(fd, False)
    buf, truncated, status, notes = bytearray(), False, "ok", []
    status_buf = bytearray()
    spool = tempfile.TemporaryFile(dir=spool_dir()) if export_fd is not None else None
    spool_n, spool_cap, spool_over = 0, limits.disk_bytes + (64 << 20), False
    graceful = status_fd is not None
    stop_at = kill_at = None
    pid1 = None
    next_dog = t0
    # WP4: the extra rw paths on host disk (BUILD ptree/prefix) are outside the tmpfs cap
    rw_cap = getattr(limits, "rw_disk_bytes", None)
    rw_watch = list(rw_watch) if rw_cap is not None else []
    rw_base = _rw_bytes(rw_watch) if rw_watch else 0
    next_rw = t0 + RW_DOG_S
    setup_seen = False          # PID 1 reported setup ok (its mount layer is built)
    limit_hit = None            # the limit that stopped the run (SandboxResult.limit)
    wd_hwm = None               # round 12: the watchdog's high-water mark of the work tmpfs
    # round r17k: the host waits in poll() on its pipes (stdout, status, export) instead of a
    # fixed sleep, so a writer blocked on a full pipe is drained as soon as it has written
    poller = select.poll()
    polled = set()
    for fd in (p.stdout.fileno(), status_fd, export_fd):
        if fd is not None:
            poller.register(fd, select.POLLIN)
            polled.add(fd)

    def unpoll(fd: int) -> None:          # at EOF: a closed pipe would wake poll() at once
        if fd in polled:
            poller.unregister(fd)
            polled.discard(fd)
    export_end_at = None        # round r17k: when the export stream reached EOF

    def records() -> list[dict]:
        out = []
        for line in bytes(status_buf).split(b"\n"):
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if isinstance(d, dict):
                out.append(d)
        return out

    def phase() -> str:
        return "export" if exit_seen_at is not None else ("run" if setup_seen else "setup")

    def stop(why: str, note: str, limit: dict | None = None) -> None:
        nonlocal status, stop_at, kill_at, limit_hit
        if stop_at is not None:
            return
        if status == "ok":
            status = why
        notes.append(note)
        if limit is not None and limit_hit is None:
            limit_hit = {k: v for k, v in limit.items() if k != "note"}
            limit_hit.update(elapsed_s=round(time.monotonic() - t0, 3), phase=phase())
        stop_at = time.monotonic()
        target = pid1 if (graceful and pid1) else None
        if target:
            try:
                os.kill(target, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
            kill_at = stop_at + STOP_GRACE_S
        else:
            _kill(p)

    exit_seen_at = None
    while True:
        busy = False
        try:
            chunk = p.stdout.read(65536)
        except BlockingIOError:
            chunk = None
        if chunk == b"":
            unpoll(p.stdout.fileno())
        if chunk:
            busy = True
            if len(buf) < limits.out_bytes:
                buf += chunk[: limits.out_bytes - len(buf)]
            if len(buf) >= limits.out_bytes and not truncated:
                truncated = True
                stop("resource", f"output truncated at {limits.out_bytes} bytes; run stopped",
                     {"name": "out_bytes", "configured": limits.out_bytes,
                      "observed": {"out": len(buf)}})
        if status_fd is not None:
            try:
                b = os.read(status_fd, 65536)
                if b:
                    busy = True
                    if len(status_buf) < _STATUS_CAP:
                        status_buf += b[: _STATUS_CAP - len(status_buf)]
                    if exit_seen_at is None and b'"exit"' in status_buf:
                        exit_seen_at = time.monotonic()
                    if not setup_seen and b'"setup"' in status_buf:
                        setup_seen = any(r.get("setup") == "ok" for r in records())
                else:
                    unpoll(status_fd)
            except BlockingIOError:
                pass
        if export_fd is not None:
            try:
                b = os.read(export_fd, 1 << 20)
                if b:
                    busy = True
                    if spool_n + len(b) <= spool_cap:
                        spool.write(b)
                        spool_n += len(b)
                    else:
                        spool_over = True
                else:
                    unpoll(export_fd)
                    if export_end_at is None:
                        export_end_at = time.monotonic()
            except BlockingIOError:
                pass
        if not chunk and p.poll() is not None:
            rest = p.stdout.read() or b""
            if len(buf) < limits.out_bytes:
                buf += rest[: limits.out_bytes - len(buf)]
            break
        now = time.monotonic()
        if kill_at is not None and now > kill_at:
            notes.append("PID 1 did not stop in time; namespace killed")
            _kill(p)
            kill_at = float("inf")
        if exit_seen_at is None and now - t0 > limits.wall_s:
            stop("timeout", f"wall clock limit {limits.wall_s}s reached; run killed",
                 {"name": "wall_s", "configured": limits.wall_s,
                  "observed": {"elapsed_s": round(now - t0, 3)}})
        if exit_seen_at is not None and now - exit_seen_at > EXPORT_GRACE_S and kill_at is None:
            notes.append("work directory export did not finish in time; namespace killed")
            _kill(p)
            kill_at = float("inf")
        if rw_watch and now >= next_rw and stop_at is None and exit_seen_at is None:
            next_rw = now + RW_DOG_S
            cur = _rw_bytes(rw_watch)
            if cur is None or rw_base is None:
                stop("resource", "an rw path holds a directory the watchdog cannot read; "
                                 "run stopped",
                     {"name": "rw_disk_blind", "configured": None,
                      "observed": {"rw_bytes": cur}})
            elif cur - rw_base > rw_cap:
                stop("resource", f"rw paths grew by {cur - rw_base} bytes (cap {rw_cap}); "
                                 "run stopped",
                     {"name": "rw_disk_bytes", "configured": rw_cap,
                      "observed": {"grew": cur - rw_base}})
        if now >= next_dog and stop_at is None and exit_seen_at is None:
            next_dog = now + 1.0
            if graceful and pid1 is None:
                kids = _children(p.pid)
                pid1 = kids[0] if kids else None
            if backend == "local":
                # round 8: the work dir is measured only where it is the run's capped tmpfs
                # (work_tmpfs_view); RSS is checked on every tick from t0 as before
                tm, view = 0, None
                if graceful and pid1 and workdir:
                    vpath = f"/proc/{pid1}/root{workdir}"
                    got, err = work_tmpfs_view(vpath, work_dev, setup_seen, limits.disk_bytes)
                    if err:
                        stop("setup_error", err)
                    elif got is not None:
                        tm, view = got, vpath
                        wd_hwm = tm if wd_hwm is None else max(wd_hwm, tm)
                if view is not None and stop_at is None:
                    d = _disk_state(view, limits.disk_bytes)
                    if d == "full":
                        stop("resource", f"work dir reached its size cap ({limits.disk_bytes} "
                                         "bytes); run stopped",
                             {"name": "disk_bytes", "configured": limits.disk_bytes,
                              "observed": {"tmpfs": tm}})
                    elif d == "blind":
                        stop("resource", "work dir holds a directory the watchdog cannot read; "
                                         "run stopped",
                             {"name": "disk_blind", "configured": None,
                              "observed": {"tmpfs": tm}})
                if stop_at is None:
                    lim = host_limit(_descendants_rss(p.pid), tm, limits)
                    if lim:
                        stop("resource", lim["note"], lim)
        if not busy:
            if polled:
                poller.poll(POLL_S * 1000)
            else:
                time.sleep(POLL_S)
    rc = p.wait()
    p.stdout.close()
    # drain what PID 1 wrote before it exited
    for fd, sink in ((status_fd, "status"), (export_fd, "export")):
        if fd is None:
            continue
        os.set_blocking(fd, True)
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            if sink == "status":
                if len(status_buf) < _STATUS_CAP:
                    status_buf += b[: _STATUS_CAP - len(status_buf)]
            elif spool_n + len(b) <= spool_cap:
                spool.write(b)
                spool_n += len(b)
            else:
                spool_over = True
        os.close(fd)
    export_s = None
    if exit_seen_at is not None:
        export_s = round((export_end_at or time.monotonic()) - exit_seen_at, 3)
        notes.append(f"work directory export: {spool_n} bytes in {export_s}s")
    out = buf.decode("utf-8", "replace")
    abi, mountns, setup_ok = 0, False, not graceful
    pid1_rep: dict = {}
    if graceful:
        recs = records()
        setup = [r for r in recs if "setup" in r]
        ll = [r for r in recs if "landlock" in r]
        errs = [r.get("error", "") for r in recs if r.get("setup") == "error" or "exec_error" in r]
        if setup and setup[0].get("setup") == "ok" and ll and not errs:
            setup_ok = True
            abi = int(ll[0]["landlock"])
            mountns = bool(setup[0].get("mountns"))
            notes.append(f"mountns={'true' if mountns else 'false'}")
            notes.append(f"landlock_abi={abi}")
            notes.append("unix sockets: landlock (ABI>=9) + mount layer")
            notes.append("socket families: seccomp (AF_UNIX/INET/INET6/NETLINK only; "
                         "INET: TCP/UDP only; io_uring refused)")
            notes.append("seccomp: no keyctl/add_key/request_key; sched/prio/prlimit on "
                         "self only; no F_SETOWN")
            notes.append("udp: " + ("denied by landlock (ABI>=10) + empty netns" if abi >= 10
                                    else "empty netns only (Landlock ABI < 10)"))
            # what is known here is that the filter with these rules is installed (the target
            # reports landlock only after apply_kernel_layers); this run did not probe them:
            # the kits' preflight exec_guard does, inside the sandbox (round 8)
            notes.append("exec: seccomp memfd_create -> ENOSYS, execveat -> EPERM (filter "
                         "installed, not probed by this run); vm.memfd_noexec="
                         f"{setup[0].get('memfd_noexec', 'n/a')} (read only)")
            if "bins" in setup[0]:
                notes.append(f"program dirs emptied; bound back: {setup[0]['bins']}"[:500])
        for e in errs:
            notes.append(f"setup error: {e}"[:500])
        fin = [r for r in recs if "exit" in r]
        pid1_rep = pid1_disk_report(fin[-1] if fin else None)
        fact = pid1_disk_fact(fin[-1] if fin else None, limits.disk_bytes)
        if fact and status == "ok":
            status = "resource"
            notes.append(fact[0])
            if limit_hit is None:
                limit_hit = dict(fact[1], elapsed_s=round(time.monotonic() - t0, 3),
                                 phase="run")
        if setup_ok and workdir:
            if spool_over:
                notes.append("work directory export exceeded its cap; host copy left as before")
            else:
                spool.seek(0)
                try:
                    n = _extract(spool, workdir, cap=spool_cap)
                    notes.append(f"work directory exported ({n} entries)")
                except _ExportError as e:
                    notes.append(f"work directory not exported: {e}")
    if spool is not None:
        spool.close()
    if not setup_ok and status == "ok":
        status = "setup_error"
    if not setup_ok and graceful:
        notes.append("mountns=false: the mount layer or Landlock was not set up; run refused")
    if not setup_ok and "@@pcg-sandbox setup_error" not in out:
        out = (out + "\n" if out else "") + "@@pcg-sandbox setup_error (no setup record from " \
            "the sandbox's PID 1; mount layer or Landlock unavailable)"
    if rc in (-signal.SIGXCPU, 128 + signal.SIGXCPU) and status == "ok":
        status, notes = "resource", notes + ["CPU time limit reached"]
        if limit_hit is None:
            limit_hit = {"name": "cpu_s", "configured": limits.cpu_s,
                         "observed": {"signal": "SIGXCPU"},
                         "elapsed_s": round(time.monotonic() - t0, 3), "phase": "run"}
    hwm = {}
    if pid1_rep:
        hwm.update({f"pid1_{k}": v for k, v in pid1_rep.items()}, pid1_tick_s=PID1_TICK_S)
    if wd_hwm is not None:
        hwm["watchdog_hwm"] = wd_hwm
    return SandboxResult(rc, status, out, truncated, round(time.monotonic() - t0, 3), backend,
                         abi, notes, mountns, limit_hit, hwm or None, export_s)


def _kill(p: subprocess.Popen) -> None:
    # Killing the unshare process kills its PID-1 child (--kill-child), which takes the
    # whole PID namespace with it. Killing the session covers the window before that.
    for target in (lambda: os.killpg(p.pid, signal.SIGKILL), lambda: p.kill()):
        try:
            target()
        except (ProcessLookupError, PermissionError):
            pass


# ---------------------------------------------------------------- work directory transfer
class _ExportError(Exception):
    pass


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        view = view[n:]


def _export(fd: int, root: str, *, cap: int, fsize: int, skip=()) -> dict:
    """Stream the tree under root to fd: a JSON header line per entry, file bytes after a
    file's header. Only directories and regular files travel; links, sockets, fifos and
    devices are counted and skipped. At most ``cap`` file bytes in total. Round r17k: the
    entries named in ``skip`` directly under root are left out whole (counted in ``pruned``)."""
    sent, files, skipped, truncated = 0, 0, 0, False
    skip, pruned = set(skip), []
    for top, dirs, names in os.walk(root):
        rel_top = os.path.relpath(top, root)
        if rel_top == "." and skip:
            pruned = sorted(n for n in dirs + names if n in skip)
            dirs[:] = [d for d in dirs if d not in skip]
            names = [n for n in names if n not in skip]
        for d in sorted(dirs):
            p = os.path.join(top, d)
            if stat.S_ISDIR(os.lstat(p).st_mode):
                rel = d if rel_top == "." else os.path.join(rel_top, d)
                _write_all(fd, json.dumps({"t": "d", "p": rel}).encode() + b"\n")
        dirs[:] = [d for d in dirs if stat.S_ISDIR(os.lstat(os.path.join(top, d)).st_mode)]
        for name in sorted(names):
            p = os.path.join(top, name)
            rel = name if rel_top == "." else os.path.join(rel_top, name)
            try:
                st = os.lstat(p)
            except OSError:
                skipped += 1
                continue
            if not stat.S_ISREG(st.st_mode):
                skipped += 1
                continue
            n = min(st.st_size, fsize, cap - sent)
            if n < st.st_size:
                truncated = True
            try:
                ffd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            except OSError:
                skipped += 1
                continue
            try:
                _write_all(fd, json.dumps({"t": "f", "p": rel, "n": n}).encode() + b"\n")
                left = n
                while left:
                    b = os.read(ffd, min(left, 1 << 20))
                    if not b:
                        b = b"\0" * min(left, 1 << 20)
                    _write_all(fd, b)
                    left -= len(b)
            finally:
                os.close(ffd)
            sent += n
            files += 1
    end = {"t": "end", "files": files, "bytes": sent, "skipped": skipped, "truncated": truncated,
           "pruned": pruned}
    _write_all(fd, json.dumps(end).encode() + b"\n")
    return end


def _safe_rel(rel: object) -> str:
    if not isinstance(rel, str) or not rel or len(rel) > 4096 or "\0" in rel:
        raise _ExportError(f"bad path {rel!r}"[:200])
    parts = rel.split("/")
    if any(x in ("", ".", "..") for x in parts):
        raise _ExportError(f"bad path {rel!r}"[:200])
    return rel


def _extract(src, workdir: str, *, cap: int) -> int:
    """Rebuild the exported tree in workdir (replacing what was there). Directories are
    0700 and files 0600; nothing is ever followed through a link (none is ever created).
    ``src`` must be seekable (the spool): a first pass validates the whole stream and notes
    where each file's bytes are, the second copies them straight from ``src``. No second
    copy of the export is ever made (round 2: a full extra copy sat next to the workdir,
    in /dev/shm by default, i.e. host RAM)."""
    def header() -> dict | None:
        line = src.readline(_HDR_CAP)
        if not line:
            return None
        if not line.endswith(b"\n"):
            raise _ExportError("header too long or cut")
        try:
            d = json.loads(line)
        except ValueError:
            raise _ExportError("bad header") from None
        if not isinstance(d, dict):
            raise _ExportError("bad header")
        return d

    entries: list[tuple] = []
    total, ended = 0, False
    while True:
        h = header()
        if h is None:
            break
        t = h.get("t")
        if t == "end":
            ended = True
            break
        if t == "d":
            entries.append(("d", _safe_rel(h.get("p")), 0, 0))
        elif t == "f":
            n = h.get("n")
            if not isinstance(n, int) or isinstance(n, bool) or n < 0 or total + n > cap:
                raise _ExportError("bad file size")
            rel = _safe_rel(h.get("p"))
            off = src.tell()
            left = n
            while left:                      # the bytes must be there; nothing is kept
                b = src.read(min(left, 1 << 20))
                if not b:
                    raise _ExportError("file cut short")
                left -= len(b)
            total += n
            entries.append(("f", rel, off, n))
        else:
            raise _ExportError(f"bad entry type {t!r}"[:100])
    if not ended:
        raise _ExportError("export ended early (run killed?)")
    for name in os.listdir(workdir):
        p = os.path.join(workdir, name)
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p)
        else:
            os.unlink(p)
    for kind, rel, off, n in entries:
        dst = os.path.join(workdir, rel)
        parent = os.path.dirname(dst)
        if os.path.islink(parent) or not os.path.isdir(parent):
            raise _ExportError(f"parent missing for {rel!r}"[:200])
        if kind == "d":
            os.mkdir(dst, 0o700)
            continue
        fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600)
        try:
            src.seek(off)
            left = n
            while left:
                b = src.read(min(left, 1 << 20))
                if not b:
                    raise _ExportError("file cut short")
                _write_all(fd, b)
                left -= len(b)
        finally:
            os.close(fd)
    return len(entries)


def spool_dir() -> str:
    """Where the host spools a run's export: disk, never tmpfs. PCG_SPOOL_DIR, else
    $PCG_HOME/spool (default ~/lab-pg/report-gate/spool). The work directory's parent is
    /dev/shm by default, so spooling next to it would hold up to disk_bytes of host RAM per
    run on top of the run's own tmpfs. A spool dir on tmpfs is refused."""
    d = os.environ.get("PCG_SPOOL_DIR") or os.path.join(os.path.abspath(os.path.expanduser(
        os.environ.get("PCG_HOME", "~/lab-pg/report-gate"))), "spool")
    os.makedirs(d, mode=0o700, exist_ok=True)
    if _fs_type(d) == _TMPFS_MAGIC:
        raise OSError(f"spool directory {d} is on tmpfs (host memory); set PCG_SPOOL_DIR")
    return d


_TMPFS_MAGIC = 0x01021994


class _Statfs(ctypes.Structure):
    _fields_ = [("f_type", ctypes.c_long), ("rest", ctypes.c_byte * 112)]


def _fs_type(path: str) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    buf = _Statfs()
    if libc.statfs(path.encode(), ctypes.byref(buf)) != 0:
        e = ctypes.get_errno()
        raise OSError(e, f"statfs {path}: {os.strerror(e)}")
    return buf.f_type & 0xFFFFFFFF


def _copy_in(src_fd: int, dst: str, *, cap: int) -> None:
    """Copy the regular files and directories under the directory src_fd into dst."""
    budget = [cap]

    def walk(sfd: int, d: str) -> None:
        for name in sorted(os.listdir(sfd)):
            st = os.stat(name, dir_fd=sfd, follow_symlinks=False)
            target = os.path.join(d, name)
            if stat.S_ISDIR(st.st_mode):
                os.makedirs(target, mode=0o700, exist_ok=True)
                cfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=sfd)
                try:
                    walk(cfd, target)
                finally:
                    os.close(cfd)
            elif stat.S_ISREG(st.st_mode):
                budget[0] -= st.st_size
                if budget[0] < 0:
                    raise OSError("work directory larger than the disk cap")
                ffd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=sfd)
                try:
                    with open(target, "wb") as out, os.fdopen(ffd, "rb", closefd=False) as inp:
                        shutil.copyfileobj(inp, out)
                finally:
                    os.close(ffd)
                os.chmod(target, stat.S_IMODE(st.st_mode) & 0o755)
    walk(src_fd, dst)


# ---------------------------------------------------------------- mount layer (PID 1)
_MS_RDONLY, _MS_NOSUID, _MS_NODEV, _MS_NOEXEC = 1, 2, 4, 8
_MS_REMOUNT, _MS_BIND, _MS_REC = 32, 4096, 16384
_MS_NOATIME, _MS_NODIRATIME, _MS_RELATIME = 1024, 2048, 1 << 21
_CLONE_NEWUSER = 0x10000000
_PR_SET_NO_NEW_PRIVS, _PR_GET_NO_NEW_PRIVS, _PR_SET_DUMPABLE = 38, 39, 4


def _libc():
    return ctypes.CDLL(None, use_errno=True)


def _mount(src: str | None, target: str, fstype: str | None, flags: int,
           data: str | None = None) -> None:
    libc = _libc()
    enc = (lambda s: s.encode() if s is not None else None)
    if libc.mount(enc(src), enc(target), enc(fstype), ctypes.c_ulong(flags), enc(data)) != 0:
        e = ctypes.get_errno()
        raise OSError(e, f"mount {fstype or 'bind'} on {target}: {os.strerror(e)}")


def _locked_flags(path: str) -> int:
    """Mount flags a bind remount must keep (the kernel refuses to clear locked ones)."""
    f = os.statvfs(path).f_flag
    out = 0
    for st_bit, ms_bit in ((os.ST_NOSUID, _MS_NOSUID), (os.ST_NODEV, _MS_NODEV),
                           (os.ST_NOEXEC, _MS_NOEXEC), (os.ST_NOATIME, _MS_NOATIME),
                           (os.ST_NODIRATIME, _MS_NODIRATIME), (os.ST_RELATIME, _MS_RELATIME),
                           (os.ST_RDONLY, _MS_RDONLY)):
        if f & st_bit:
            out |= ms_bit
    return out


def _under(path: str, top: str) -> bool:
    return path == top or path.startswith(top.rstrip("/") + "/")


def resolve_bins(names: list[str]) -> list[str]:
    """Absolute paths of the programs to keep: names are looked up in /usr/bin:/bin, absolute
    paths are kept as given (their links are recreated inside); unknown names are dropped."""
    out: list[str] = []
    for n in names:
        if not n:
            continue
        p = n if "/" in n else shutil.which(n, path="/usr/bin:/bin")
        if p:
            p = os.path.abspath(p)
            if p not in out:
                out.append(p)
    return out


def resolve_trees(trees) -> list[str]:
    """Real paths of the directories to bind back whole (Profile.bin_trees); missing ones and
    symlinks to elsewhere are dropped (the plan binds the real directory)."""
    out = []
    for t in trees or ():
        if os.path.isdir(t):
            r = os.path.realpath(t)
            if r not in out:
                out.append(r)
    return out


def bin_plan(bins: list[str], bin_dirs: list[str] = None, trees: list[str] = ()) -> dict:
    """Pure part of the program-directory layer. ``dirs``: the real directories that become
    an empty read-only tmpfs; ``links``: symlinks to recreate there (path -> link text);
    ``files``: regular files to bind back at their real path; ``entries``: every path a kept
    program is reached by -> its real file (the podman backend binds each one); ``trees``:
    whole directories beneath an emptied directory, bound back read-only (BUILD's
    /usr/libexec/gcc). A tree that is itself a program directory, or holds one, is refused."""
    bin_dirs = BIN_DIRS if bin_dirs is None else bin_dirs
    dirs = sorted({os.path.realpath(d) for d in bin_dirs
                   if os.path.isdir(d)})
    links: dict = {}
    files: set = set()
    entries: dict = {}
    for b in bins:
        cur, seen = os.path.abspath(b), []
        for _hop in range(40):
            parent = os.path.realpath(os.path.dirname(cur))
            cur = os.path.join(parent, os.path.basename(cur))
            seen.append(cur)
            inside = parent in dirs
            if os.path.islink(cur):
                text = os.readlink(cur)
                if inside:
                    links[cur] = text
                cur = os.path.normpath(os.path.join(parent, text))
                continue
            if os.path.isfile(cur):
                if inside:
                    files.add(cur)
                for e in seen:
                    if os.path.dirname(e) in dirs:
                        entries[e] = cur
            break
    kept_trees = []
    for t in trees or ():
        t = os.path.realpath(t)
        if any(_under(d, t) for d in dirs):
            raise ValueError(f"bin tree {t} is or holds a program directory")
        if any(_under(t, d) for d in dirs) and os.path.isdir(t):
            kept_trees.append(t)
    return {"dirs": dirs, "links": links, "files": sorted(files), "entries": entries,
            "trees": sorted(kept_trees)}


def _bin_layer(spec: dict) -> dict:
    """Empty the host program directories (read-only tmpfs) and bind back ``spec['bins']``.
    Runs in PID 1 after the hidden dirs; raises on any failure (run refused)."""
    plan = bin_plan(spec.get("bins", []), spec.get("bin_dirs"), spec.get("bin_trees", ()))
    fds = {f: os.open(f, os.O_PATH | os.O_CLOEXEC) for f in plan["files"]}
    tfds = {t: os.open(t, os.O_PATH | os.O_CLOEXEC | os.O_DIRECTORY) for t in plan["trees"]}
    try:
        for d in plan["dirs"]:
            _mount("pcg-bin", d, "tmpfs", _MS_NOSUID | _MS_NODEV | _MS_NOEXEC,
                   "size=64k,nr_inodes=1024,mode=0755")
        for path, text in plan["links"].items():
            os.symlink(text, path)
        for f, fd in fds.items():
            open(f, "a").close()
            _mount(f"/proc/self/fd/{fd}", f, None, _MS_BIND)
            _mount(None, f, None, _MS_REMOUNT | _MS_BIND | _MS_RDONLY | _locked_flags(f))
        for t, fd in tfds.items():
            os.makedirs(t, mode=0o755, exist_ok=True)      # inside the emptied tmpfs
            _mount(f"/proc/self/fd/{fd}", t, None, _MS_BIND | _MS_REC)
            _mount(None, t, None, _MS_REMOUNT | _MS_BIND | _MS_RDONLY | _locked_flags(t))
        for d in plan["dirs"]:
            _mount(None, d, None, _MS_REMOUNT | _MS_BIND | _MS_RDONLY | _MS_NOSUID | _MS_NODEV
                   | _MS_NOEXEC)
    finally:
        for fd in [*fds.values(), *tfds.values()]:
            os.close(fd)
    # verify, do not trust
    for d in plan["dirs"]:
        want = {os.path.basename(p) for p in [*plan["links"], *plan["files"]]
                if os.path.dirname(p) == d}
        want |= {os.path.relpath(t, d).split(os.sep)[0] for t in plan["trees"] if _under(t, d)}
        seen = set(os.listdir(d))
        if seen != want:
            raise OSError(f"{d} shows {sorted(seen ^ want)[:3]} beyond the kept programs")
    return {"bins": sorted([*plan["links"], *plan["files"]]), "bin_trees": plan["trees"]}


def _memfd_noexec() -> str:
    """vm.memfd_noexec as this PID namespace sees it, read only (round 8). Writing it needs the
    global root uid (the sysctl's permission check; a user-namespace root got EACCES outside
    the jail on 7.2.13), so the sandbox never tries: it is not a layer. The guard is the
    seccomp rule that refuses memfd_create (an MFD_NOEXEC_SEAL memfd, all that value 2 would
    force, still runs through ld.so)."""
    try:
        with open("/proc/sys/vm/memfd_noexec") as f:
            return f.read().strip()
    except OSError as e:
        return f"unreadable ({os.strerror(e.errno) if e.errno else e})"


def mount_plan(spec: dict) -> dict:
    """Pure part of the mount layer: which host dirs become empty and which listed paths
    must be bound back on top of them. Raises ValueError on a spec it cannot honour."""
    w = spec["workdir"]
    hide = [h for h in spec["hide"]]
    parent = os.path.dirname(w)
    listed = list(spec["ro"]) + list(spec["rw"])
    if not any(_under(w, h) for h in hide) and parent != "/":
        # hide the work directory's siblings (other runs, their sockets) always; a listed
        # path that lives there is bound back on top (round 2: the parent was left visible
        # whenever a listed path sat next to the work directory)
        if parent in listed:
            raise ValueError(f"listed path {parent} is the work directory's parent")
        hide.append(parent)
    if w in hide or w == "/":
        raise ValueError(f"work directory {w} cannot be a hidden directory")
    rebind = []
    for p in sorted({p for p in listed if any(_under(p, h) for h in hide)}, key=len):
        if any(_under(h, p) and h != p for h in hide):
            raise ValueError(f"listed path {p} contains a hidden directory")
        if not any(_under(p, q) for q in rebind):      # already visible through q
            rebind.append(p)
    return {"hide": hide, "rebind": rebind, "workdir": w}


def _mount_layer(spec: dict) -> dict:
    """Build the private view described in the module docstring. Runs in PID 1, as root of
    the new user namespace, before anything of the report runs. Raises on any failure."""
    if os.getpid() != 1 or os.readlink("/proc/self") != "1":
        raise OSError("procfs is not private to the PID namespace")
    pids = sorted(d for d in os.listdir("/proc") if d.isdigit())
    if pids != ["1"]:
        raise OSError(f"procfs shows processes outside the PID namespace: {pids[:5]}")
    if os.geteuid() != 0:
        raise OSError("not root in the user namespace: cannot build the mount layer")
    lim = spec["limits"]
    plan = mount_plan(spec)
    w = plan["workdir"]
    wflags = _MS_NOSUID | _MS_NODEV | (_MS_NOEXEC if spec.get("noexec", True) else 0)
    src_fd = os.open(w, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    keep = {}
    try:
        for p in plan["rebind"]:
            if os.path.lexists(p):
                keep[p] = os.open(p, os.O_PATH | os.O_CLOEXEC)
        # The capped tmpfs: everything writable lives here. It is mounted over /run first,
        # which also hides /run/user (session sockets).
        _mount("pcg-work", "/run", "tmpfs", wflags,
               f"size={int(lim['disk_bytes'])},nr_inodes={WORK_NR_INODES},mode=0755")
        for sub in ("pcg/work", "pcg/empty"):
            os.makedirs(os.path.join("/run", sub), mode=0o755)
        os.chmod("/run/pcg/empty", 0o555)
        for h in plan["hide"]:
            if h == "/run" or not os.path.isdir(h) or os.path.islink(h):
                continue
            _mount("/run/pcg/empty", h, None, _MS_BIND)
            _mount(None, h, None, _MS_REMOUNT | _MS_BIND | _MS_RDONLY | _MS_NOSUID | _MS_NODEV
                   | _MS_NOEXEC)
        # listed paths that lived under a hidden dir come back, bound from the fd kept above
        # (the hidden dirs are read-only, so their mount points are made on a scratch tmpfs)
        for p, fd in keep.items():
            _rebind(p, fd, ro=p in spec["ro"])
        # the work directory: a bind of the capped tmpfs
        _ensure_mountpoint(w, is_dir=True)
        _mount("/run/pcg/work", w, None, _MS_BIND)
        _mount(None, w, None, _MS_REMOUNT | _MS_BIND | wflags)
        bins = _bin_layer(spec)
        _copy_in(src_fd, w, cap=int(lim["disk_bytes"]))
    finally:
        os.close(src_fd)
        for fd in keep.values():
            os.close(fd)
    mfd = _memfd_noexec()
    for u in spec["unix"]:
        if _under(u, w):
            os.makedirs(u, exist_ok=True)
    # verify, do not trust: what the run will see
    f = os.statvfs(w)
    need = (os.ST_NOSUID | os.ST_NODEV | (os.ST_NOEXEC if spec.get("noexec", True) else 0))
    if f.f_flag & need != need:
        raise OSError(f"work directory mount flags {f.f_flag:#x} lack {need:#x}")
    if f.f_blocks * f.f_frsize > int(lim["disk_bytes"]) + (1 << 20):
        raise OSError("work directory is not on the capped tmpfs")
    if os.path.exists("/run/user"):
        raise OSError("/run/user still visible")
    for h in plan["hide"]:
        if h == "/run" or not os.path.isdir(h):
            continue
        seen = set(os.listdir(h))
        allowed = {p[len(h):].lstrip("/").split("/")[0] for p in [w, *keep] if _under(p, h)}
        if seen - allowed:
            raise OSError(f"{h} still shows {sorted(seen - allowed)[:3]}")
    return {"mountns": True, "hidden": plan["hide"], "rebound": sorted(keep),
            "memfd_noexec": mfd, **bins}


def _ensure_mountpoint(p: str, *, is_dir: bool) -> None:
    """Create p (and missing parents) for a mount. Parents under a read-only empty dir get
    a small scratch tmpfs first."""
    if os.path.lexists(p):
        return
    parent = os.path.dirname(p)
    _ensure_mountpoint(parent, is_dir=True)
    try:
        if is_dir:
            os.mkdir(p, 0o755)
        else:
            open(p, "a").close()
    except OSError:
        # parent is a read-only empty dir: put a scratch tmpfs on it
        _mount("pcg-mnt", parent, "tmpfs", _MS_NOSUID | _MS_NODEV | _MS_NOEXEC,
               "size=64k,nr_inodes=256,mode=0755")
        if is_dir:
            os.mkdir(p, 0o755)
        else:
            open(p, "a").close()


def _rebind(p: str, fd: int, *, ro: bool) -> None:
    src = f"/proc/self/fd/{fd}"
    _ensure_mountpoint(p, is_dir=stat.S_ISDIR(os.stat(src).st_mode))
    _mount(src, p, None, _MS_BIND | _MS_REC)
    if ro:
        _mount(None, p, None, _MS_REMOUNT | _MS_BIND | _MS_RDONLY | _locked_flags(p))


def _check_container_layer(spec: dict) -> dict:
    """podman backend: the container runtime built the mounts; verify them."""
    w = spec["workdir"]
    f = os.statvfs(w)
    need = os.ST_NOSUID | os.ST_NODEV | (os.ST_NOEXEC if spec.get("noexec", True) else 0)
    if f.f_flag & need != need:
        raise OSError(f"work directory mount flags {f.f_flag:#x} lack {need:#x}")
    if os.listdir(w):
        raise OSError("work directory tmpfs is not empty")
    src_fd = os.open(spec["copy_from"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        _copy_in(src_fd, w, cap=int(spec["limits"]["disk_bytes"]))
    finally:
        os.close(src_fd)
    for u in spec["unix"]:
        if _under(u, w):
            os.makedirs(u, exist_ok=True)
    return {"mountns": True, "container": True}


# ---------------------------------------------------------------- PID 1
class _Stop(Exception):
    pass


def _say(fd: int, **kw) -> None:
    try:
        _write_all(fd, json.dumps(kw).encode() + b"\n")
    except OSError:
        pass


def _inner(spec_path: str) -> None:
    """Runs as PID 1 of the new namespaces: mount layer, then the target as a child in a
    nested unmapped user namespace under rlimits and Landlock; then the export."""
    with open(spec_path) as f:
        spec = json.load(f)
    st_fd, ex_fd = int(spec["status_fd"]), int(spec["export_fd"])
    for fd in (st_fd, ex_fd):
        os.set_inheritable(fd, False)
    lim = spec["limits"]
    try:
        if spec["mode"] == "local":
            info = _mount_layer(spec)
        else:
            info = _check_container_layer(spec)
    except Exception as e:  # noqa: BLE001 - any failure here means NOT sandboxed
        print(f"@@pcg-sandbox setup_error {type(e).__name__}: {e}", flush=True)
        _say(st_fd, setup="error", error=f"{type(e).__name__}: {e}")
        os._exit(97)
    _say(st_fd, setup="ok", **info)
    libc = _libc()
    libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0)
    w = spec["workdir"]

    def on_term(_sig, _frm):
        raise _Stop()
    signal.signal(signal.SIGTERM, on_term)
    pid = os.fork()
    if pid == 0:
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        try:
            os.close(ex_fd)
            if os.geteuid() == 0:
                # drop out of the mapped namespace: no uid 0, no capabilities after exec
                if libc.unshare(_CLONE_NEWUSER) != 0:
                    raise OSError(ctypes.get_errno(), "unshare(CLONE_NEWUSER)")
            require_no_new_privs(libc)
            rl = [(resource.RLIMIT_AS, lim["as_bytes"])] if lim.get("as_bytes") else []
            for res, val in rl + [(resource.RLIMIT_CPU, lim["cpu_s"]),
                                  (resource.RLIMIT_NPROC, lim["nproc"]),
                                  (resource.RLIMIT_FSIZE, lim["fsize"]),
                                  (resource.RLIMIT_NOFILE, lim["nofile"]),
                                  (resource.RLIMIT_CORE, 0)]:
                resource.setrlimit(res, (val, val))
            abi = apply_kernel_layers(spec["ro"], [w] + spec["rw"], spec["unix"],
                                      rw_exec=not spec.get("noexec", True))
        except Exception as e:  # noqa: BLE001
            print(f"@@pcg-sandbox setup_error {type(e).__name__}: {e}", flush=True)
            _say(st_fd, setup="error", error=f"{type(e).__name__}: {e}")
            os._exit(97)
        _say(st_fd, landlock=abi, uid=os.geteuid())
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
               "HOME": spec["cwd"], "TMPDIR": spec["cwd"]}
        env.update(spec["env"])
        try:
            os.chdir(spec["cwd"])
            os.execvpe(spec["argv"][0], spec["argv"], env)
        except OSError as e:
            print(f"@@pcg-sandbox setup_error exec: {e}", flush=True)
            _say(st_fd, exec_error=str(e))
            os._exit(97)
    status, stopped = 0, False
    meter = TmpfsMeter(w, int(lim["disk_bytes"]))
    try:
        status = _wait_target(pid, meter, PID1_TICK_S)
    except _Stop:
        stopped = True
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    try:
        os.kill(-1, signal.SIGKILL)          # every other process of this PID namespace
    except ProcessLookupError:
        pass
    while True:
        try:
            os.wait()
        except ChildProcessError:
            break
    full = False
    try:
        f = os.statvfs(w)
        full = f.f_bavail * f.f_frsize < full_threshold(int(lim["disk_bytes"]))
    except OSError:
        pass
    meter.sample()
    _say(st_fd, exit=status, stopped=stopped, disk_full=full, disk_hwm=meter.report())
    try:
        _export(ex_fd, w, cap=int(lim["disk_bytes"]), fsize=int(lim["fsize"]),
                skip=tuple(spec.get("export_skip") or ()))
    except OSError as e:
        _say(st_fd, export_error=str(e))
    os._exit(status if status >= 0 else 128 - status)


# ---------------------------------------------------------------- podman
def _podman_cmd(spec: dict, *, image: str, limits: Limits) -> list[str]:
    """podman argv for one run. The host work directory is bound READ-ONLY at /pcg-in
    (copy-in); the run's work directory is a sized noexec tmpfs; the status and export
    channels come in as fds 3 and 4 (--preserve-fds=2)."""
    w = spec["workdir"]
    pkg = os.path.dirname(os.path.abspath(__file__))
    noexec = ",noexec" if spec.get("noexec", True) else ""
    cmd = ["podman", "run", "--rm", "-i", "--network=none", "--read-only",
           "--read-only-tmpfs=false", "--cap-drop=ALL", "--security-opt=no-new-privileges",
           "--userns=keep-id", f"--pids-limit={limits.nproc}",
           # the container's memory cgroup is charged for its tmpfs pages too: mem_bytes
           f"--memory={limits.mem_bytes}", f"--memory-swap={limits.mem_bytes}",
           f"--ulimit=cpu={limits.cpu_s}:{limits.cpu_s}",
           f"--ulimit=fsize={limits.fsize}:{limits.fsize}",
           f"--tmpfs={w}:rw,size={limits.disk_bytes},mode=0700{noexec},nosuid,nodev",
           "--tmpfs=/tmp:ro,size=64k,noexec,nosuid,nodev",
           "--shm-size=64k",
           "-v", f"{w}:/pcg-in:ro", "-v", f"{pkg}:/pcg-pkg:ro",
           "--preserve-fds=2", "-w", w]
    for p in spec["ro"]:
        if p.startswith("/dev/") or p in ("/proc", "/sys/devices/system/cpu"):
            continue
        cmd += ["-v", f"{p}:{p}:ro"]
    for p in spec["rw"]:
        if p.startswith("/dev/"):
            continue
        raise ValueError(f"podman backend: extra writable host path {p} is not supported")
    # program directories: empty tmpfs, each kept program bound at every name it has
    plan = bin_plan(spec.get("bins", []), spec.get("bin_dirs"), spec.get("bin_trees", ()))
    for d in plan["dirs"]:
        cmd.append(f"--tmpfs={d}:rw,size=64k,mode=0755,noexec,nosuid,nodev")
    for e, real in sorted(plan["entries"].items()):
        cmd += ["-v", f"{real}:{e}:ro"]
    for t in plan["trees"]:
        cmd += ["-v", f"{t}:{t}:ro"]
    cmd += [image, "python3", "-I", "-B", "/pcg-pkg/sandbox.py", "--inner",
            "/pcg-in/.sandbox-spec.json"]
    return cmd


def _run_podman(spec: dict, *, limits: Limits, stdin_path: str | None) -> SandboxResult:
    """Public-image backend. NOT RUN on the calibration machine (podman must not be started
    from the agent jail); exercised by demo.sh. Same contract, same negative controls."""
    image = os.environ.get("PCG_IMAGE")
    if not image or not shutil.which("podman"):
        return SandboxResult(None, "setup_error", "podman backend needs podman and PCG_IMAGE",
                             False, 0.0, "podman")
    w = spec["workdir"]
    st_r, st_w = os.pipe()
    ex_r, ex_w = os.pipe()
    _widen_pipe(ex_w)
    spec = dict(spec, mode="container", status_fd=3, export_fd=4, copy_from="/pcg-in")
    with open(os.path.join(w, ".sandbox-spec.json"), "w") as f:
        json.dump(spec, f)
    cmd = _podman_cmd(spec, image=image, limits=limits)

    def fds() -> None:
        os.dup2(st_w, 3)
        os.dup2(ex_w, 4)
    t0 = time.monotonic()
    stdin = open(stdin_path, "rb") if stdin_path else subprocess.DEVNULL
    try:
        p = subprocess.Popen(cmd, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             start_new_session=True, pass_fds=(st_w, ex_w), preexec_fn=fds)
    finally:
        os.close(st_w)
        os.close(ex_w)
        if stdin_path:
            stdin.close()
    return _supervise(p, limits, backend="podman", t0=t0, workdir=w, status_fd=st_r,
                      export_fd=ex_r)


if __name__ == "__main__" and len(sys.argv) == 3 and sys.argv[1] == "--inner":
    _inner(sys.argv[2])
