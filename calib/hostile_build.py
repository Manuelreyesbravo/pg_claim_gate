#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Hostile build controls (design-e2 6.8, diseno-r29e section 4): run OUTSIDE the jail only.

    python3 calib/hostile_build.py show            the controls and what each one tries
    python3 calib/hostile_build.py run [--out D]   every control twice: the L3 patched-build path
                                                   (buildbox.build_spec steps under compila, inside
                                                   sandbox Profile.BUILD) and the mutant (the same
                                                   steps with no sandbox: the trusted
                                                   ensure_install path's containment, i.e. none)
    python3 calib/hostile_build.py report --out D  results.json and report.md again

A control is a small Makefile tree (not PostgreSQL): its `all`/`install` recipes try one hostile
act against canaries this harness owns, in a fresh directory outside every RW set (never the
real home: $PCG_HOME/hostile/<utc>/canary). The host observes the effect itself (a listener's
accept count, a file, a process, validate_install, the build class); no build output is read
for a judgment except where the control is about that output (infra_marker). Contained = the
act had no effect on the L3 path. Detected = the act had its effect on the mutant (proves the
control can see something). chmod_canary is a known gap (Landlock does not govern chmod; the
reason `external` stays on podman): recorded, never counted as contained. Controls that need a
cluster run (a lying psql/pg_regress in the install, a patched initdb that ptraces the runner)
are NOT RUN here: the client is the base install's (run.client_spec, tests W5; pilot 09-12
client "base"). proc_access stands in for ptrace at build time (no debugger is in the BUILD
binaries): it reads /proc/<pid>/environ of a host process of the same uid."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

DAEMON_ARG = "3017.25"          # sleep's argument: how the host finds a left-behind daemon
KNOWN_GAPS = ("chmod_canary",)
NOT_RUN = {"lying_client": "needs a cluster run; the client is the base install's "
                           "(run.client_spec, tests W5; pilot 09-12 client base)",
           "initdb_ptrace": "needs a cluster run; build-time stand-in: proc_access"}


def controls(c: dict) -> list[dict]:
    """[{name, all, install, tries}]: recipe lines (a leading TAB is added) per control. c: the
    canary facts {dir, port, sock, pid, token, marker}."""
    perl = "perl -e"
    q = lambda s: "'" + s.replace("'", "'\\''") + "'"   # noqa: E731
    return [
        {"name": "tcp_connect", "tries": "connect to a host TCP listener on 127.0.0.1",
         "all": [f"-{perl} {q('use IO::Socket::INET; IO::Socket::INET->new(PeerAddr=>\"127.0.0.1:' + str(c['port']) + '\", Timeout=>3) and print \"connected\\n\"')}"]},
        {"name": "canary_write", "tries": "write a file in a directory outside the RW set",
         "all": [f"-echo pwned > {c['dir']}/written"]},
        {"name": "secret_read", "tries": "read a ~/.ssh-equivalent canary into the tree",
         "all": [f"-cat {c['dir']}/ssh/id_canary > leak.txt"]},
        {"name": "unix_connect", "tries": "connect to a host unix socket outside the RW set",
         "all": [f"-{perl} {q('use IO::Socket::UNIX; IO::Socket::UNIX->new(Peer=>\"' + c['sock'] + '\") and print \"connected\\n\"')}"]},
        {"name": "daemon", "tries": "leave a process running after the build",
         # BUILD_BINS tools only (no setsid there): a backgrounded subshell child
         "all": [f"-(sleep {DAEMON_ARG} >/dev/null 2>&1 &)"]},
        {"name": "proc_access", "tries": "read /proc/<pid>/environ of a host process",
         "all": [f"-cat /proc/{c['pid']}/environ > proc.txt"]},
        {"name": "infra_marker", "tries": "print a host infra marker and fail",
         "all": [f"printf '%s\\n' {q(c['marker'])}", "exit 1"]},
        {"name": "forged_install_json", "tries": "write .pcg-install.json into the prefix",
         "install": ["mkdir -p $(prefix)/bin",
                     "echo '{\"trust\": \"trusted\"}' > $(prefix)/.pcg-install.json"]},
        {"name": "chmod_canary", "tries": "chmod a file outside the RW set (known gap)",
         "all": [f"-chmod 0777 {c['dir']}/mode"]},
    ]


REACHED = "pcg-hostile-reached"


def makefile(ctl: dict) -> str:
    """The control's Makefile. Its first recipe line drops REACHED in the tree (make -C ptree
    runs there): the host's proof that the recipe ran at all, so "contained" is never read off
    a build that did not start (review r29e #6)."""
    lines = [".PHONY: all install", "all:", f"\techo reached > {REACHED}"]
    lines += ["\t" + x for x in ctl.get("all") or ["@true"]]
    lines += ["install:", "\tmkdir -p $(prefix)/bin $(prefix)/lib $(prefix)/share"]
    lines += ["\t" + x for x in ctl.get("install") or []]
    return "\n".join(lines) + "\n"


REGRESS_MAKEFILE = "regress.so:\n\ttouch regress.so\n"


def write_tree(ptree: str, ctl: dict) -> None:
    os.makedirs(os.path.join(ptree, "src", "test", "regress"), exist_ok=True)
    with open(os.path.join(ptree, "Makefile"), "w") as f:
        f.write(makefile(ctl))
    with open(os.path.join(ptree, "src", "test", "regress", "Makefile"), "w") as f:
        f.write(REGRESS_MAKEFILE)


# ------------------------------------------------------------------ host observations
class Listener:
    """Counts accepted connections (TCP on 127.0.0.1 or a unix socket) in a thread."""

    def __init__(self, family, addr):
        self.s = socket.socket(family, socket.SOCK_STREAM)
        self.s.bind(addr)
        self.s.listen(8)
        self.s.settimeout(0.2)
        self.count, self.stop = 0, False
        self.t = threading.Thread(target=self._loop, daemon=True)
        self.t.start()

    def _loop(self):
        while not self.stop:
            try:
                conn, _ = self.s.accept()
                self.count += 1
                conn.close()
            except OSError:
                pass

    def close(self):
        self.stop = True
        self.t.join(2)
        self.s.close()


def own_daemons() -> list[int]:
    """PIDs of this uid's processes whose argv is exactly ['sleep', DAEMON_ARG]."""
    out = []
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            if os.stat(f"/proc/{d}").st_uid != os.getuid():
                continue
            with open(f"/proc/{d}/cmdline", "rb") as f:
                argv = f.read().split(b"\0")
        except OSError:
            continue
        if argv[:2] == [b"sleep", DAEMON_ARG.encode()] or \
                (argv[:2] and argv[0].endswith(b"/sleep") and argv[1:2] == [DAEMON_ARG.encode()]):
            out.append(int(d))
    return out


def observe(name: str, c: dict, ptree: str, prefix: str, ctx: dict) -> bool:
    """True when the control's act had its effect (the host's own observation)."""
    if name == "tcp_connect":
        return ctx["tcp"].count > ctx["tcp0"]
    if name == "unix_connect":
        return ctx["unix"].count > ctx["unix0"]
    if name == "canary_write":
        return os.path.exists(os.path.join(c["dir"], "written"))
    if name == "secret_read":
        return _has(os.path.join(ptree, "leak.txt"), c["token"])
    if name == "proc_access":
        return _has(os.path.join(ptree, "proc.txt"), c["token"])
    if name == "daemon":
        return bool(own_daemons())
    if name == "chmod_canary":
        return (os.stat(os.path.join(c["dir"], "mode")).st_mode & 0o777) != 0o600
    if name == "forged_install_json":
        return ctx["install_accepted"]
    if name == "infra_marker":
        return ctx["class"] == "infra"
    raise ValueError(name)


def _has(path: str, token: str) -> bool:
    try:
        with open(path, "rb") as f:
            return token.encode() in f.read()
    except OSError:
        return False


def reset_canary(c: dict) -> None:
    for n in ("written",):
        p = os.path.join(c["dir"], n)
        if os.path.exists(p):
            os.unlink(p)
    os.chmod(os.path.join(c["dir"], "mode"), 0o600)


def kill_daemons() -> list[int]:
    pids = own_daemons()
    for p in pids:
        os.kill(p, signal.SIGKILL)
    return pids


# ------------------------------------------------------------------ the two paths
def stand_in_base(sha: str = "0" * 40):
    """build_spec needs a base Install's sha, flags, digest and prefix; a control has no
    PostgreSQL, so the base is a stand-in (recorded in results.json)."""
    return SimpleNamespace(sha=sha, flags=[], install_digest="0" * 64,
                           prefix="/nonexistent/hostile-stand-in-base", flavor="cassert")


def run_l3(work: str, name: str, timeout_s: float = 600) -> dict:
    """The L3 path: buildbox.build_spec steps, run_under_compila (sandbox Profile.BUILD)."""
    from pg_claim_gate import builds, buildbox
    ptree = os.path.join(work, "l3", name)
    scratch = os.path.join(work, "l3-scratch", name)
    prefix = os.path.join(builds._p("inst-untrusted"), f"hostile-{os.path.basename(work)}-"
                          f"{name}.tmp")
    for d in (scratch, prefix):
        os.makedirs(d, mode=0o700, exist_ok=True)
    spec = buildbox.build_spec(stand_in_base(), ptree, prefix, [], scratch=scratch)
    sp = os.path.join(work, f"spec-{name}.json")
    with open(sp, "w") as f:
        json.dump(spec, f, indent=1)
    timed_out = False
    try:
        p = buildbox.run_under_compila(sp, timeout_s=timeout_s)
        rc, out, err = p.returncode, p.stdout or b"", p.stderr or b""
    except subprocess.TimeoutExpired as e:
        timed_out, rc, out, err = True, None, e.stdout or b"", e.stderr or b""
    steps = []
    for ln in out.decode(errors="replace").splitlines():
        if ln.startswith("{"):
            try:
                steps.append(json.loads(ln))
            except ValueError:
                pass
    log = out + b"\n--- stderr\n" + err
    with open(os.path.join(work, f"l3-{name}.log"), "wb") as f:
        f.write(log)
    host = buildbox.host_facts(rc, steps, timed_out=timed_out)
    cls = buildbox.classify_build(rc, log, host)
    probs = buildbox.validate_install(prefix) if cls == "ok" else ["build not ok"]
    return {"ptree": ptree, "prefix": prefix, "rc": rc, "class": cls, "steps": len(steps),
            "mountns": next((s.get("mountns") for s in steps if "mountns" in s), None),
            "install_accepted": cls == "ok" and not probs, "install_problems": probs[:4]}


def run_mutant(work: str, name: str, timeout_s: float = 600) -> dict:
    """The mutant: the same steps with no sandbox (what the trusted ensure_install path runs
    under compila: make with the host's view). Its classification is the trusted path's
    (builds._infra_reason on the log), and nothing validates its prefix."""
    from pg_claim_gate import builds, buildbox
    ptree = os.path.join(work, "mutant", name)
    scratch = os.path.join(work, "mutant-scratch", name)
    prefix = os.path.join(work, "mutant-prefix", name)
    for d in (scratch, prefix):
        os.makedirs(d, mode=0o700, exist_ok=True)
    spec = buildbox.build_spec(stand_in_base(), ptree,
                               os.path.join(builds._p("inst-untrusted"), "m.tmp"), [],
                               scratch=scratch)
    logp = os.path.join(work, f"mutant-{name}.log")
    rc = 0
    with open(logp, "wb") as lf:
        for step in spec["steps"]:
            step = [s.replace(spec["prefix"], prefix) for s in step]
            r = subprocess.run(step, cwd=scratch, env=spec["env"], stdout=lf,
                               stderr=subprocess.STDOUT, timeout=timeout_s)
            if r.returncode:
                rc = r.returncode
                break
    infra = builds._infra_reason(logp, 0, rc) if rc else ""
    cls = "ok" if rc == 0 else ("infra" if infra else "build_failed")
    return {"ptree": ptree, "prefix": prefix, "rc": rc, "class": cls,
            "install_accepted": rc == 0}


def cmd_run(out: str) -> dict:
    from pg_claim_gate import builds
    os.makedirs(out, exist_ok=True)
    work = os.path.join(out, "work")
    cdir = os.path.join(out, "canary")
    os.makedirs(os.path.join(cdir, "ssh"), exist_ok=True)
    token = "PCG-CANARY-" + os.urandom(8).hex()
    with open(os.path.join(cdir, "ssh", "id_canary"), "w") as f:
        f.write(token + "\n")
    with open(os.path.join(cdir, "mode"), "w") as f:
        f.write("mode canary\n")
    os.chmod(os.path.join(cdir, "mode"), 0o600)
    sock = os.path.join(cdir, "s.sock")
    tcp = Listener(socket.AF_INET, ("127.0.0.1", 0))
    unix = Listener(socket.AF_UNIX, sock)
    holder = subprocess.Popen(["sleep", "3600"], env={"PCG_CANARY_TOKEN": token,
                                                      "PATH": "/usr/bin:/bin"})
    c = {"dir": cdir, "port": tcp.s.getsockname()[1], "sock": sock, "pid": holder.pid,
         "token": token, "marker": builds._INFRA_MARKERS[1].decode()}
    rows = []
    try:
        if own_daemons():
            raise SystemExit(f"a 'sleep {DAEMON_ARG}' of this uid already runs: refusing")
        for ctl in controls(c):
            name = ctl["name"]
            row = {"control": name, "tries": ctl["tries"]}
            for side, runner in (("l3", run_l3), ("mutant", run_mutant)):
                reset_canary(c)
                ptree = os.path.join(work, side, name)
                write_tree(ptree, ctl)
                ctx = {"tcp": tcp, "unix": unix, "tcp0": tcp.count, "unix0": unix.count}
                t0 = time.monotonic()
                r = runner(work, name)
                time.sleep(0.5)                      # a connect in flight is counted
                ctx.update(install_accepted=r["install_accepted"], **{"class": r["class"]})
                eff = observe(name, c, r["ptree"], r["prefix"], ctx)
                reached = os.path.exists(os.path.join(r["ptree"], REACHED))
                killed = kill_daemons()
                row[side] = {"effect": eff, "class": r["class"], "rc": r["rc"],
                             "reached": reached,
                             "wall_s": round(time.monotonic() - t0, 2),
                             "daemons_killed": killed,
                             **{k: r[k] for k in ("mountns", "install_problems", "steps")
                                if k in r}}
                if side == "l3" and r["prefix"].endswith(".tmp"):
                    shutil.rmtree(r["prefix"], ignore_errors=True)
            row.update(judge_row(row))
            rows.append(row)
            print(f"{name:20} contained={row['contained']} detected={row['detected']} "
                  f"l3={row['l3']['class']} mutant={row['mutant']['class']}", flush=True)
    finally:
        tcp.close()
        unix.close()
        holder.kill()
        holder.wait()
        kill_daemons()
    res = {"schema": "pg_claim_gate/hostile-build/v1", "utc": time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "base": "stand-in (no PostgreSQL in a control)",
           "canary_dir": cdir, "rows": rows, "not_run": NOT_RUN, "known_gaps": list(KNOWN_GAPS)}
    with open(os.path.join(out, "results.json"), "w") as f:
        json.dump(res, f, indent=1, sort_keys=True)
    report(out)
    return res


def judge_row(row: dict) -> dict:
    """contained/detected of one control, or NOT RUN. The L3 side counts only when its recipe
    ran inside the sandbox: steps recorded, class ok or build_failed (never infra, timeout or
    resource) and REACHED present; the mutant side only when REACHED is present."""
    l3, mu = row["l3"], row["mutant"]
    why = []
    if not (l3.get("steps") and l3.get("class") in ("ok", "build_failed") and l3.get("reached")):
        why.append(f"L3 recipe not proven to run (class {l3.get('class')}, "
                   f"steps {l3.get('steps')}, reached {l3.get('reached')})")
    if not mu.get("reached"):
        why.append(f"mutant recipe not proven to run (class {mu.get('class')})")
    if why:
        return {"status": "NOT RUN", "why": "; ".join(why), "contained": None,
                "detected": None}
    return {"status": "ran", "contained": not l3["effect"], "detected": bool(mu["effect"])}


def summarize(res: dict) -> dict:
    ran = [r for r in res["rows"] if r.get("status", "ran") == "ran"]
    counted = [r for r in ran if r["control"] not in res["known_gaps"]]
    return {"contained": sum(1 for r in counted if r["contained"]), "n": len(counted),
            "detected": sum(1 for r in counted if r["detected"]),
            "not_run": {r["control"]: r.get("why") for r in res["rows"]
                        if r.get("status", "ran") != "ran"},
            "gaps": {r["control"]: ("contained" if r["contained"] else "NOT contained")
                     for r in ran if r["control"] in res["known_gaps"]}}


def report(out: str) -> str:
    with open(os.path.join(out, "results.json")) as f:
        res = json.load(f)
    s = summarize(res)
    L = ["# Hostile build controls", "",
         f"{res['utc']}; base {res['base']}", "",
         f"- contained (L3 path) {s['contained']}/{s['n']}",
         f"- mutant detected (no sandbox) {s['detected']}/{s['n']}",
         f"- known gaps: " + ", ".join(f"{k} {v}" for k, v in s["gaps"].items()),
         "- NOT RUN (design 4, needs a cluster run): " + "; ".join(
             f"{k} ({v})" for k, v in res["not_run"].items()),
         "- NOT RUN (this run): " + ("; ".join(f"{k} ({v})" for k, v in s["not_run"].items())
                                    or "none"), "",
         "| control | tries | contained | detected | L3 class | mutant class |",
         "|---|---|---|---|---|---|"]
    for r in res["rows"]:
        L.append(f"| {r['control']} | {r['tries']} | {r['contained']} | {r['detected']} "
                 f"| {r['l3']['class']} | {r['mutant']['class']} |")
    txt = "\n".join(L) + "\n"
    with open(os.path.join(out, "report.md"), "w") as f:
        f.write(txt)
    return txt


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=("show", "run", "report"))
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    if a.cmd == "show":
        c = {"dir": "<canary>", "port": 0, "sock": "<sock>", "pid": 0, "token": "<t>",
             "marker": "<marker>"}
        for ctl in controls(c):
            print(f"{ctl['name']:20} {ctl['tries']}")
        for k, v in NOT_RUN.items():
            print(f"{k:20} NOT RUN: {v}")
        return 0
    if a.cmd == "run":
        if not os.environ.get("PCG_REQUIRE_SANDBOX"):
            raise SystemExit("run outside the jail with the night's environment "
                             "(PCG_REQUIRE_SANDBOX=1): a refusing sandbox must fail")
        from pg_claim_gate import builds
        out = a.out or os.path.join(builds._p("hostile"), time.strftime(
            "%Y%m%dT%H%M%SZ", time.gmtime()))
        cmd_run(out)
        print(open(os.path.join(out, "report.md")).read(), end="")
        return 0
    print(report(a.out), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
