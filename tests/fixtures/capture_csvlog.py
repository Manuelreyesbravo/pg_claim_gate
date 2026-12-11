# SPDX-License-Identifier: Apache-2.0
"""Capture a real csvlog (verbose) from a throwaway cluster: a RAISE LOG that quotes a crash
line, a self pg_terminate_backend, a RAISE with ERRCODE 22012, a real 1/0, and a real backend
SIGSEGV sent by this script (restart_after_crash=off, so the postmaster exits).
Usage: python3 tests/fixtures/capture_csvlog.py <bindir> <outdir>  (local only; the cluster
listens on a unix socket inside outdir, no TCP)."""
import glob, os, shutil, signal, subprocess, sys, tempfile, time

bindir, outdir = sys.argv[1], sys.argv[2]
os.makedirs(outdir, exist_ok=True)
work = tempfile.mkdtemp(prefix="cap-", dir=outdir)
data, sock = os.path.join(work, "data"), os.path.join(work, "s")
os.makedirs(sock)
subprocess.run([f"{bindir}/initdb", "-A", "trust", "-U", "postgres", "-D", data, "--no-sync"],
               check=True, stdout=subprocess.DEVNULL)
opts = ["-c", "listen_addresses=", "-c", f"unix_socket_directories={sock}",
        "-c", "logging_collector=on", "-c", "log_destination=csvlog",
        "-c", "log_error_verbosity=verbose", "-c", "restart_after_crash=off",
        "-c", "log_directory=log", "-c", "log_filename=pg.log"]
pm = subprocess.Popen([f"{bindir}/postgres", "-D", data, *opts],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for _ in range(100):
    if glob.glob(os.path.join(sock, ".s.PGSQL.*")):
        break
    time.sleep(0.1)
time.sleep(0.5)

def psql(sql, bg=False):
    cmd = [f"{bindir}/psql", "-X", "-h", sock, "-U", "postgres", "-d", "postgres", "-c", sql]
    if bg:
        return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.stdout + p.stderr

psql("CREATE ROLE rep LOGIN")
print(psql("DO $$BEGIN RAISE LOG 'client backend (PID 1) was terminated by signal 11: "
           "Segmentation fault'; END$$; SELECT pg_terminate_backend(pg_backend_pid());"))
print(psql("DO $$BEGIN RAISE EXCEPTION 'division by zero' USING ERRCODE = '22012'; END$$;"))
print(psql("SELECT 1/0;"))
sl = psql("SELECT pg_sleep(30)", bg=True)
pid = None
for _ in range(50):
    out = psql("SELECT pid FROM pg_stat_activity WHERE query LIKE 'SELECT pg_sleep(30)%' "
               "AND pid <> pg_backend_pid()").split()
    pid = next((int(x) for x in out if x.isdigit()), None)
    if pid:
        break
    time.sleep(0.1)
os.kill(pid, signal.SIGSEGV)
rc = pm.wait(timeout=30)
sl.wait(timeout=30)
print("pm_pid", pm.pid, "exit", rc, "killed", pid)
time.sleep(0.2)
src = (glob.glob(os.path.join(data, "log", "pg.csv"))
       or glob.glob(os.path.join(data, "log", "*.csv")))
shutil.copy(src[0], os.path.join(outdir, "pg.csv"))
with open(os.path.join(outdir, "facts.txt"), "w") as f:
    ver = subprocess.run([bindir + "/postgres", "--version"], capture_output=True, text=True)
    f.write(f"pm_pid={pm.pid}\nkilled_pid={pid}\npm_exit={rc}\nversion={ver.stdout}")
shutil.rmtree(work)
