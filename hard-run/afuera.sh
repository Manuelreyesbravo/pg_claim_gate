#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
#
# afuera.sh: the out-of-jail kit for pg_claim_gate. Run it from a normal terminal on a host
# where the hardened sandbox can build its mount layer. See hard-run/README.md.
#
#   hard-run/afuera.sh nice                    step 0: the host's nice state (read only); exit 1
#                                              and the renice hint when the kit would starve
#   hard-run/afuera.sh dry-run [opts]          list every step and command; runs nothing
#   hard-run/afuera.sh preflight [opts]        host checks only; exit 3 if any fails
#   hard-run/afuera.sh start [opts]            preflight in the foreground, then the whole run
#                                              detached (setsid + nohup) into STAMP/kit.log
#   hard-run/afuera.sh run [opts]              the same run in the foreground
#   hard-run/afuera.sh resume [STAMP] [opts]   continue a stamp (default: the latest one that
#                                              has not finished); finished steps are skipped,
#                                              calibration runners skip finished cases
#   hard-run/afuera.sh status [STAMP]          step states and the log tail
#   hard-run/afuera.sh stop [STAMP]            stop that run (its own PIDs only)
#   hard-run/afuera.sh summary [STAMP]         rewrite STAMP/summary.txt
#   hard-run/afuera.sh check-manifest          is the tree the one this kit was written for?
#   hard-run/afuera.sh refresh-manifest        record the current tree as the kit's tree
#
# Options: --stamp S (a run directory name), --podman (also the opt-in podman live tests;
# needs PCG_IMAGE), --only GLOB (only steps whose id matches), --redo GLOB (run matching steps
# again even if finished). Every command also takes a leading '--' (afuera.sh --dry-run is
# afuera.sh dry-run). Round 8 removed --allow-memfd-noexec-unset: no preflight FAIL can be
# accepted; vm.memfd_noexec is INFO (only the global root may write it) and exec_guard probes
# the seccomp rule that is the guard, inside the sandbox.
set -euo pipefail
umask 077

SELF=$(readlink -f -- "${BASH_SOURCE[0]}")
KIT_DIR=$(dirname -- "$SELF")
ROOT=$(dirname -- "$KIT_DIR")
KIT="$KIT_DIR/kit.py"
MANIFEST="$KIT_DIR/tree.sha256"
RUNS_BASE=${PCG_AFUERA_RUNS:-$HOME/lab-pg/report-gate/hard/afuera-runs}
E1_K1=${PCG_E1_K1:-$HOME/lab-pg/report-gate/hard/calib/k1e1/results.json}
E1_K3=${PCG_E1_K3:-$HOME/lab-pg/report-gate/hard/calib/k3e1/results.json}
MIN_FREE_GIB=${PCG_AFUERA_MIN_FREE_GIB:-40}
# round 14 (NEW-A13-1, NEW-R13-3): every Python this script starts runs isolated and writes
# no bytecode into the tree it runs or checks (-I ignores PYTHONDONTWRITEBYTECODE, so -B too;
# -u because -I also ignores PYTHONUNBUFFERED); children that inherit the environment get it below.
PY=(python3 -I -B -u)
export PYTHONDONTWRITEBYTECODE=1
SELFTEST=0
[[ ${AFUERA_SELFTEST:-0} == 1 ]] && SELFTEST=1

CMD=${1:-help}
[[ $# -gt 0 ]] && shift
case "$CMD" in      # '--dry-run' is 'dry-run' (and so on); -h/--help stays help
    -h|--help) CMD=help ;;
    --?*) CMD=${CMD#--} ;;
esac
INTERNAL_STEP=()
if [[ $CMD == _step ]]; then      # internal: _step STAMPDIR ID, run by run_kit
    INTERNAL_STEP=("${1:?}" "${2:?}"); shift 2
fi
STAMP=""
PODMAN=0
ONLY=""
REDO=""
DRY=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --stamp) STAMP=${2:?--stamp needs a value}; shift 2 ;;
        --podman) PODMAN=1; shift ;;
        --only) ONLY=${2:?--only needs a glob}; shift 2 ;;
        --redo) REDO=${2:?--redo needs a glob}; shift 2 ;;
        --allow-memfd-noexec-unset)
            echo "afuera.sh: --allow-memfd-noexec-unset was removed in round 8: memfd_noexec is" \
                "INFO now and exec_guard must PASS (see hard-run/README.md)" >&2; exit 2 ;;
        -h|--help) CMD=help; shift ;;
        -*) echo "afuera.sh: unknown option $1" >&2; exit 2 ;;
        *) [[ -z $STAMP ]] || { echo "afuera.sh: extra argument $1" >&2; exit 2; }
           STAMP=$1; shift ;;
    esac
done
if [[ -n $STAMP && ! $STAMP =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo "afuera.sh: bad stamp name '$STAMP'" >&2; exit 2
fi

# gmatch STRING GLOB: shell glob match (ONLY and REDO are globs)
# shellcheck disable=SC2254  # the pattern is a glob on purpose
gmatch() { case "$1" in $2) return 0 ;; *) return 1 ;; esac; }

# stamp directory names under RUNS_BASE, newest first (preflight-* dirs are not stamps)
stamps() {
    local d
    for d in "$RUNS_BASE"/*/; do
        [[ -d $d ]] || continue
        d=$(basename "$d")
        [[ $d == preflight-* ]] || printf '%s\n' "$d"
    done | sort -r
}

say() { printf '[afuera %s] %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
die() { printf 'afuera.sh: %s\n' "$*" >&2; exit "${2:-1}"; }

# ---------------------------------------------------------------- environment of every step
setup_env() {
    export PCG_REQUIRE_SANDBOX=1                     # a refusing sandbox fails, never skips
    export PCG_HOME=${PCG_HOME:-$HOME/lab-pg/report-gate}
    export PCG_PG_ORIGIN=${PCG_PG_ORIGIN:-$HOME/Proyectos/postgresql}
    export PCG_TEST_PGBIN=${PCG_TEST_PGBIN:-$HOME/pg19/bin}
    export PCG_VERDICT_KEY=${PCG_VERDICT_KEY:-$HOME/.config/pg_claim_gate/verdict.key}
    export PCG_K1_REBUILD=1                          # offline: reads the local clone (~20 s)
    export PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
    export GIT_ALLOW_PROTOCOL=file                   # git may read local repositories only
    export GIT_TERMINAL_PROMPT=0
    unset PCG_SANDBOX                                # the default backend, never a stand-in
    if [[ $PODMAN == 1 ]]; then
        export PCG_TEST_PODMAN=1
        [[ -n ${PCG_IMAGE:-} ]] || die "--podman needs PCG_IMAGE=<image>"
    else
        unset PCG_TEST_PODMAN PCG_IMAGE              # podman is opt-in only
    fi
}

q() { local s; s=$(printf '%q ' "$@"); printf '%s' "${s% }"; }

# x CMD...: run, or under dry-run print. xo FILE CMD...: the same with stdout+stderr to FILE.
x() {
    if [[ $DRY == 1 ]]; then printf '      %s\n' "$(q "$@")"; else (cd "$ROOT" && "$@"); fi
}
xo() {
    local f=$1; shift
    if [[ $DRY == 1 ]]; then printf '      %s > %s 2>&1\n' "$(q "$@")" "$(q "$f")"
    else (cd "$ROOT" && "$@") > "$f" 2>&1; fi
}

# ---------------------------------------------------------------- the plan
SUITE_MODULES=()
load_modules() {
    local f m
    SUITE_MODULES=()
    for f in "$ROOT"/tests/test_*.py; do
        m=$(basename "$f" .py)
        [[ $m == test_capability_negatives ]] && continue   # its own step (calib/seal.py)
        SUITE_MODULES+=("$m")
    done
}

# Every BLOCKED_OUTSIDE_JAIL test of the fix state, plus the live suites it names. Each must
# PASS outside the jail; a skip is a failure here. Round 16 (F9): HybridLive is listed test by
# test, its 7 live tests only; its HYBRID-only method stays in kit.py KNOWN_NOT_RUN.
blocked_ids() {
    cat <<'IDS'
tests.test_r3_sandbox.FullSandbox
tests.test_sandbox.HostContainment.test_cannot_connect_host_unix_socket
tests.test_sandbox.HostContainment.test_written_so_cannot_map_exec
tests.test_sandbox.HostContainment.test_proc_shows_only_sandbox_pids
tests.test_sandbox.HostContainment.test_hidden_dir_fill_hits_cap
tests.test_sandbox.HostContainment.test_net_control_selftest
tests.test_sandbox.HostContainment
tests.test_sandbox.NegativeControls
tests.test_lockdown
tests.test_r3_runner.Outside.test_x20_native_code_is_contained
tests.test_r3_runner.HybridLive.test_x01_hostile_name_live
tests.test_r3_runner.HybridLive.test_x02_pl_forged_location_live
tests.test_r3_runner.HybridLive.test_x04_alter_role_and_database_set_live
tests.test_r3_runner.HybridLive.test_x06_session_guc_does_not_reach_sides_live
tests.test_r3_runner.HybridLive.test_x07_printed_words_and_real_loss_live
tests.test_r3_runner.HybridLive.test_x14_guard_hole_still_cannot_open_a_postgres_session_live
tests.test_r3_runner.HybridLive.test_x21_wrap_breakout_live
tests.test_runner
tests.test_r3_oracles.X10LiveTmpfsCap.test_x10_tmpfs_cap_fill_is_resource_not_crash
tests.test_oracles
tests.test_verify
tests.test_r4_integ.FullSandboxR4
tests.test_capability_negatives.SandboxNegative
tests.test_r9_outside.FromNoNewPrivsZero
IDS
    [[ $PODMAN == 1 ]] && echo tests.test_r3_sandbox.PodmanLive
    return 0
}

# id <TAB> timeout seconds
plan() {
    local m s
    if [[ $SELFTEST == 1 ]]; then      # the kit's own machinery only (see 'selftest')
        printf 'selftest.ok\t60\nselftest.fail\t60\nselftest.slow\t3\n'
        printf 'selftest.flaky\t60\nselftest.hang\t600\n'
        return 0
    fi
    load_modules
    for m in "${SUITE_MODULES[@]}"; do printf 'suite.%s\t14400\n' "$m"; done
    printf 'negatives\t28800\n'
    printf 'expect.blocked\t600\n'
    printf 'calib.k1.all\t259200\n'
    printf 'calib.k1h.all\t172800\ncalib.k1h.report\t1800\n'
    printf 'calib.k3.all\t259200\ncalib.k3.report\t1800\n'
    printf 'calib.k1.matrix\t172800\n'
    printf 'late.test_builds\t3600\n'
    printf 'calib.k1.report\t1800\n'
    for s in k3forge k3steer kcrash kerror; do
        printf 'calib.%s.all\t172800\ncalib.%s.report\t1800\n' "$s" "$s"
    done
    printf 'reports.recal-k1k3\t1800\nreports.recal-new\t1800\n'
    printf 'reports.results-txt\t1800\nreports.seal-check\t1800\n'
}

# kset_flag SET: the K3 attacker sets (k3forge, k3steer) hold claims with absent or partial
# provenance, which every calibration runner refuses (contract 1). They measure the oracles and
# the steering guard, not provenance, so the kit runs them under the explicit, recorded
# --calib-unsourced-ok (contract 7: options.calib_unsourced_ok in every verdict.json). Without
# it every row is refused and the set checks nothing. The truth sets never get it.
kset_flag() {
    case "$1" in
        k3forge|k3steer) echo --calib-unsourced-ok ;;
        *) : ;;
    esac
}

# step_body STAMPDIR ID: the commands of one step (also printed by dry-run)
step_body() {
    local S=$1 id=$2 R="$1/runs" T="$1/tests" P="$1/reports"
    local -a sets=() fl=()
    local s
    if [[ $SELFTEST == 1 && $id != selftest.* ]] || [[ $SELFTEST != 1 && $id == selftest.* ]]
    then
        die "step $id is not allowed in this mode (selftest=$SELFTEST)"
    fi
    case "$id" in
        selftest.ok) x echo "selftest ok" ;;
        selftest.fail) x sh -c 'echo failing on purpose; exit 7' ;;
        selftest.slow) x sleep 30 ;;
        selftest.flaky)
            if [[ -f $S/flaky.once ]]; then x echo "second attempt passes"
            else : > "$S/flaky.once"; x sh -c 'echo first attempt fails; exit 1'; fi ;;
        selftest.hang)
            if [[ ${AFUERA_SELFTEST_HANG:-0} == 1 ]]; then
                # shellcheck disable=SC2016  # expands in the inner sh
                x sh -c 'sleep 300 & echo "$!" > "$1/hang.child"; wait' sh "$S"
            else x echo "no hang requested"; fi ;;
        suite.*)
            x "${PY[@]}" "$KIT" unit "$T/$id.json" "tests.${id#suite.}" ;;
        negatives)
            # the capability negatives with both opt-ins, as calib/seal.py negatives runs them,
            # recorded per test; then the per-class record seal.py check and recal_report read
            # (seal.py's own driver loses the test ids after the run: see README)
            # round 16 (B6): their artifacts (results, variants, install copy) go inside the
            # stamp (PCG_NEG_HOME), never a shared folder that mixes runs
            x env PCG_NEGATIVES_HOST=1 PCG_NEGATIVES_K1=1 PCG_NEG_HOME="$S/neg" \
                "${PY[@]}" "$KIT" unit "$T/negatives.json" \
                tests.test_capability_negatives
            x "${PY[@]}" "$KIT" unit2seal "$T/negatives.json" "$S/neg/negatives.seal.json" ;;
        expect.blocked)
            mapfile -t ids < <(blocked_ids)
            x "${PY[@]}" "$KIT" expect "$S/expect.json" "$T" "${ids[@]}" ;;
        calib.k1.all)
            x "${PY[@]}" calib/k1_run.py all --round 1 --runs-dir "$R/k1" --results-dir "$R/k1" ;;
        calib.k1.matrix)
            x "${PY[@]}" calib/k1_run.py matrix --runs-dir "$R/k1" --results-dir "$R/k1" ;;
        calib.k1.report)
            x "${PY[@]}" calib/k1_run.py report --runs-dir "$R/k1" --results-dir "$R/k1" ;;
        calib.k3.all)
            # every K3 mutant has partial provenance (source.kind mutant): K3 measures the
            # attribution rule, not provenance, so it runs under the explicit, recorded flag
            # (contract 7; recorded in every verdict.json and the report header)
            x "${PY[@]}" calib/k3_run.py all --runs-dir "$R/k3" --results-dir "$R/k3" \
                --calib-unsourced-ok ;;
        calib.k3.report)
            x "${PY[@]}" calib/k3_run.py report --runs-dir "$R/k3" --results-dir "$R/k3" \
                --calib-unsourced-ok ;;
        late.test_builds)
            # needs an install of master's tip, which calib.k1.matrix has just built
            x "${PY[@]}" "$KIT" unit "$T/late.test_builds.json" tests.test_builds.CachedInstall ;;
        calib.*.all)
            s=${id#calib.}; s=${s%.all}
            mapfile -t fl < <(kset_flag "$s")
            x "${PY[@]}" calib/kset_run.py "$s" all --runs-dir "$R/$s" "${fl[@]}" ;;
        calib.*.report)
            s=${id#calib.}; s=${s%.report}
            mapfile -t fl < <(kset_flag "$s")
            x "${PY[@]}" calib/kset_run.py "$s" report --runs-dir "$R/$s" --results-dir "$R/$s" \
                "${fl[@]}" ;;
        reports.recal-k1k3)
            local -a a=(--k1 "$R/k1/results.json" --k3 "$R/k3/results.json"
                        --k1-e1 "$E1_K1" --k3-e1 "$E1_K3")
            x "${PY[@]}" calib/recal_report.py k1k3 "${a[@]}" --out "$P/report-k1k3.md"
            xo "$P/report-k1k3.md.check" "${PY[@]}" calib/recal_report.py check \
                "$P/report-k1k3.md" \
                k1k3 "${a[@]}" || true ;;
        reports.recal-new)
            local -a a=(--runs-root "$R" --negatives "$S/neg/negatives.seal.json")
            x "${PY[@]}" calib/recal_report.py new "${a[@]}" --out "$P/report-new.md"
            xo "$P/report-new.md.check" "${PY[@]}" calib/recal_report.py check "$P/report-new.md" \
                new "${a[@]}" || true ;;
        reports.results-txt)
            for s in k1h kcrash kerror k3forge k3steer; do
                sets+=(--set "$s=$R/$s/results.json")
            done
            x "${PY[@]}" calib/results_txt.py render --k1 "$R/k1/results.json" \
                --k3 "$R/k3/results.json" "${sets[@]}" --out "$P/results.txt"
            xo "$P/results.txt.check" "${PY[@]}" calib/results_txt.py check "$P/results.txt" \
                --k1 "$R/k1/results.json" --k3 "$R/k3/results.json" "${sets[@]}" || true ;;
        reports.seal-check)
            for s in k1h kcrash kerror k3forge k3steer; do
                sets+=(--set "$s=$R/$s/results.json")
            done
            # round 16 (B6): its exit status is the step's: NOT SEALABLE fails this step
            xo "$P/seal-check.txt" "${PY[@]}" calib/seal.py check \
                --negatives "$S/neg/negatives.seal.json" --results-txt "$P/results.txt" \
                --k1-oracle "$S/neg/results/k1_oracle/summary.json" \
                --k1 "$R/k1/results.json" --k3 "$R/k3/results.json" "${sets[@]}" ;;
        *) die "no such step: $id" ;;
    esac
}

# ---------------------------------------------------------------- preflight
PF_FAIL=()
pf() {   # pf STATUS NAME DETAIL...
    local detail="${*:3}"
    printf '%-7s %-22s %s\n' "$1" "$2" "$detail"
    [[ -n ${PF_TSV:-} ]] && printf '%s\t%s\t%s\n' "$1" "$2" "$detail" >> "$PF_TSV"
    [[ $1 == FAIL ]] && PF_FAIL+=("$2")
    return 0
}
one_line() { tr '\n' ' ' | sed 's/  */ /g; s/ $//' | cut -c1-300; }

# selfcheck_items DIR: pf lines from pg_claim_gate/selfcheck.py; an item it did not report
# (crash, timeout) is a FAIL
selfcheck_items() {
    local pfd=$1 out rc st item det seen=" " nice_arg=()
    [[ " ${PF_FAIL[*]} " == *" host_nice "* ]] && nice_arg=(--nice-failed)
    set +e
    out=$(cd "$ROOT" && timeout 300 "${PY[@]}" -I pg_claim_gate/selfcheck.py "$pfd" \
        "${nice_arg[@]}" 2> "$pfd/selfcheck.stderr"); rc=$?
    set -e
    while IFS=$'\t' read -r st item det; do
        [[ $st =~ ^(PASS|FAIL|INFO)$ ]] || continue
        pf "$st" "$item" "$det"
        seen+="$item "
    done <<< "$out"
    for item in sandbox_selfrun exec_guard; do
        [[ $seen == *" $item "* ]] ||
            pf FAIL "$item" "selfcheck.py gave no verdict (rc $rc): $(one_line \
                < "$pfd/selfcheck.stderr")"
    done
}

preflight() {   # preflight DIR: writes DIR/preflight.tsv; returns 3 if any check fails
    local d=$1 out rc abi gib nnp
    PF_FAIL=()
    mkdir -p "$d/pf"
    PF_TSV="$d/preflight.tsv"; : > "$PF_TSV"
    say "preflight"                  # round 16 (B6): no host name (it resolved to a LAN address)
    # step 0: the nice state first (R3-F10 reniced the session to 19); read only
    set +e
    out=$("${PY[@]}" "$KIT" nice 2>&1); rc=$?
    set -e
    printf '%s\n' "$out" > "$d/pf/host_nice.txt"
    local nice_line
    nice_line=$(head -n2 <<< "$out" | sed 's/^host nice: //' | paste -sd ';' | sed 's/;/; /g')
    if [[ $rc == 0 ]]; then
        pf PASS host_nice "$nice_line"
    else
        pf FAIL host_nice "$nice_line"
        sed -n '3,$p' <<< "$out" | sed 's/^/        /'
    fi
    pf INFO kernel "$(uname -srvm)"
    nnp=$(awk '/^NoNewPrivs:/ {print $2}' /proc/self/status)
    pf INFO no_new_privs "NoNewPrivs=$nnp (1 is normal under a service or an agent jail)"

    if out=$(cd "$ROOT" && timeout 30 "${PY[@]}" -I -c 'import sys; sys.path.insert(0, ".")
from pg_claim_gate import sandbox; print(sandbox.landlock_abi())' 2>&1); then
        abi=$out
    else
        abi=0
    fi
    if [[ $abi =~ ^[0-9]+$ ]] && (( abi >= 9 )); then
        pf PASS landlock_abi "ABI $abi (>= 9 required; UDP rights need >= 10)"
    else
        pf FAIL landlock_abi "ABI '$(printf '%s' "$out" | one_line)': the sandbox refuses ABI < 9"
    fi

    set +e
    out=$(timeout 30 unshare --user --map-root-user cat /proc/self/uid_map 2>&1); rc=$?
    set -e
    if [[ $rc == 0 && $(awk '{print $1; exit}' <<< "$out") == 0 ]]; then
        pf PASS userns_uid_map "uid_map written: $(printf '%s' "$out" | one_line)"
    else
        pf FAIL userns_uid_map "rc $rc: $(printf '%s' "$out" | one_line)"
    fi

    mkdir -p "$d/pf/mnt"
    set +e
    # shellcheck disable=SC2016  # $1 expands in the inner sh
    out=$(timeout 30 unshare --user --map-root-user --mount sh -c \
        'mount -t tmpfs -o size=1m,noexec,nosuid,nodev pcgpre "$1" &&
         grep " $1 " /proc/self/mounts' \
        sh "$d/pf/mnt" 2>&1); rc=$?
    set -e
    if [[ $rc == 0 && $out == *tmpfs*noexec* ]]; then
        pf PASS mount_ns "private tmpfs mounted noexec,size=1m in a new mount ns"
    else
        pf FAIL mount_ns "rc $rc: $(printf '%s' "$out" | one_line)"
    fi

    # The real thing (round 8, pg_claim_gate/selfcheck.py): a trivial run of the hardened
    # sandbox (sandbox_selfrun; on a FAIL the limit that fired, configured and observed) and
    # the D-X12 probe inside it (exec_guard: memfd_create ENOSYS for every flag, execveat
    # EPERM, a plain execve still runs). vm.memfd_noexec is INFO: only the global root may
    # write it. Details: pf/sandbox_selfrun.{txt,json}, pf/exec_guard.{txt,json}.
    selfcheck_items "$d/pf"

    if command -v compila > /dev/null; then
        pf PASS compila "$(command -v compila) (builds.py runs make -j8 through it, 2 slots)"
    else
        pf FAIL compila "compila is not on PATH: builds.py needs it"
    fi
    if "${PY[@]}" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2> /dev/null; then
        pf PASS python "$("${PY[@]}" -V 2>&1)"
    else
        pf FAIL python "python3 >= 3.11 needed"
    fi
    if [[ -x $PCG_TEST_PGBIN/postgres && -x $PCG_TEST_PGBIN/initdb ]]; then
        pf PASS test_pgbin "$PCG_TEST_PGBIN"
    else
        pf FAIL test_pgbin "no postgres/initdb under PCG_TEST_PGBIN=$PCG_TEST_PGBIN"
    fi
    if git -C "$PCG_PG_ORIGIN" rev-parse --git-dir > /dev/null 2>&1; then
        pf PASS pg_origin "$PCG_PG_ORIGIN (read only; nothing is fetched)"
    else
        pf FAIL pg_origin "PCG_PG_ORIGIN=$PCG_PG_ORIGIN is not a git repository"
    fi
    if [[ -r $E1_K1 && -r $E1_K3 ]]; then
        pf PASS e1_baseline "$E1_K1, $E1_K3"
    else
        pf FAIL e1_baseline "missing E1 baseline results ($E1_K1 or $E1_K3)"
    fi
    local kd; kd=$(dirname -- "$PCG_VERDICT_KEY")
    if mkdir -p "$kd" 2> /dev/null && [[ -w $kd ]]; then
        pf PASS verdict_key "$PCG_VERDICT_KEY (dir writable; verdicts are signed)"
    else
        pf FAIL verdict_key "cannot write $kd: verdicts would be unsigned"
    fi
    mkdir -p "$RUNS_BASE"
    gib=$(df -Pk "$RUNS_BASE" | awk 'NR==2 {print int($4 / 1048576)}')
    if (( gib >= MIN_FREE_GIB )); then
        pf PASS disk_free "$gib GiB free under $RUNS_BASE (>= $MIN_FREE_GIB)"
    else
        pf FAIL disk_free "$gib GiB free under $RUNS_BASE (< $MIN_FREE_GIB)"
    fi
    if [[ $PODMAN == 1 ]]; then
        if command -v podman > /dev/null; then
            pf PASS podman "opt-in: PCG_IMAGE=$PCG_IMAGE ($(command -v podman), not invoked here)"
        else
            pf FAIL podman "--podman given but podman is not on PATH"
        fi
    else
        pf INFO podman "off (opt-in with --podman): PodmanLive stays NOT RUN"
    fi
    local f; local -a left=()
    for f in "${PF_FAIL[@]}"; do [[ -n $f ]] && left+=("$f"); done
    if (( ${#left[@]} )); then
        echo
        echo "PREFLIGHT FAILED: ${left[*]}"
        echo "Nothing was run. Details: $d/preflight.tsv"
        if [[ " ${left[*]} " == *" host_nice "* ]]; then
            echo "host_nice: the kit would run starved; run 'sudo renice -n 0 -u $(id -un)'"
            echo "(or log out and back in) and run the preflight again."
        fi
        if [[ " ${left[*]} " != " host_nice " ]]; then
            echo "This host cannot run the hardened sandbox as it must run (P4: a mount step"
            echo "that is impossible is setup_error, never a downgrade). Inside an agent jail"
            echo "(Landlock + seccomp + NoNewPrivs) uid_map and mount(2) are refused: run this"
            echo "kit from a normal terminal."
        fi
        return 3
    fi
    say "preflight passed"
    return 0
}

# ---------------------------------------------------------------- manifest
manifest_or_die() {   # refuse to run on a tree this kit was not written for
    local out
    if ! out=$("${PY[@]}" "$KIT" manifest check "$ROOT" "$MANIFEST" 2>&1); then
        printf '%s\n' "$out" >&2
        cat >&2 <<MSG

REFUSED: the tree is not the one this kit was written for ($MANIFEST).
If the changes are intended (review them first), record the current tree and start a new stamp:
    $SELF refresh-manifest
    $SELF start
A stamp started on the old tree cannot be resumed on a new one.
MSG
        exit 4
    fi
    printf '%s\n' "$out"
}

# ---------------------------------------------------------------- running
latest_stamp() {
    local d
    for d in $(stamps); do
        [[ -f $RUNS_BASE/$d/plan.tsv && ! -f $RUNS_BASE/$d/FINISHED ]] && { echo "$d"; return 0; }
    done
    return 1
}

CUR_STEP_PID=""
# ended STAMPDIR REASON: round 16 (B6): a run that ends without FINISHED says why in
# STAMPDIR/ended.txt, and the launch record goes (status then never reads a stale pid)
ended() {
    printf '%s\t%s\n' "$(date -u +%FT%TZ)" "$2" > "$1/ended.txt"
    rm -f "$1/launch.pid"
}

on_signal() {
    local sig=$1
    say "got SIG$sig: stopping"
    if [[ -n $CUR_STEP_PID ]] && kill -0 "$CUR_STEP_PID" 2> /dev/null; then
        kill -TERM -- "-$CUR_STEP_PID" 2> /dev/null || true
        local _
        for _ in $(seq 1 60); do
            kill -0 "$CUR_STEP_PID" 2> /dev/null || break
            sleep 1
        done
        kill -KILL -- "-$CUR_STEP_PID" 2> /dev/null || true
    fi
    if [[ -n ${S:-} ]]; then
        ended "$S" "stopped by SIG$sig"
        rm -f "$S/kit.pid" "$S/step.pid"
    fi
    exit 143
}

run_kit() {
    setup_env
    mkdir -p "$RUNS_BASE"
    exec 9> "$RUNS_BASE/.kit.lock"
    flock -n 9 || die "another afuera.sh run holds $RUNS_BASE/.kit.lock (see: $SELF status)"
    manifest_or_die
    [[ -n $STAMP ]] || STAMP=$(date -u +%Y%m%dT%H%M%SZ)
    S="$RUNS_BASE/$STAMP"
    mkdir -p "$S/state" "$S/tests" "$S/runs" "$S/reports" "$S/neg"
    if [[ -f $S/tree.sha256 ]]; then
        cmp -s "$S/tree.sha256" "$MANIFEST" ||
            die "stamp $STAMP was started on another tree manifest; start a new stamp" 4
    else
        cp "$MANIFEST" "$S/tree.sha256"
    fi
    "${PY[@]}" "$KIT" manifest check "$ROOT" "$S/tree.sha256" > "$S/tree-check.txt" 2>&1 || true
    printf '%s %s\n' "$$" "$STAMP" > "$S/kit.pid"
    rm -f "$S/ended.txt"                     # round 16: a resumed stamp is running again
    trap 'on_signal TERM' TERM
    trap 'on_signal INT' INT
    trap 'on_signal HUP' HUP
    say "stamp $S"
    if [[ $SELFTEST == 1 ]]; then
        printf 'INFO\tselftest\tno preflight: the selftest plan runs no test and no claim\n' \
            > "$S/preflight.tsv"
    else
        preflight "$S" || { ended "$S" "preflight failed (see preflight.tsv)"; rm -f "$S/kit.pid"
                            exit 3; }
    fi
    plan > "$S/plan.tsv"
    printf 'podman=%s only=%s redo=%s\n' "$PODMAN" "$ONLY" "$REDO" > "$S/options.txt"
    local id tmo rc
    while IFS=$'\t' read -r id tmo; do
        if [[ -n $ONLY ]] && ! gmatch "$id" "$ONLY"; then continue; fi
        if [[ -f $S/state/$id.rc && $(cat "$S/state/$id.rc") == 0 ]] &&
           ! { [[ -n $REDO ]] && gmatch "$id" "$REDO"; }; then
            say "skip $id (finished)"
            continue
        fi
        say "step $id (timeout ${tmo}s)"
        rm -f "$S/state/$id.rc"
        date -u +%FT%TZ > "$S/state/$id.start"
        setsid timeout --kill-after=120 "$tmo" "$SELF" _step "$S" "$id" \
            > "$S/state/$id.log" 2>&1 9>&- < /dev/null &
        CUR_STEP_PID=$!
        printf '%s\n' "$CUR_STEP_PID" > "$S/step.pid"
        set +e
        wait "$CUR_STEP_PID"; rc=$?
        set -e
        CUR_STEP_PID=""
        rm -f "$S/step.pid"
        printf '%s\n' "$rc" > "$S/state/$id.rc"
        date -u +%FT%TZ > "$S/state/$id.end"
        say "step $id rc=$rc$( ((rc == 124)) && echo ' (timeout; resume continues it)')"
    done < "$S/plan.tsv"
    "${PY[@]}" "$KIT" summary "$S"
    local left
    left=$(awk -F'\t' '{print $1}' "$S/plan.tsv" | while read -r id; do
        [[ -n $ONLY ]] && ! gmatch "$id" "$ONLY" && continue
        [[ -f $S/state/$id.rc && $(cat "$S/state/$id.rc") == 0 ]] || echo "$id"
    done)
    if [[ -z $left && -z $ONLY ]]; then
        date -u +%FT%TZ > "$S/FINISHED"
        rm -f "$S/ended.txt" "$S/launch.pid"
        say "finished: $S/summary.txt"
    elif [[ -n $left ]]; then
        ended "$S" "steps without rc 0: ${left//$'\n'/ }"
        say "steps without rc 0: ${left//$'\n'/ } -- '$SELF resume $STAMP' retries them"
    else
        ended "$S" "--only $ONLY: a partial run never writes FINISHED"
    fi
    rm -f "$S/kit.pid"
}

# ---------------------------------------------------------------- commands
case "$CMD" in
    help)
        sed -n '4,28p' "$SELF" | sed 's/^# \{0,1\}//'
        ;;
    selftest)
        # The step machinery (resume, rc, timeout, stop) on a fake plan of trivial steps. It
        # never runs a test or a claim, so it skips the preflight; it needs its own runs base.
        [[ -n ${PCG_AFUERA_RUNS:-} ]] || die "selftest needs PCG_AFUERA_RUNS=<scratch dir>"
        export AFUERA_SELFTEST=1
        SELFTEST=1
        run_kit
        ;;
    _step)
        # env comes from run_kit (setup_env there); podman ids follow PCG_TEST_PODMAN
        [[ ${PCG_TEST_PODMAN:-} == 1 ]] && PODMAN=1
        say "step ${INTERNAL_STEP[1]} in ${INTERNAL_STEP[0]}"
        step_body "${INTERNAL_STEP[0]}" "${INTERNAL_STEP[1]}" ;;
    dry-run)
        setup_env
        DRY=1
        echo "== step 0: host nice (read only; the preflight's first item)"
        "${PY[@]}" "$KIT" nice | sed 's/^/    /' || true
        echo
        echo "== tree"
        if "${PY[@]}" "$KIT" manifest check "$ROOT" "$MANIFEST"; then :; else
            echo "(a real run would REFUSE here: see 'check-manifest' and 'refresh-manifest')"
        fi
        echo
        echo "== environment of every step"
        env | grep -E '^(PCG_|GIT_ALLOW|PYTHON)' | sort | sed 's/^/    /'
        echo
        echo "== preflight (stops the run if any FAIL)"
        printf '    %s\n' "host_nice: kit.py nice (this shell at nice 0, most processes < 10)" \
            "kernel (uname), NoNewPrivs (info)" \
            "landlock_abi: sandbox.landlock_abi() >= 9" \
            "userns_uid_map: unshare --user --map-root-user cat /proc/self/uid_map" \
            "mount_ns: unshare --user --map-root-user --mount; mount tmpfs noexec,size=1m" \
            "sandbox_selfrun: pg_claim_gate/selfcheck.py: sandbox.run(python -c print) ok," \
            "  mountns; a FAIL names the limit (configured, observed, phase, elapsed)" \
            "exec_guard: selfcheck.py probe in the sandbox: memfd_create(0, MFD_EXEC," \
            "  MFD_NOEXEC_SEAL) ENOSYS, execveat EPERM, plain execve runs; no override" \
            "memfd_noexec (info): vm.memfd_noexec read on the host and in the sandbox" \
            "compila, python >= 3.11, PCG_TEST_PGBIN, PCG_PG_ORIGIN, E1 baselines," \
            "verdict key dir, >= $MIN_FREE_GIB GiB free, podman only with --podman"
        echo
        echo "== steps: id (timeout), then the commands, run in $ROOT"
        echo "   (STAMP below = $RUNS_BASE/<stamp>)"
        n=0
        while IFS=$'\t' read -r id tmo; do
            if [[ -n $ONLY ]] && ! gmatch "$id" "$ONLY"; then continue; fi
            n=$((n + 1))
            printf '%3d %s (timeout %ss)\n' "$n" "$id" "$tmo"
            step_body "$RUNS_BASE/STAMP" "$id"
        done < <(plan)
        echo
        echo "== BLOCKED_OUTSIDE_JAIL tests that must PASS (expect.blocked; a skip is FAIL)"
        mapfile -t ids < <(blocked_ids)
        (cd "$ROOT" && "${PY[@]}" -c 'import sys, unittest
sys.path.insert(0, ".")
bad = 0
for n in sys.argv[1:]:
    try:
        c = unittest.TestLoader().loadTestsFromName(n).countTestCases()
    except Exception as e:
        c, bad = f"CANNOT LOAD ({type(e).__name__}: {e})", 1
    print(f"    {n}: {c} tests")
sys.exit(bad)' "${ids[@]}")
        echo
        echo "Then: summary -> $RUNS_BASE/<stamp>/summary.txt (PASS/FAIL/NOT RUN per item"
        echo "and the tree's sha256 manifest). Nothing was run."
        ;;
    preflight)
        setup_env
        d="$RUNS_BASE/preflight-$(date -u +%Y%m%dT%H%M%SZ)"
        preflight "$d"
        ;;
    run)
        run_kit
        ;;
    resume)
        if [[ -z $STAMP ]]; then
            STAMP=$(latest_stamp) || die "no unfinished stamp under $RUNS_BASE"
        fi
        [[ -d $RUNS_BASE/$STAMP ]] || die "no stamp $RUNS_BASE/$STAMP"
        run_kit
        ;;
    start)
        setup_env
        manifest_or_die
        [[ -n $STAMP ]] || STAMP=$(date -u +%Y%m%dT%H%M%SZ)
        mkdir -p "$RUNS_BASE/$STAMP"
        preflight "$RUNS_BASE/$STAMP" || exit 3
        args=(run --stamp "$STAMP")
        [[ $PODMAN == 1 ]] && args+=(--podman)
        [[ -n $ONLY ]] && args+=(--only "$ONLY")
        [[ -n $REDO ]] && args+=(--redo "$REDO")
        setsid nohup "$SELF" "${args[@]}" >> "$RUNS_BASE/$STAMP/kit.log" 2>&1 < /dev/null &
        # round 9: the launched pid, so that 'status' says 'starting' until run_kit writes
        # kit.pid (it said 'not running' in that window)
        printf '%s %s\n' "$!" "$STAMP" > "$RUNS_BASE/$STAMP/launch.pid"
        echo "started: $RUNS_BASE/$STAMP"
        echo "  log:    tail -f $RUNS_BASE/$STAMP/kit.log"
        echo "  status: $SELF status $STAMP"
        echo "  stop:   $SELF stop $STAMP      resume: $SELF start --stamp $STAMP"
        ;;
    status)
        if [[ -z $STAMP ]]; then
            STAMP=$(latest_stamp) || STAMP=$(stamps | head -n1)
        fi
        S="$RUNS_BASE/$STAMP"
        [[ -n $STAMP && -d $S ]] || die "no stamp under $RUNS_BASE"
        echo "stamp $S"
        lpid=$(cut -d' ' -f1 "$S/launch.pid" 2> /dev/null || true)
        if [[ -f $S/kit.pid ]] && kill -0 "$(cut -d' ' -f1 "$S/kit.pid")" 2> /dev/null; then
            echo "running: pid $(cut -d' ' -f1 "$S/kit.pid")"
        elif [[ $lpid =~ ^[0-9]+$ ]] && kill -0 "$lpid" 2> /dev/null &&
             tr '\0' ' ' < "/proc/$lpid/cmdline" 2> /dev/null |
                 grep -q -- "afuera.sh run --stamp $STAMP"; then
            echo "starting: pid $lpid (launched; kit.pid not written yet; ask again in a moment)"
        else
            echo "not running$([[ -f $S/FINISHED ]] && echo ' (FINISHED)')"
            [[ -f $S/ended.txt ]] && echo "ended: $(cut -f2- "$S/ended.txt")"
        fi
        # per step: rc, and for test steps the counts from the unit record (rc 0 is not a pass)
        if [[ -f $S/plan.tsv ]]; then "${PY[@]}" "$KIT" status "$S"; fi
        if [[ -f $S/kit.log ]]; then echo "-- kit.log"; tail -n 15 "$S/kit.log"; fi
        ;;
    stop)
        [[ -n $STAMP ]] || STAMP=$(latest_stamp) || die "no running stamp"
        S="$RUNS_BASE/$STAMP"
        [[ -f $S/kit.pid ]] || die "no kit.pid in $S: not running"
        read -r pid st < "$S/kit.pid"
        [[ $st == "$STAMP" && $pid =~ ^[0-9]+$ ]] || die "bad kit.pid"
        # only a live afuera.sh process for this stamp, never a reused PID
        if ! tr '\0' ' ' < "/proc/$pid/cmdline" 2> /dev/null | grep -q -- "afuera.sh"; then
            die "pid $pid is not this kit (stale kit.pid); nothing killed"
        fi
        kill -TERM "$pid"
        echo "sent TERM to kit pid $pid; it stops its current step (process group) and exits"
        ;;
    summary)
        [[ -n $STAMP ]] || STAMP=$(latest_stamp) || STAMP=$(stamps | head -n1)
        [[ -n $STAMP && -d $RUNS_BASE/$STAMP ]] || die "no stamp under $RUNS_BASE"
        "${PY[@]}" "$KIT" summary "$RUNS_BASE/$STAMP"
        ;;
    nice)
        "${PY[@]}" "$KIT" nice
        ;;
    check-manifest)
        "${PY[@]}" "$KIT" manifest check "$ROOT" "$MANIFEST"
        ;;
    refresh-manifest)
        "${PY[@]}" "$KIT" manifest write "$ROOT" "$MANIFEST"
        echo "recorded the current tree; stamps started on the old manifest cannot be resumed"
        ;;
    *)
        die "unknown command '$CMD' (try: $SELF help)" 2 ;;
esac
