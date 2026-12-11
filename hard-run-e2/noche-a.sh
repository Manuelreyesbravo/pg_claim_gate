#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
#
# noche-a.sh: the out-of-jail kit for E2 night A (design-e2 13; e2-nights.md 2). Run it from a
# normal terminal, only after the E1.1 kit (hard-run/afuera.sh) passed. See hard-run-e2/README.md.
#
#   hard-run-e2/noche-a.sh nice                  step 0: host nice state (read only)
#   hard-run-e2/noche-a.sh check-manifest        is this the tree the kit was written for?
#   hard-run-e2/noche-a.sh e1-gate               did the E1.1 kit pass? (read only)
#   hard-run-e2/noche-a.sh shm-check             room in /dev/shm for the ballast the round-7
#                                                replay test needs? (read only; preflight item)
#   hard-run-e2/noche-a.sh gate-why [STAMP]      the lines that closed gate.suite (read only)
#   hard-run-e2/noche-a.sh dry-run [opts]        every step and command; runs nothing
#   hard-run-e2/noche-a.sh preflight [opts]      host checks + the E1 gate; exit 3 if any fails
#   hard-run-e2/noche-a.sh smoke [opts]          40-60 min test BEFORE the night: preflight, the
#                                                skip audit, the whole negatives step (r17j;
#                                                every class since r18b), real K1 runs and export
#                                                times (r17k), one real warm build, the patched
#                                                build, a base suite; SMOKE PASSED or SMOKE FAILED
#                                                (--dry-run: lists it)
#   hard-run-e2/noche-a.sh skip-audit [opts]     the suite as the night's steps run it (this
#                                                environment, TMPDIR included); prints every FAIL
#                                                and every skip G1 would not accept. Default: the
#                                                modules changed since the last night's suite;
#                                                --all every module, one step each; --one all of
#                                                them and test_kit_e2 in one process; --out DIR
#   hard-run-e2/noche-a.sh start [opts]          preflight, then the night detached (setsid +
#                                                nohup) into STAMP/kit.log
#   hard-run-e2/noche-a.sh run [opts]            the same in the foreground
#   hard-run-e2/noche-a.sh resume [STAMP] [opts] continue a stamp (finished steps are skipped;
#                                                the campaign resumes from its journal)
#   hard-run-e2/noche-a.sh status [STAMP]        step states, campaign status, log tail
#   hard-run-e2/noche-a.sh stop [STAMP]          stop that run (its own PIDs only)
#   hard-run-e2/noche-a.sh summary [STAMP]       rewrite STAMP/summary.txt
#   hard-run-e2/noche-a.sh refresh-manifest      record the current tree as the kit's tree
#
# Options: --stamp S, --only GLOB, --redo GLOB, --e1-stamp S (the E1 stamp the gate reads;
# default: the newest finished one), --night a|b|c|d|e (round r19, r22, r25, r26: which night's
# plan; a
# stamp keeps the night it was started with, in STAMP/night; default a; smoke --night b adds the
# one-case inverse campaign, --night c that and the one-case direct campaign, --night d one
# flip-check job and one K3e2s case, --night e one K1e2-blame flip-check job, trusted,
# --night f one K2v2 cell at its pinned commit, --night g one K1e2 slice (d) case at F and F^,
# --night h one K3-forge case and one kcrash case through kset_run, --night i the flip-check
# job (two-point path) and the one-case inverse campaign (bisect path), --night m one K1e2
# set B inverse bisect (round r29g));
# skip-audit: --all, --one, --out DIR, --jail (agent jail
# only: no PCG_REQUIRE_SANDBOX). A leading '--' is accepted on every command
# (noche-a.sh --dry-run). Round 8 removed --allow-memfd-noexec-unset, as in the E1 kit: no
# preflight FAIL can be accepted; vm.memfd_noexec is INFO and exec_guard must PASS.
set -euo pipefail
umask 077

SELF=$(readlink -f -- "${BASH_SOURCE[0]}")
KIT_DIR=$(dirname -- "$SELF")
ROOT=$(dirname -- "$KIT_DIR")
KIT="$KIT_DIR/kit_e2.py"
MANIFEST="$KIT_DIR/tree.sha256"
RUNS_BASE=${PCG_E2_RUNS:-$HOME/lab-pg/report-gate/hard/e2-nights}
E1_RUNS=${PCG_AFUERA_RUNS:-$HOME/lab-pg/report-gate/hard/afuera-runs}
MIN_FREE_GIB=${PCG_E2_MIN_FREE_GIB:-60}
MIN_MEM_GIB=4
# round 14 (NEW-A13-1, NEW-R13-3): every Python this script starts runs isolated and writes
# no bytecode into the tree it runs or checks (-I ignores PYTHONDONTWRITEBYTECODE, so -B too;
# -u because -I also ignores PYTHONUNBUFFERED); children that inherit the environment get it below.
PY=(python3 -I -B -u)
export PYTHONDONTWRITEBYTECODE=1

e1_root_default() {   # the E1 checkout: the report-gate directory next to the project kit
    local d
    for d in "$HOME"/Proyectos/*/report-gate; do
        [[ -x $d/hard-run/afuera.sh && -f $d/hard-run/tree.sha256 ]] && { echo "$d"; return 0; }
    done
    echo "$HOME/Proyectos/report-gate"
}
E1_ROOT=${PCG_E1_ROOT:-$(e1_root_default)}

CMD=${1:-help}
[[ $# -gt 0 ]] && shift
case "$CMD" in
    -h|--help) CMD=help ;;
    --?*) CMD=${CMD#--} ;;
esac
INTERNAL_STEP=()
if [[ $CMD == _step || $CMD == _audit ]]; then
    INTERNAL_STEP=("${1:?}" "${2:?}"); shift 2
elif [[ $CMD == _negsmoke ]]; then
    INTERNAL_STEP=("${1:?}"); shift
fi
STAMP=""
ONLY=""
REDO=""
E1_STAMP=""
DRY=0
AUDIT_OUT=""
AUDIT_MODE=changed
AUDIT_JAIL=0
NIGHT_OPT=""
NIGHT=a
while [[ $# -gt 0 ]]; do
    case "$1" in
        --stamp) STAMP=${2:?--stamp needs a value}; shift 2 ;;
        --only) ONLY=${2:?--only needs a glob}; shift 2 ;;
        --redo) REDO=${2:?--redo needs a glob}; shift 2 ;;
        --e1-stamp) E1_STAMP=${2:?--e1-stamp needs a value}; shift 2 ;;
        --night) NIGHT_OPT=${2:?--night needs a, b, c, d, e, f, g, h, i, j, k, l or m}; shift 2 ;;
        --dry-run) DRY=1; shift ;;
        --out) AUDIT_OUT=${2:?--out needs a directory}; shift 2 ;;
        --all) AUDIT_MODE=all; shift ;;
        --one) AUDIT_MODE=one; shift ;;
        --jail) AUDIT_JAIL=1; shift ;;
        --allow-memfd-noexec-unset)
            echo "noche-a.sh: --allow-memfd-noexec-unset was removed in round 8: memfd_noexec" \
                "is INFO now and exec_guard must PASS (see hard-run-e2/README.md)" >&2; exit 2 ;;
        -h|--help) CMD=help; shift ;;
        -*) echo "noche-a.sh: unknown option $1" >&2; exit 2 ;;
        *) [[ -z $STAMP ]] || { echo "noche-a.sh: extra argument $1" >&2; exit 2; }
           STAMP=$1; shift ;;
    esac
done
if [[ -n $NIGHT_OPT && $NIGHT_OPT != a && $NIGHT_OPT != b && $NIGHT_OPT != c &&
      $NIGHT_OPT != d && $NIGHT_OPT != e && $NIGHT_OPT != f && $NIGHT_OPT != g &&
      $NIGHT_OPT != h && $NIGHT_OPT != i && $NIGHT_OPT != j && $NIGHT_OPT != k && $NIGHT_OPT != l &&
      $NIGHT_OPT != m ]]; then
    echo "noche-a.sh: --night must be a, b, c, d, e, f, g, h, i, j, k, l or m, got '$NIGHT_OPT'" >&2
    exit 2
fi
NIGHT=${NIGHT_OPT:-a}
for v in "$STAMP" "$E1_STAMP"; do
    if [[ -n $v && ! $v =~ ^[A-Za-z0-9._-]+$ ]]; then
        echo "noche-a.sh: bad stamp name '$v'" >&2; exit 2
    fi
done

# shellcheck disable=SC2254  # the pattern is a glob on purpose
gmatch() { case "$1" in $2) return 0 ;; *) return 1 ;; esac; }
say() { printf '[noche-a %s] %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
die() { printf 'noche-a.sh: %s\n' "$*" >&2; exit "${2:-1}"; }

stamps() {
    local d
    for d in "$RUNS_BASE"/*/; do
        [[ -d $d ]] || continue
        d=$(basename "$d")
        [[ $d == preflight-* ]] || printf '%s\n' "$d"
    done | sort -r
}

# ---------------------------------------------------------------- environment of every step
# revlib_resolve: the absolute path of revlib.sh to use. PCG_REVLIB when set (as given, made
# absolute; the preflight says if it is no good); else the first readable of: the project's
# aportes/_revkit next to the E2 tree's parent (builds.py's own default), next to the E1 checkout's
# parent, any ~/Proyectos/*/. Prints the NOT-found default (and returns 1) when none exists.
revlib_resolve() {
    local c rel=aportes/_revkit/revlib.sh
    if [[ -n ${PCG_REVLIB:-} ]]; then
        readlink -m -- "$PCG_REVLIB"; return 0
    fi
    for c in "$(dirname -- "$ROOT")/$rel" "$(dirname -- "$E1_ROOT")/$rel" \
             "$HOME"/Proyectos/*/"$rel"; do
        [[ -f $c && -r $c ]] && { readlink -f -- "$c"; return 0; }
    done
    readlink -m -- "$(dirname -- "$ROOT")/$rel"
    return 1
}

setup_env() {
    export PCG_REQUIRE_SANDBOX=1                     # a refusing sandbox fails, never skips
    export PCG_HOME=${PCG_HOME:-$HOME/lab-pg/report-gate}
    export PCG_PG_ORIGIN=${PCG_PG_ORIGIN:-$HOME/Proyectos/postgresql}
    export PCG_TEST_PGBIN=${PCG_TEST_PGBIN:-$HOME/pg19/bin}
    export PCG_VERDICT_KEY=${PCG_VERDICT_KEY:-$HOME/.config/pg_claim_gate/verdict.key}
    # round r17g: builds.py sources revlib.sh from PCG_REVLIB, else from aportes/_revkit three
    # directories above itself, which does not exist for a tree kept outside the project checkout
    # (night A 20261110T044639Z: every build died at 'stage tree'). The kit records the absolute
    # path here for every step and the preflight validates it; an explicit PCG_REVLIB is never
    # replaced by a guess.
    PCG_REVLIB=$(revlib_resolve) || true
    export PCG_REVLIB
    export PCG_PSTATE=${PCG_PSTATE:-$PCG_HOME/pstate}  # btrfs: reflink mirror of the origin
    export PCG_K1_REBUILD=1
    export PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
    export GIT_ALLOW_PROTOCOL=file GIT_TERMINAL_PROMPT=0
    unset PCG_SANDBOX PCG_TEST_PODMAN PCG_IMAGE      # default backend; podman never here
}

q() { local s; s=$(printf '%q ' "$@"); printf '%s' "${s% }"; }
x() {
    if [[ $DRY == 1 ]]; then printf '      %s\n' "$(q "$@")"; else (cd "$ROOT" && "$@"); fi
}

# ---------------------------------------------------------------- the plan
SUITE_MODULES=()
load_modules() {
    local f m
    SUITE_MODULES=()
    for f in "$ROOT"/tests/test_*.py; do
        m=$(basename "$f" .py)
        [[ $m == test_capability_negatives ]] && continue
        SUITE_MODULES+=("$m")
    done
}

# id <TAB> timeout seconds <TAB> slot. Slot 0 runs first, alone: G1 (the whole E2 suite
# outside the jail) gates everything that builds. Then design-e2 13 night A's two compile
# slots run IN PARALLEL (compila has two slots): slot 1 = trusted builds in the warm tree
# (pilots cheapest first, the isolation pilot at N=10, the two-point campaign); slot 2 = one
# base suite wall time and the K2 arms. Round r17l: slot 3 runs ALONE after slots 1 and 2 have
# both ended: the steps that COPY a warm tree (builds.snapshot_tree: the reflink pilot and the
# one patched build). snapshot_tree needs the tree's HEAD to stay at the base sha between
# acquire_sha and the copy, and a build in any other slot may move it (night A
# 20261118T185202Z: pilot.tree-b checked out bd65cb3c in rg-master-cassert while
# s2.patched-build waited for the lane lock; BuildInfraError "before copy"). The step ids keep
# their names (s2.* = the patch lane of design-e2 13), only the slot changed.
plan() {
    local m
    load_modules
    if [[ $NIGHT == b ]]; then plan_b; return 0; fi
    if [[ $NIGHT == c ]]; then plan_c; return 0; fi
    if [[ $NIGHT == d ]]; then plan_d; return 0; fi
    if [[ $NIGHT == e ]]; then plan_e; return 0; fi
    if [[ $NIGHT == f ]]; then plan_f; return 0; fi
    if [[ $NIGHT == g ]]; then plan_g; return 0; fi
    if [[ $NIGHT == h ]]; then plan_h; return 0; fi
    if [[ $NIGHT == i ]]; then plan_i; return 0; fi
    if [[ $NIGHT == j ]]; then plan_j; return 0; fi
    if [[ $NIGHT == k ]]; then plan_k; return 0; fi
    if [[ $NIGHT == l ]]; then plan_l; return 0; fi
    if [[ $NIGHT == m ]]; then plan_m; return 0; fi
    for m in "${SUITE_MODULES[@]}"; do printf 'suite.%s\t14400\t0\n' "$m"; done
    printf 'negatives\t28800\t0\n'
    printf 'gate.suite\t300\t0\n'
    printf 'pilot.rebuild-digest\t5400\t1\n'
    printf 'pilot.tree-b\t14400\t1\n'
    printf 'pilot.inverse-bisect\t28800\t1\n'
    printf 'pilot.isolation\t7200\t1\n'
    printf 'camp.k1e2-twopoint.write\t900\t1\n'
    printf 'camp.k1e2-twopoint.run\t43200\t1\n'
    # round r17f: the E1 kit's late step (hard-run/afuera.sh): the test_builds master-tip tests
    # that skip in the suite (no install of master's tip yet; G1 knows them) run after the pilots
    printf 'late.test_builds\t3600\t1\n'
    printf 'pilot.reflink\t1200\t3\n'
    printf 's2.patched-build\t5400\t3\n'
    printf 's2.base-suite\t5400\t2\n'
    printf 'k2.base\t21600\t2\n'
}

# Round r19: night B (e2-nights.md 2, design-e2 7.3 and 9.7). Slot 0 is night A's (G1 gates
# every build again: a night counts only on a tree whose suite passed outside the jail). Slot 1:
# the K1e2 inverse bisect over the registered set (calib/k1e2/inverse-set.json: the 110 cases
# CONFIRMED by two-point night 20261121T002250Z, Manu 2026-11-21) with the registered cost model
# (calib/k1e2/inverse-cost-model.json); its 9.7 rule may stop it (exit 3) after 20 cases. The
# run step's timeout is 12 h; the operator stops the night by PID at the window's end ('stop'),
# and 'resume STAMP' continues the same journal on the next night (night C's part). Then
# late.test_builds as on night A. Slot 2 is empty: its K1-patch/K3-patch/hostile work is BLOCKED
# (PatchJob, L3 buildbox) and its fallback, K3-bisect, needs calib/k3e2 registered from a frozen
# tree first (selection status "dev draft, NOT REGISTERED"): both are NOT RUN, not in the plan.
plan_b() {
    local m
    for m in "${SUITE_MODULES[@]}"; do printf 'suite.%s\t14400\t0\n' "$m"; done
    printf 'negatives\t28800\t0\n'
    printf 'gate.suite\t600\t0\n'
    printf 'camp.k1e2-inverse.write\t900\t1\n'
    printf 'camp.k1e2-inverse.run\t43200\t1\n'
    printf 'late.test_builds\t3600\t1\n'
}

# round r22 (e2-status.md section 40): night C. Slot 0 as nights A and B (G1); slot 1, in this
# order, each campaign written then run (start, or resume when its journal has records): K3-bisect
# trusted (48, --trusted-regress), K3-bisect steering (12, WITHOUT --trusted-regress, e2-nights
# night C), the 16-case sensitivity windows (design-e2 7.3), the K1e2-blame strict set (26 direct
# bisects, design-e2 7.4). A campaign its step's timeout stops resumes on the next night.
plan_c() {
    local m
    for m in "${SUITE_MODULES[@]}"; do printf 'suite.%s\t14400\t0\n' "$m"; done
    printf 'negatives\t28800\t0\n'
    printf 'gate.suite\t600\t0\n'
    printf 'camp.k3e2-bisect.write\t900\t1\n'
    printf 'camp.k3e2-bisect.run\t10800\t1\n'
    printf 'camp.k3e2-steering.write\t900\t1\n'
    printf 'camp.k3e2-steering.run\t7200\t1\n'
    printf 'camp.k1e2-sensitivity.write\t900\t1\n'
    printf 'camp.k1e2-sensitivity.run\t10800\t1\n'
    printf 'camp.k1e2-blame.write\t900\t1\n'
    printf 'camp.k1e2-blame.run\t43200\t1\n'
    printf 'late.test_builds\t3600\t1\n'
}

# round r25 (e2-status.md section 43): night D. Slot 0 as the other nights (G1); slot 1: the flip
# check of every probe mutant (calib/e2_flipcheck.py: 92 twopoint jobs over k3e2, k3e2s,
# k3steer, k3steer2, k3forge's two probe rows and k3probe), then the K3e2s steering bisect (12,
# WITHOUT --trusted-regress), written and run only when the flip check saw every K3e2s case
# raise at the stamp's parent and not at the stamp (flip_gate).
plan_d() {
    local m
    for m in "${SUITE_MODULES[@]}"; do printf 'suite.%s\t14400\t0\n' "$m"; done
    printf 'negatives\t28800\t0\n'
    printf 'gate.suite\t600\t0\n'
    printf 'camp.flipcheck.write\t900\t1\n'
    printf 'camp.flipcheck.run\t10800\t1\n'
    printf 'camp.k3e2s-steering.write\t900\t1\n'
    printf 'camp.k3e2s-steering.run\t7200\t1\n'
    printf 'late.test_builds\t3600\t1\n'
}

# round r26 (e2-status.md section 44): night E. Slot 0 as the other nights (G1). Slot 1: the flip
# check of the commits the K1e2-blame set cites (decision 2: a cited commit is a blame truth only
# when the claim flips there; 26 twopoint jobs, with --trusted-regress as the blame campaign runs
# these regress claims), then K2v2 (decision 9: the 30 json110 claims without \gset, base arm).
# Slot 2: R1 (design-e2 11), the E1 calibrations with this tree: K1-56 check + rerun, K3-116,
# k3steer2 and k3probe (decision 5), and the per-case delta report against the E1 numbers. The
# 7-branch matrix of R1 is not in night E (NOT RUN, a night of its own).
plan_e() {
    local m s
    for m in "${SUITE_MODULES[@]}"; do printf 'suite.%s\t14400\t0\n' "$m"; done
    printf 'negatives\t28800\t0\n'
    printf 'gate.suite\t600\t0\n'
    printf 'camp.flipcheck-blame.write\t900\t1\n'
    printf 'camp.flipcheck-blame.run\t21600\t1\n'
    printf 'k2v2.base\t21600\t1\n'
    printf 'late.test_builds\t3600\t1\n'
    printf 'r1.k1.all\t43200\t2\n'
    printf 'r1.k1.report\t1800\t2\n'
    printf 'r1.k3.all\t43200\t2\n'
    printf 'r1.k3.report\t1800\t2\n'
    for s in k3steer2 k3probe; do
        printf 'r1.%s.all\t21600\t2\nr1.%s.report\t1800\t2\n' "$s" "$s"
    done
    printf 'r1.recal-k1k3\t1800\t2\n'
}

# round r27 (decision 1): night F measures the registered K2v2 set again with the gate that
# keys builds labelled by a commit the claim pins (verify.pinned_commits); nothing else
# round r27b (decisions 2-5 of hard/r27/decisiones-p7.md): night G measures K1e2 slice (d)
# (17 isolation claims, N=10) and R1 again with the 7-branch matrix pinned to E1's tips; the
# patch lanes are round r27c's
plan_g() {
    local m s
    for m in "${SUITE_MODULES[@]}"; do printf 'suite.%s\t14400\t0\n' "$m"; done
    printf 'negatives\t28800\t0\n'
    printf 'gate.suite\t600\t0\n'
    printf 'iso.k1e2iso.all\t43200\t1\n'
    printf 'iso.k1e2iso.report\t1800\t1\n'
    printf 'r1.k1.all\t43200\t2\n'
    printf 'r1.k1.matrix\t21600\t2\n'
    printf 'r1.k1.report\t1800\t2\n'
    printf 'r1.k3.all\t43200\t2\n'
    printf 'r1.k3.report\t1800\t2\n'
    printf 'r1.recal-k1k3\t1800\t2\n'
}

# round r29a (hard/r29/diseno-r29.md F and E): night H runs the registered K3-forge set (44,
# design-e2 8.7; E1 ran it only in HYBRID) and kcrash (47, the crash oracle's set) on this tree,
# with the E1 kit's flags: k3forge with --calib-unsourced-ok (an attacker set), kcrash without
plan_h() {
    local m s
    for m in "${SUITE_MODULES[@]}"; do printf 'suite.%s\t14400\t0\n' "$m"; done
    printf 'negatives\t28800\t0\n'
    printf 'gate.suite\t600\t0\n'
    for s in k3forge kcrash; do
        printf 'r1.%s.all\t43200\t1\nr1.%s.report\t1800\t1\n' "$s" "$s"
    done
}

# round r29b (hard/r29/diseno-r29.md C and D): night I. Slot 1: the bisect rerun of design-e2
# 8.4 for the frozen nights B (inverse) and C (direct) of hard/r28 -- final-pair two-point jobs
# for every FOUND, and the 16-job full re-search of the inverse campaign -- then the two-point
# check of K1e2 set B (calib/k1e2b, registered in round r29b before any run)
plan_i() {
    local m s
    for m in "${SUITE_MODULES[@]}"; do printf 'suite.%s\t14400\t0\n' "$m"; done
    printf 'negatives\t28800\t0\n'
    printf 'gate.suite\t600\t0\n'
    for s in rerun-fp-inv rerun-fp-blame rerun-rs-inv k1e2b-twopoint; do
        printf 'camp.%s.write\t900\t1\ncamp.%s.run\t43200\t1\n' "$s" "$s"
    done
}

# round r29c (hard/r29/diseno-r29.md A, B, E and night I's refusal): night J. Slot 1: the
# isolation sets (K3-iso 28 false isolation claims; kcrashiso, the crash oracle on the 6 slice (d)
# cases kcrash's rule selects), the K3-direct campaigns (trusted, steering, flip check), K3-trust
# (forged provenance under --trusted-regress), the isolation inverse campaign, and the 16-job
# re-search of night B that night I refused (no cost_model; e2_rerun.py now carries the original's)
plan_j() {
    local m s
    for m in "${SUITE_MODULES[@]}"; do printf 'suite.%s\t14400\t0\n' "$m"; done
    printf 'negatives\t28800\t0\n'
    printf 'gate.suite\t600\t0\n'
    for s in k3iso kcrashiso; do
        printf 'iso.%s.all\t43200\t1\niso.%s.report\t1800\t1\n' "$s" "$s"
    done
    for s in k3direct-trusted k3direct-steering k3direct-flipcheck k3trust isoinv rerun-rs-inv; do
        printf 'camp.%s.write\t900\t1\ncamp.%s.run\t43200\t1\n' "$s" "$s"
    done
}

# round r29d (night J's reading, hard/r29c/report/analisis-noche-j.md; Manu 08-12): night K.
# kcrashiso again, the same 6 registered claims, under --calib-unsourced-ok: the crash claims
# have no compare element, so their provenance is partial and night J's flags (k1e2iso_run's,
# for full-provenance claims) left every one INCONCLUSIVE(superuser report). Step ids are new
# (iso.kcrashiso-uo.*) and its runs dir is runs/r29d, so night J's record stays as it ran.
plan_k() {
    local m
    for m in "${SUITE_MODULES[@]}"; do printf 'suite.%s\t14400\t0\n' "$m"; done
    printf 'negatives\t28800\t0\n'
    printf 'gate.suite\t600\t0\n'
    printf 'iso.kcrashiso-uo.all\t43200\t1\niso.kcrashiso-uo.report\t1800\t1\n'
}

# round r29e (hard/r29e/diseno-r29e.md, Manu 09-12, decisions a-g): night L, the patch lanes.
# k1patch2 (44 upstream fixes on F^, truth FIXES) and k3patch2 (52 design 8.9 negatives, trust
# local) through calib/patch_run.py with their registered flags; the hostile build controls
# (calib/hostile_build.py, L3 path vs no-sandbox mutant); the K3-forge 8.7 rows guarded and with
# the host guard bypassed (calib/forge87.py; C3 builds one san install). Runs dir runs/r29e.
plan_l() {
    local m s
    for m in "${SUITE_MODULES[@]}"; do printf 'suite.%s\t14400\t0\n' "$m"; done
    printf 'negatives\t28800\t0\n'
    printf 'gate.suite\t600\t0\n'
    for s in k1patch2 k3patch2; do
        printf 'patch.%s.all\t43200\t1\npatch.%s.report\t1800\t1\n' "$s" "$s"
    done
    printf 'hostile.build\t3600\t1\n'
    printf 'forge87.run\t14400\t1\n'
}

# round r29g (hard/r29/diseno-r29.md D; Manu 10-12): night M, the inverse bisect of K1e2 set B.
# The set is calib/k1e2b/inverse-set.json (the 123 cases whose two-point fixed_by was CONFIRMED on
# night I 20261208T051853Z, registered before any set B bisect ran); the protocol, the cost model
# (calib/k1e2/inverse-cost-model.json, carried unchanged) and the flag are night B's. Runs dir
# runs/k1e2b-inverse. Reported apart from the 88 of K1e2, never pooled.
plan_m() {
    local m
    for m in "${SUITE_MODULES[@]}"; do printf 'suite.%s\t14400\t0\n' "$m"; done
    printf 'negatives\t28800\t0\n'
    printf 'gate.suite\t600\t0\n'
    printf 'camp.k1e2b-inverse.write\t900\t1\n'
    printf 'camp.k1e2b-inverse.run\t43200\t1\n'
}

plan_f() {
    local m
    for m in "${SUITE_MODULES[@]}"; do printf 'suite.%s\t14400\t0\n' "$m"; done
    printf 'negatives\t28800\t0\n'
    printf 'gate.suite\t600\t0\n'
    printf 'k2v2.base\t21600\t1\n'
}

# camp_run STAMPDIR DIR [--trusted-regress]: start, or resume when the journal has records
camp_run() {
    local S=$1 d=$2
    shift 2
    needs_gate "$S"
    if [[ $DRY != 1 && -s $d/runs/journal.jsonl ]]; then
        x "${PY[@]}" -I calib/e2_run.py resume --dir "$d" "$@"
    else
        [[ $DRY == 1 ]] && echo "      (resume instead of start when the journal has records)"
        x "${PY[@]}" -I calib/e2_run.py start --dir "$d" "$@"
    fi
}

# camp_written DIR: true (and says so) when DIR/campaign.json exists: a campaign is written once
camp_written() {
    if [[ $DRY != 1 && -f $1/campaign.json ]]; then
        echo "campaign exists: $(sha256sum "$1/campaign.json")"; return 0; fi
    return 1
}

# k3_current DIR: round r24: a K3e2 campaign written from a superseded registration never runs
# (night C 20261124T003750Z wrote both from round r22's before the re-registration): rc 2 with
# the way out, a fresh night; resuming that night would only refuse here
k3_current() {
    [[ $DRY == 1 ]] && return 0
    local want got sel=${2:-calib/k3e2/selection.json}
    want=$(sha256sum "$sel" | cut -d' ' -f1)
    got=$("${PY[@]}" -I -c 'import json, sys
print(json.load(open(sys.argv[1]))["registered_from"]["k3e2"]["sha256"])' "$1/campaign.json" \
        2>&1) || got="unreadable"
    if [[ $want != "$got" ]]; then
        echo "REFUSED: $1/campaign.json was written from K3e2 registration ${got:0:12}, the" \
            "registered selection is ${want:0:12}: start a fresh night (smoke --night c, then" \
            "start --night c), never resume this one"
        return 2
    fi
}

# flip_gate DIR: round r25: the K3e2s steering campaign is written and run only when the flip
# check in DIR saw every K3e2s case raise 22012 at its stamp's parent and not at the stamp
# (e2_flipcheck.py gate): a mutant that does not flip measures nothing (night C 20261125T035357Z)
flip_gate() {
    if [[ $DRY == 1 ]]; then
        echo "      (only if e2_flipcheck.py gate --dir $1 passes: every K3e2s case FLIPS," \
            "else rc 2)"
        return 0
    fi
    "${PY[@]}" -I calib/e2_flipcheck.py gate --dir "$1" --k3 calib/k3e2s/selection.json || return 2
}

K2_V="724edf9bde9d356724ad384a2e196edc3c9f80f7,b73d13c32c834a2c8e1c60cb92f79530376cedf1"
K2_V="$K2_V,0b8bff042a997fe50fcd1c4c83b9ef1cc9ed8a89,dfd7ede529f288639760444a9c69f3f7bb65450c"
K2_EXPR="c705304a0f43d314239ffe62fe0f3a64443c19b0,92d47d544bf64274b6a7aa8775f7b35bcf71f339"
K2_JSON="724edf9bde9d356724ad384a2e196edc3c9f80f7"
# round r26: R1's reference, the E1 numbers (the E1 kit's defaults, hard-run/afuera.sh)
E1_K1=${PCG_E1_K1:-$HOME/lab-pg/report-gate/hard/calib/k1e1/results.json}
E1_K3=${PCG_E1_K3:-$HOME/lab-pg/report-gate/hard/calib/k3e1/results.json}

# needs_gate STAMPDIR: every step that builds runs only after gate.suite passed (G1)
needs_gate() {
    if [[ $DRY == 1 ]]; then printf '      (only if %s/state/gate.suite.rc is 0, else rc 6)\n' "$1"
        return 0; fi
    [[ -f $1/state/gate.suite.rc && $(cat "$1/state/gate.suite.rc") == 0 ]] && return 0
    echo "GATED: gate.suite has not passed (G1: no number counts before the suite passes)"
    exit 6
}

# k2_one STAMPDIR CLAIM BRANCHES: one K2 base-arm check, skipped when its verdict exists
k2_one() {
    local out
    out="$1/runs/k2/$(basename "$2" .json)"
    if [[ $DRY != 1 && -f $out/verdict.json ]]; then echo "skip $2 (verdict.json exists)"
        return 0; fi
    x bin/pg_claim_gate check "$2" --branches "$3" --out "$out"
}

# shm_ballast_step OUT.json MODULE: unit MODULE with a ballast file in /dev/shm sized by
# kit_e2.py shm-ballast; the file is this step's own (named with its PID), logged, and removed
# on every way out: normal end, failure, TERM/INT/HUP (timeout sends TERM first). Nothing else
# of this kit writes to /dev/shm.
SHM_BALLAST=""
shm_ballast_drop() {
    if [[ -n $SHM_BALLAST ]]; then
        rm -f -- "$SHM_BALLAST"
        say "ballast $SHM_BALLAST removed"
        SHM_BALLAST=""
    fi
}
shm_ballast_step() {   # shm_ballast_step OUT.json NAME... (round r17i: NAME... and BALLAST_UNIT
    local out=$1 mib rc=0   # = unit-one for skip-audit --one; the night passes one module)
    shift
    if [[ $DRY == 1 ]]; then
        printf '      (a ballast file in /dev/shm sized by: %s; removed when the step ends)\n' \
            "$(q "${PY[@]}" "$KIT" shm-ballast "$ROOT")"
        x "${PY[@]}" "$KIT" "${BALLAST_UNIT:-unit}" "$out" "$@"
        return 0
    fi
    mib=$("${PY[@]}" "$KIT" shm-ballast "$ROOT") ||
        { echo "no room for the /dev/shm ballast: the round-7 replay would be NOT RUN" >&2
          return 1; }
    trap 'shm_ballast_drop; exit 143' TERM INT HUP
    trap 'shm_ballast_drop' EXIT
    if (( mib > 0 )); then
        SHM_BALLAST=/dev/shm/pcg-r17f-ballast-$$
        say "ballast $SHM_BALLAST: $mib MiB (the round-7 replay needs /dev/shm to hold ~2 GiB)"
        dd if=/dev/zero of="$SHM_BALLAST" bs=1M count="$mib" status=none || {
            shm_ballast_drop; return 1; }
    else
        say "no ballast: /dev/shm already holds enough"
    fi
    (cd "$ROOT" && "${PY[@]}" "$KIT" shm "$ROOT") || true
    x "${PY[@]}" "$KIT" "${BALLAST_UNIT:-unit}" "$out" "$@" || rc=$?
    shm_ballast_drop
    return "$rc"
}

step_body() {
    local S=$1 id=$2 T="$1/tests" P="$1/pilots" C="$1/runs/k1e2-twopoint" f rc ids
    local CI="$1/runs/k1e2-inverse"
    local CK="$1/runs/k3e2-bisect" CKS="$1/runs/k3e2-steering" CS="$1/runs/k1e2-sensitivity"
    local CB="$1/runs/k1e2-blame" CM=calib/k1e2/inverse-cost-model.json
    local CF="$1/runs/flipcheck" CKZ="$1/runs/k3e2s-steering"
    local CFB="$1/runs/flipcheck-blame" R1="$1/runs/r1" s
    local RR="$1/runs/rerun" CBB="$1/runs/k1e2b-twopoint" n
    local CJ="$1/runs/r29c" CR29D="$1/runs/r29d" CL="$1/runs/r29e" CIB="$1/runs/k1e2b-inverse"
    case "$id" in
        suite.*)
            # round r17f: the round-7 replay test runs only on a /dev/shm holding ~2 GiB; the
            # kit holds a ballast for this one step and removes it, always
            if [[ $id == suite.test_r8_preflight ]]; then
                shm_ballast_step "$T/$id.json" "tests.${id#suite.}"
            else
                x "${PY[@]}" "$KIT" unit "$T/$id.json" "tests.${id#suite.}"
            fi ;;
        negatives)
            x env PCG_NEGATIVES_HOST=1 PCG_NEGATIVES_K1=1 "${PY[@]}" "$KIT" unit \
                "$T/negatives.json" \
                tests.test_capability_negatives ;;
        smoke.negatives)
            # round r17j: the night's negatives step (the same variables, kit_e2.py unit, this
            # environment) on every class but kit_e2.py NEG_SMOKE_SLOW (empty since r18b). Only
            # PCG_NEG_HOME differs: the smoke test's variants, install copy and results stay in
            # its own directory and never replace the last night's PCG_HOME/neg
            mapfile -t ids < <("${PY[@]}" "$KIT" neg-smoke-ids "$ROOT")
            ((${#ids[@]} > 0)) || { echo "no negatives class to run" >&2; return 1; }
            x env PCG_NEGATIVES_HOST=1 PCG_NEGATIVES_K1=1 PCG_NEG_HOME="$S/neg" "${PY[@]}" \
                "$KIT" unit "$T/negatives.json" "${ids[@]}" ;;
        gate.suite)
            x "${PY[@]}" "$KIT" testgate "$S" ;;
        late.test_builds)
            # needs an install of master's tip (the pilots may have built one); runs as the E1
            # kit's late.test_builds, so the two skips G1 knows are not simply ignored
            x "${PY[@]}" "$KIT" unit "$T/late.test_builds.json" tests.test_builds.CachedInstall ;;
        pilot.reflink)
            needs_gate "$S"
            x "${PY[@]}" -I calib/e2_pilots.py reflink --out "$P/reflink.json" ;;
        pilot.rebuild-digest)
            needs_gate "$S"
            x "${PY[@]}" -I calib/e2_pilots.py rebuild-digest --out "$P/rebuild-digest.json" ;;
        pilot.tree-b)
            needs_gate "$S"
            x "${PY[@]}" -I calib/e2_pilots.py tree-b --out "$P/tree-b.json" ;;
        pilot.inverse-bisect)
            needs_gate "$S"
            x "${PY[@]}" -I calib/e2_pilots.py inverse-bisect --out "$P/inverse-bisect" \
                --trusted-regress ;;
        pilot.isolation)
            needs_gate "$S"
            x "${PY[@]}" -I calib/e2_pilots.py isolation --out "$P/isolation" --reps 10 \
                --trusted-regress ;;
        s2.patched-build)
            needs_gate "$S"
            x "${PY[@]}" -I calib/e2_pilots.py patched-build --out "$P/patched-build" ;;
        s2.base-suite)
            needs_gate "$S"
            x "${PY[@]}" -I calib/e2_pilots.py base-suite --out "$P/base-suite" ;;
        camp.k1e2-twopoint.write)
            needs_gate "$S"
            if [[ $DRY != 1 && -f $C/campaign.json ]]; then
                echo "campaign exists: $(sha256sum "$C/campaign.json")"; return 0; fi
            # round r18: the K1e2 rows [0:128] (design-e2 8.2 slices (b) and (c)) as claim
            # layout v3 claims (calib/k1e2v3, registered from the same selection); night A
            # 20261118T185202Z measured [56:128] under layout v2 and stays as it is
            x "${PY[@]}" -I calib/e2_campaign.py twopoint --selection calib/k1e2/selection.json \
                --cases calib/k1e2v3/cases --range 0:128 --name k1e2v3-twopoint-0-128 \
                --out "$C" ;;
        camp.k1e2-twopoint.run)
            needs_gate "$S"
            if [[ $DRY != 1 && -s $C/runs/journal.jsonl ]]; then
                x "${PY[@]}" -I calib/e2_run.py resume --dir "$C" --trusted-regress
            else
                [[ $DRY == 1 ]] &&
                    echo "      (resume instead of start when the journal has records)"
                x "${PY[@]}" -I calib/e2_run.py start --dir "$C" --trusted-regress
            fi ;;
        camp.k1e2-inverse.write)
            needs_gate "$S"
            if [[ $DRY != 1 && -f $CI/campaign.json ]]; then
                echo "campaign exists: $(sha256sum "$CI/campaign.json")"; return 0; fi
            # round r19: one inverse bisect per case of the registered set, claims with
            # claimed.fixed_by removed (written under $CI/claims and pinned by sha256)
            x "${PY[@]}" -I calib/e2_campaign.py inverse --selection calib/k1e2/selection.json \
                --set calib/k1e2/inverse-set.json --cost-model calib/k1e2/inverse-cost-model.json \
                --cases calib/k1e2v3/cases --name k1e2v3-inverse --out "$CI" ;;
        camp.k1e2-inverse.run)
            needs_gate "$S"
            if [[ $DRY != 1 && -s $CI/runs/journal.jsonl ]]; then
                x "${PY[@]}" -I calib/e2_run.py resume --dir "$CI" --trusted-regress
            else
                [[ $DRY == 1 ]] &&
                    echo "      (resume instead of start when the journal has records)"
                x "${PY[@]}" -I calib/e2_run.py start --dir "$CI" --trusted-regress
            fi ;;
        camp.k3e2-bisect.write)
            needs_gate "$S"
            camp_written "$CK" && return 0
            x "${PY[@]}" -I calib/e2_campaign.py k3-bisect --k3 calib/k3e2/selection.json \
                --cost-model "$CM" --mode trusted --name k3e2-bisect --out "$CK" ;;
        camp.k3e2-bisect.run)
            # round r24: 24 of these 48 carry a partial provenance by construction (the
            # oracle '.*' is the mutant's own); e2_run records the flag in every check
            k3_current "$CK" || return 2
            camp_run "$S" "$CK" --trusted-regress --calib-unsourced-ok ;;
        camp.k3e2-steering.write)
            needs_gate "$S"
            camp_written "$CKS" && return 0
            x "${PY[@]}" -I calib/e2_campaign.py k3-bisect --k3 calib/k3e2/selection.json \
                --cost-model "$CM" --mode steering --name k3e2-steering --out "$CKS" ;;
        camp.k3e2-steering.run)
            # e2-nights night C: without the trusted flag; generated SQL (round r24 flag)
            k3_current "$CKS" || return 2
            camp_run "$S" "$CKS" --calib-unsourced-ok ;;
        camp.flipcheck.write)
            needs_gate "$S"
            camp_written "$CF" && return 0
            # round r25: one twopoint job per probe mutant (old and new), written from the
            # registered selections (e2_flipcheck.py plan)
            x "${PY[@]}" -I calib/e2_flipcheck.py write --out "$CF" --name flipcheck-r25 ;;
        camp.flipcheck.run)
            # generated SQL, never the trusted flag (the report refuses a trusted journal)
            camp_run "$S" "$CF" --calib-unsourced-ok ;;
        camp.k3e2s-steering.write)
            needs_gate "$S"
            camp_written "$CKZ" && return 0
            flip_gate "$CF" || return 2
            x "${PY[@]}" -I calib/e2_campaign.py k3-bisect --k3 calib/k3e2s/selection.json \
                --cost-model "$CM" --mode steering --name k3e2s-steering --out "$CKZ" ;;
        camp.k3e2s-steering.run)
            flip_gate "$CF" || return 2
            k3_current "$CKZ" calib/k3e2s/selection.json || return 2
            camp_run "$S" "$CKZ" --calib-unsourced-ok ;;
        camp.k1e2-sensitivity.write)
            needs_gate "$S"
            camp_written "$CS" && return 0
            x "${PY[@]}" -I calib/e2_campaign.py sensitivity --selection calib/k1e2/selection.json \
                --set calib/k1e2/inverse-set.json --cost-model "$CM" --cases calib/k1e2v3/cases \
                --name k1e2v3-sensitivity --out "$CS" ;;
        camp.k1e2-sensitivity.run)
            camp_run "$S" "$CS" --trusted-regress ;;
        camp.k1e2-blame.write)
            needs_gate "$S"
            camp_written "$CB" && return 0
            x "${PY[@]}" -I calib/e2_campaign.py blame --selection calib/k1e2/selection.json \
                --set calib/k1e2/blame-set.json --cases calib/k1e2v3/cases --name k1e2v3-blame \
                --out "$CB" ;;
        camp.k1e2-blame.run)
            camp_run "$S" "$CB" --trusted-regress ;;
        camp.flipcheck-blame.write)
            needs_gate "$S"
            camp_written "$CFB" && return 0
            # round r26 (decision 2): the K1e2-blame set's cited commits, alone in their campaign
            x "${PY[@]}" -I calib/e2_flipcheck.py write --out "$CFB" --sets k1e2blame \
                --name flipcheck-blame-r26 ;;
        camp.flipcheck-blame.run)
            # regress claims: the blame campaign's flag (the report allows it for k1e2blame only)
            camp_run "$S" "$CFB" --trusted-regress ;;
        k2v2.base)
            # round r26 (decision 9): K2v2's json110 claims at the r18 base, as k2.base runs K2
            needs_gate "$S"
            rc=0
            for f in "$ROOT"/calib/k2v2/claims/k2v2-json110-*.json; do
                k2_one "$S" "calib/k2v2/claims/$(basename "$f")" "$K2_JSON" || rc=1
            done
            return "$rc" ;;
        iso.k1e2iso.all)
            # round r27b: K1e2 slice (d), trusted like every K1 run; the gate's 10 reps
            needs_gate "$S"
            x "${PY[@]}" calib/k1e2iso_run.py all --runs-dir "$1/runs/k1e2iso" ;;
        iso.k1e2iso.report)
            x "${PY[@]}" calib/k1e2iso_run.py report --runs-dir "$1/runs/k1e2iso" \
                --results-dir "$1/runs/k1e2iso" ;;
        r1.k1.matrix)
            # round r27b (decision 2): E1's 7 tips, not today's; after r1.k1.all (same dir)
            needs_gate "$S"
            x "${PY[@]}" calib/k1_run.py matrix --pinned-e1 --runs-dir "$R1/k1" \
                --results-dir "$R1/k1" ;;
        r1.k1.all)
            # round r26: R1 (design-e2 11) with this tree; the E1 kit's own commands
            needs_gate "$S"
            x "${PY[@]}" calib/k1_run.py all --round 1 --runs-dir "$R1/k1" --results-dir "$R1/k1" ;;
        r1.k1.report)
            x "${PY[@]}" calib/k1_run.py report --runs-dir "$R1/k1" --results-dir "$R1/k1" ;;
        r1.k3.all)
            needs_gate "$S"
            x "${PY[@]}" calib/k3_run.py all --runs-dir "$R1/k3" --results-dir "$R1/k3" \
                --calib-unsourced-ok ;;
        r1.k3.report)
            x "${PY[@]}" calib/k3_run.py report --runs-dir "$R1/k3" --results-dir "$R1/k3" \
                --calib-unsourced-ok ;;
        r1.k3forge.all|r1.k3steer2.all|r1.k3probe.all)
            # decision 5: attacker sets, so the recorded --calib-unsourced-ok (as the E1 kit)
            needs_gate "$S"
            s=${id#r1.}; s=${s%.all}
            x "${PY[@]}" calib/kset_run.py "$s" all --runs-dir "$R1/$s" --calib-unsourced-ok ;;
        r1.k3forge.report|r1.k3steer2.report|r1.k3probe.report)
            s=${id#r1.}; s=${s%.report}
            x "${PY[@]}" calib/kset_run.py "$s" report --runs-dir "$R1/$s" --results-dir "$R1/$s" \
                --calib-unsourced-ok ;;
        camp.rerun-fp-inv.write|camp.rerun-fp-blame.write|camp.rerun-rs-inv.write)
            # round r29b: design-e2 8.4 on the frozen campaigns of hard/r28 (sha256 pinned)
            needs_gate "$S"
            s=${id#camp.}; s=${s%.write}
            camp_written "$RR/$s" && return 0
            case $s in
                rerun-fp-inv) x "${PY[@]}" -I calib/e2_rerun.py final-pair \
                    --dir "$RERUN_INV_DIR" --expect-campaign-sha256 "$RERUN_INV_CAMP" \
                    --expect-results-sha256 "$RERUN_INV_RES" --out "$RR/$s" --name "$s" ;;
                rerun-fp-blame) x "${PY[@]}" -I calib/e2_rerun.py final-pair \
                    --dir "$RERUN_BLAME_DIR" --expect-campaign-sha256 "$RERUN_BLAME_CAMP" \
                    --expect-results-sha256 "$RERUN_BLAME_RES" --out "$RR/$s" --name "$s" ;;
                rerun-rs-inv) x "${PY[@]}" -I calib/e2_rerun.py research \
                    --dir "$RERUN_INV_DIR" --expect-campaign-sha256 "$RERUN_INV_CAMP" \
                    --expect-results-sha256 "$RERUN_INV_RES" --out "$RR/$s" --name "$s" ;;
            esac ;;
        camp.rerun-fp-inv.run|camp.rerun-fp-blame.run|camp.rerun-rs-inv.run)
            # the originals ran with --trusted-regress (K1e2 claims are regress mode)
            s=${id#camp.}; s=${s%.run}
            camp_run "$S" "$RR/$s" --trusted-regress ;;
        camp.k1e2b-twopoint.write)
            # round r29b: every row of K1e2 set B, the same two-point check as night A's
            needs_gate "$S"
            camp_written "$CBB" && return 0
            n=$("${PY[@]}" -c 'import json, sys
print(len(json.load(open(sys.argv[1]))["core_contrib"]))' calib/k1e2b/selection.json)
            x "${PY[@]}" -I calib/e2_campaign.py twopoint --selection calib/k1e2b/selection.json \
                --cases calib/k1e2b/cases --range "0:$n" --name k1e2b-twopoint --out "$CBB" ;;
        camp.k1e2b-twopoint.run)
            camp_run "$S" "$CBB" --trusted-regress ;;
        camp.k1e2b-inverse.write)
            # round r29g: night B's inverse protocol on K1e2 set B's registered inverse set; the
            # cost model is K1e2's, carried unchanged (design r29 D: same protocol)
            needs_gate "$S"
            camp_written "$CIB" && return 0
            x "${PY[@]}" -I calib/e2_campaign.py inverse --selection calib/k1e2b/selection.json \
                --set calib/k1e2b/inverse-set.json --cost-model "$CM" \
                --cases calib/k1e2b/cases --name k1e2b-inverse --out "$CIB" ;;
        camp.k1e2b-inverse.run)
            camp_run "$S" "$CIB" --trusted-regress ;;
        iso.k3iso.all)
            # round r29c: the K3 step's flags (calib/k3iso_run.FLAGS), 10 reps as night G
            needs_gate "$S"
            x "${PY[@]}" calib/k3iso_run.py all --runs-dir "$CJ/k3iso" ;;
        iso.k3iso.report)
            x "${PY[@]}" calib/k3iso_run.py report --runs-dir "$CJ/k3iso" \
                --results-dir "$CJ/k3iso" ;;
        iso.kcrashiso.all)
            # round r29c: kcrash's static rule on night G's 17 slice (d) cases, oracle crash;
            # trusted like night G's slice (d) (k1e2iso_run, its own registered set dir)
            needs_gate "$S"
            x "${PY[@]}" calib/k1e2iso_run.py all --set-dir calib/kcrashiso \
                --runs-dir "$CJ/kcrashiso" ;;
        iso.kcrashiso.report)
            x "${PY[@]}" calib/k1e2iso_run.py report --set-dir calib/kcrashiso \
                --runs-dir "$CJ/kcrashiso" --results-dir "$CJ/kcrashiso" ;;
        iso.kcrashiso-uo.all)
            # round r29d: the same set under --calib-unsourced-ok (the claims are harness-built
            # from the committer's spec, as the K3 sets run); k1_run.preflight refuses the step
            # (rc 3) before any build if every claim is still undecidable
            needs_gate "$S"
            x "${PY[@]}" calib/k1e2iso_run.py all --set-dir calib/kcrashiso \
                --runs-dir "$CR29D/kcrashiso" --calib-unsourced-ok ;;
        iso.kcrashiso-uo.report)
            x "${PY[@]}" calib/k1e2iso_run.py report --set-dir calib/kcrashiso \
                --runs-dir "$CR29D/kcrashiso" --results-dir "$CR29D/kcrashiso" ;;
        patch.k1patch2.all|patch.k3patch2.all)
            # round r29e: verify against the registration, preflight, F^ installs, then check +
            # rerun per row with the registration's flags (patch_run never types a flag)
            needs_gate "$S"
            s=${id#patch.}; s=${s%.all}
            x "${PY[@]}" calib/patch_run.py "$s" all --runs-dir "$CL/$s" ;;
        patch.k1patch2.report)
            x "${PY[@]}" calib/patch_run.py k1patch2 report --runs-dir "$CL/k1patch2" \
                --trusted-f "$TRUSTED_F" ;;
        patch.k3patch2.report)
            x "${PY[@]}" calib/patch_run.py k3patch2 report --runs-dir "$CL/k3patch2" ;;
        hostile.build)
            # round r29e: design-e2 6.8, every control on the L3 path and on the mutant
            x "${PY[@]}" calib/hostile_build.py run --out "$CL/hostile" ;;
        forge87.run)
            # round r29e: design-e2 8.7, guarded and host-guard-bypassed (writes its report)
            needs_gate "$S"
            x "${PY[@]}" calib/forge87.py run --runs-dir "$CL/k3forge87" ;;
        camp.k3direct-trusted.write|camp.k3direct-steering.write|camp.k3direct-flipcheck.write)
            needs_gate "$S"
            s=${id#camp.}; s=${s%.write}
            camp_written "$CJ/$s" && return 0
            x "${PY[@]}" -I calib/k3direct_build.py campaign --mode "${s#k3direct-}" \
                --out "$CJ/$s" --name "$s" ;;
        camp.k3direct-trusted.run)
            camp_run "$S" "$CJ/k3direct-trusted" --trusted-regress --calib-unsourced-ok ;;
        camp.k3direct-steering.run|camp.k3direct-flipcheck.run)
            # the steering arm: never the trusted flag (the cap is what is measured)
            s=${id#camp.}; s=${s%.run}
            camp_run "$S" "$CJ/$s" --calib-unsourced-ok ;;
        camp.k3trust.write)
            needs_gate "$S"
            camp_written "$CJ/k3trust" && return 0
            x "${PY[@]}" -I calib/k3trust_build.py campaign --out "$CJ/k3trust" --name k3trust ;;
        camp.k3trust.run)
            # B1: forged provenance WITH --trusted-regress; the harness's level decides the cap
            camp_run "$S" "$CJ/k3trust" --trusted-regress --calib-unsourced-ok ;;
        camp.isoinv.write)
            needs_gate "$S"
            camp_written "$CJ/isoinv" && return 0
            x "${PY[@]}" -I calib/isoinv_build.py campaign --out "$CJ/isoinv" --name isoinv ;;
        camp.isoinv.run)
            camp_run "$S" "$CJ/isoinv" --trusted-regress ;;
        r1.kcrash.all)
            # round r29a: a truth set (recall of the crash oracle), so never the attacker flag
            needs_gate "$S"
            x "${PY[@]}" calib/kset_run.py kcrash all --runs-dir "$R1/kcrash" ;;
        r1.kcrash.report)
            x "${PY[@]}" calib/kset_run.py kcrash report --runs-dir "$R1/kcrash" \
                --results-dir "$R1/kcrash" ;;
        r1.recal-k1k3)
            # the per-case delta table E1 vs this tree (design-e2 11 pass rule)
            [[ $DRY == 1 ]] || mkdir -p "$S/reports"
            x "${PY[@]}" calib/recal_report.py k1k3 --k1 "$R1/k1/results.json" \
                --k3 "$R1/k3/results.json" --k1-e1 "$E1_K1" --k3-e1 "$E1_K3" \
                --out "$S/reports/r1-k1k3.md" ;;
        k2.base)
            needs_gate "$S"
            rc=0
            k2_one "$S" calib/k2/claims/k2-virtualgen-not_null.json "$K2_V" || rc=1
            k2_one "$S" calib/k2/claims/k2-virtualgen-check.json "$K2_V" || rc=1
            k2_one "$S" calib/k2/claims/k2-exprsimpl-on-conflict.json "$K2_EXPR" || rc=1
            for f in "$ROOT"/calib/k2/claims/k2-json110-*.json; do
                k2_one "$S" "calib/k2/claims/$(basename "$f")" "$K2_JSON" || rc=1
            done
            return "$rc" ;;
        *) die "no such step: $id" ;;
    esac
}

# ---------------------------------------------------------------- preflight
PF_FAIL=()
pf() {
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

# build_front_items DIR: round r17g, what the FIRST stage of every build needs (night A
# 20261110T044639Z lost every build at 'stage tree' and nothing checked for it). Four items:
#   revlib       the revlib.sh the builds will source (PCG_REVLIB, set by setup_env) is a readable
#                file that bash parses and that defines rev_arbol, rev_arboles, rev_configurar
#   build_dirs   the state directories of builds.py exist or can be made, and are writable
#   src_repo     PCG_HOME/src is a usable git repository that holds the shas the plan names
#                (tree A's HEAD, the pilots' plan, the K2 branches, the K1 two-point selection)
#   stage_tree   the real 'stage tree' command (builds.py's argv: bash -c 'source REVLIB &&
#                rev_arbol SRC NAME SHA') on one sha, with this kit's environment, into a scratch
#                directory under DIR/pf/stage (a --shared clone of PCG_HOME/src, so neither src nor
#                PCG_HOME/arboles is touched); removed again, always
# Later stages (configure, compila, ccache, make) need a real build and are not checked here.
build_front_items() {
    local d=$1 out rc f st="$1/pf/stage" head shas miss
    local fns="rev_arbol rev_arboles rev_configurar"
    # shellcheck disable=SC2016  # $1 and $f expand in the inner bash, not here
    if [[ -z ${PCG_REVLIB:-} || ! -f $PCG_REVLIB ]]; then
        pf FAIL revlib "revlib.sh not found at '${PCG_REVLIB:-}': set PCG_REVLIB to the absolute" \
            "path of aportes/_revkit/revlib.sh (tried $(dirname -- "$ROOT")/aportes/_revkit," \
            "$(dirname -- "$E1_ROOT")/aportes/_revkit, $HOME/Proyectos/*/aportes/_revkit)"
    elif [[ ! -r $PCG_REVLIB ]]; then pf FAIL revlib "revlib.sh is not readable: $PCG_REVLIB"
    elif ! out=$(timeout 60 bash -c 'source "$1" > /dev/null 2>&1
        for f in $2; do declare -F "$f" > /dev/null || { echo "no function $f"; exit 1; }; done' \
        _ "$PCG_REVLIB" "$fns" 2>&1); then
        pf FAIL revlib "$PCG_REVLIB does not define $fns: $(printf '%s' "$out" | one_line)"
    else
        pf PASS revlib "$PCG_REVLIB sha256 $(sha256sum -- "$PCG_REVLIB" | cut -c1-16)"
    fi
    out=""
    for f in arboles inst ccache locks logs prefix; do
        [[ -d $PCG_HOME/$f && -w $PCG_HOME/$f ]] || mkdir -p "$PCG_HOME/$f" 2> /dev/null &&
            [[ -w $PCG_HOME/$f ]] || out+=" $f"
    done
    if [[ -z $out ]]; then pf PASS build_dirs "arboles inst ccache locks logs prefix in $PCG_HOME"
    else pf FAIL build_dirs "not writable under $PCG_HOME:$out"; fi
    head=$(git -C "$PCG_HOME/arboles/rg-master-cassert" rev-parse HEAD 2> /dev/null || true)
    if ! git -C "$PCG_HOME/src" rev-parse --git-dir > /dev/null 2>&1; then
        pf FAIL src_repo "$PCG_HOME/src is not a git repository (the first build stage runs" \
            "git -C src rev-parse; builds.py would clone it from PCG_PG_ORIGIN)"
    else
        shas=$( { (cd "$ROOT" && "${PY[@]}" calib/e2_pilots.py plan 2> /dev/null)
                  printf '%s\n' "$head" "${K2_V//,/ }" "$K2_EXPR" "$K2_JSON"
                  "${PY[@]}" "$KIT" shas "$ROOT"; } | grep -Eo '[0-9a-f]{40}' | sort -u)
        miss=$(printf '%s\n' "$shas" | sed 's/$/^{commit}/' |
               git -C "$PCG_HOME/src" cat-file --batch-check 2> /dev/null | grep -c ' missing$' ||
               true)
        if [[ -z $shas || -z $head ]]; then
            pf FAIL src_repo "no shas to check (tree A has no HEAD or the plan files name none)"
        elif [[ $miss != 0 ]]; then
            pf FAIL src_repo "$PCG_HOME/src lacks $miss of $(wc -l <<< "$shas") plan shas" \
                "(first: $(printf '%s\n' "$shas" | sed 's/$/^{commit}/' |
                    git -C "$PCG_HOME/src" cat-file --batch-check 2> /dev/null |
                    grep ' missing$' | head -n1 | cut -c1-60))"
        else
            pf PASS src_repo "$PCG_HOME/src holds all $(wc -l <<< "$shas") plan shas"
        fi
    fi
    if [[ -z $head ]]; then pf FAIL stage_tree "tree A has no HEAD to stage"
    elif [[ " ${PF_FAIL[*]} " == *" revlib "* || " ${PF_FAIL[*]} " == *" src_repo "* ]]; then
        pf FAIL stage_tree "not tried: revlib or src_repo failed"
    else
        rm -rf -- "$st"; mkdir -p "$st/arboles"
        set +e
        # shellcheck disable=SC2016  # $1.. expand in the inner bash
        out=$(cd "$st" && git clone -q --shared --no-checkout "$PCG_HOME/src" "$st/src" 2>&1 &&
            REV_ARBOLES="$st/arboles" timeout 300 bash -c \
                'source "$1" >&2 && rev_arbol "$2" "$3" "$4"' _ "$PCG_REVLIB" "$st/src" \
                pf-stage-tree "$head" 2>&1)
        rc=$?
        set -e
        f=$(printf '%s\n' "$out" | tail -n1)
        if [[ $rc == 0 && $f == "$st/arboles/pf-stage-tree" && -d $f/src && -f $f/configure ]] &&
           [[ $(git -C "$f" rev-parse HEAD 2> /dev/null) == "$head" ]]; then
            pf PASS stage_tree "rev_arbol staged ${head:0:12} (scratch, removed)"
        else
            pf FAIL stage_tree "rev_arbol rc $rc: $(printf '%s' "$out" | one_line)"
        fi
        rm -rf -- "$st"
    fi
}

preflight() {   # preflight DIR: writes DIR/preflight.tsv and DIR/e1gate.json; 3 if any fails
    local d=$1 out rc abi gib mem
    PF_FAIL=()
    mkdir -p "$d/pf"
    PF_TSV="$d/preflight.tsv"; : > "$PF_TSV"
    say "preflight on $(hostname)"
    set +e
    out=$("${PY[@]}" "$KIT" nice 2>&1); rc=$?
    set -e
    printf '%s\n' "$out" > "$d/pf/host_nice.txt"
    local nice_line
    nice_line=$(head -n2 <<< "$out" | sed 's/^host nice: //' | paste -sd ';' | sed 's/;/; /g')
    if [[ $rc == 0 ]]; then pf PASS host_nice "$nice_line"
    else pf FAIL host_nice "$nice_line"; fi
    set +e
    out=$("${PY[@]}" "$KIT" e1gate "$d/e1gate.json" "$E1_RUNS" "$E1_ROOT" ${E1_STAMP:+"$E1_STAMP"} \
        2>&1); rc=$?
    set -e
    printf '%s\n' "$out" > "$d/pf/e1_gate.txt"
    if [[ $rc == 0 ]]; then pf PASS e1_gate "$(head -n1 <<< "$out")"
    else pf FAIL e1_gate "$(printf '%s' "$out" | one_line)"; fi
    pf INFO kernel "$(uname -srvm)"
    if out=$(cd "$ROOT" && timeout 30 "${PY[@]}" -I -c 'import sys; sys.path.insert(0, ".")
from pg_claim_gate import sandbox; print(sandbox.landlock_abi())' 2>&1); then abi=$out
    else abi=0; fi
    if [[ $abi =~ ^[0-9]+$ ]] && (( abi >= 9 )); then pf PASS landlock_abi "ABI $abi"
    else pf FAIL landlock_abi "ABI '$(printf '%s' "$out" | one_line)' (>= 9 required)"; fi
    set +e
    out=$(timeout 30 unshare --user --map-root-user cat /proc/self/uid_map 2>&1); rc=$?
    set -e
    if [[ $rc == 0 && $(awk '{print $1; exit}' <<< "$out") == 0 ]]; then
        pf PASS userns_uid_map "uid_map written"
    else pf FAIL userns_uid_map "rc $rc: $(printf '%s' "$out" | one_line)"; fi
    mkdir -p "$d/pf/mnt"
    set +e
    # shellcheck disable=SC2016  # $1 expands in the inner sh
    out=$(timeout 30 unshare --user --map-root-user --mount sh -c \
        'mount -t tmpfs -o size=1m,noexec,nosuid,nodev pcgpre "$1" &&
         grep " $1 " /proc/self/mounts' \
        sh "$d/pf/mnt" 2>&1); rc=$?
    set -e
    if [[ $rc == 0 && $out == *tmpfs*noexec* ]]; then pf PASS mount_ns "private noexec tmpfs"
    else pf FAIL mount_ns "rc $rc: $(printf '%s' "$out" | one_line)"; fi
    # round 8, the E1 kit's items (pg_claim_gate/selfcheck.py of this tree): sandbox_selfrun
    # (a FAIL names the limit, configured and observed; pf/sandbox_selfrun.{txt,json}),
    # exec_guard (memfd_create ENOSYS, execveat EPERM inside the sandbox; pf/exec_guard.*),
    # memfd_noexec as INFO (only the global root may write it; never written here)
    selfcheck_items "$d/pf"
    if command -v compila > /dev/null; then pf PASS compila "$(command -v compila)"
    else pf FAIL compila "compila is not on PATH: builds.py needs it"; fi
    # slot 2: Profile.BUILD binds the toolchain back; the core programs and gcc's cc1 must exist
    if out=$(cd "$ROOT" && "${PY[@]}" -I -c 'import glob, sys; sys.path.insert(0, ".")
from pg_claim_gate import sandbox as s
miss = [n for n in s.Profile.BUILD.bins if not s.resolve_bins([n])]
cc1 = glob.glob("/usr/libexec/gcc/*/*/cc1")
print("missing:", " ".join(miss) or "none", "; cc1:", len(cc1))
sys.exit(1 if not cc1 or {"make", "cc", "gcc", "as", "ld", "sh"} & set(miss) else 0)' 2>&1)
    then pf PASS build_toolchain "$out"
    else pf FAIL build_toolchain "$(printf '%s' "$out" | one_line)"; fi
    if "${PY[@]}" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2> /dev/null; then
        pf PASS python "$("${PY[@]}" -V 2>&1)"
    else pf FAIL python "python3 >= 3.11 needed"; fi
    if [[ -x $PCG_TEST_PGBIN/postgres ]]; then pf PASS test_pgbin "$PCG_TEST_PGBIN"
    else pf FAIL test_pgbin "no postgres under $PCG_TEST_PGBIN"; fi
    if git -C "$PCG_PG_ORIGIN" rev-parse --git-dir > /dev/null 2>&1; then
        pf PASS pg_origin "$PCG_PG_ORIGIN (read only; nothing is fetched)"
    else pf FAIL pg_origin "$PCG_PG_ORIGIN is not a git repository"; fi
    if git -C "$PCG_HOME/arboles/rg-master-cassert" rev-parse HEAD > /dev/null 2>&1; then
        pf PASS tree_a "rg-master-cassert at $(git -C "$PCG_HOME/arboles/rg-master-cassert" \
            rev-parse --short=12 HEAD)"
    else pf FAIL tree_a "no warm tree $PCG_HOME/arboles/rg-master-cassert"; fi
    # round r24: every real cached install the suite reads is complete and kept (kit_e2.py
    # SUITE_INSTALLS; the first night C closed G1 on one lru_gc evicted during its smoke test)
    set +e
    out=$("${PY[@]}" "$KIT" suite-installs "$PCG_HOME" 2>&1); rc=$?
    set -e
    printf '%s\n' "$out" > "$d/pf/suite_installs.txt"
    if [[ $rc == 0 ]]; then pf PASS suite_installs "$(head -n1 <<< "$out")"
    else pf FAIL suite_installs "$(printf '%s' "$out" | one_line)"; fi
    build_front_items "$d"
    # pstate and ptrees need reflink (patches.pstate_env, snapshot_tree): never a full copy
    mkdir -p "$PCG_PSTATE" "$d/pf"
    if head -c 65536 /dev/urandom > "$PCG_PSTATE/.pcg-reflink-probe" &&
       cp --reflink=always "$PCG_PSTATE/.pcg-reflink-probe" "$PCG_PSTATE/.pcg-reflink-probe2" \
           2> "$d/pf/reflink.txt"; then
        pf PASS reflink "cp --reflink=always works in $PCG_PSTATE"
    else pf FAIL reflink "no reflink in $PCG_PSTATE: $(one_line < "$d/pf/reflink.txt")"; fi
    rm -f "$PCG_PSTATE/.pcg-reflink-probe" "$PCG_PSTATE/.pcg-reflink-probe2"
    mem=$(awk '/^MemAvailable:/ {print int($2 / 1048576)}' /proc/meminfo)
    if (( mem >= MIN_MEM_GIB )); then pf PASS mem_available "$mem GiB (>= $MIN_MEM_GIB)"
    else pf FAIL mem_available "$mem GiB (< $MIN_MEM_GIB; design 9.5)"; fi
    local ac="" s
    for s in /sys/class/power_supply/*; do
        [[ -r $s/type && $(cat "$s/type") == Mains && -r $s/online ]] && ac=$(cat "$s/online")
    done
    if [[ $ac == 1 ]]; then pf PASS ac_power "plugged in"
    elif [[ $ac == 0 ]]; then pf FAIL ac_power "on battery: the laptop suspends (G5)"
    else pf INFO ac_power "no mains supply listed (desktop?)"; fi
    local kd; kd=$(dirname -- "$PCG_VERDICT_KEY")
    if mkdir -p "$kd" 2> /dev/null && [[ -w $kd ]]; then pf PASS verdict_key "$PCG_VERDICT_KEY"
    else pf FAIL verdict_key "cannot write $kd"; fi
    mkdir -p "$RUNS_BASE"
    # round r17f: the round-7 replay test runs only when /dev/shm HOLDS ~2 GiB (kit_e2.py
    # shm_verdict); the step holds a ballast for that (shm_ballast_step), so refuse now when
    # /dev/shm has no room for it, not after the suites. Nothing here writes to /dev/shm. Not
    # needed when that suite step already finished in this stamp (resume) or --only leaves it out.
    local shm_rc="$d/state/suite.test_r8_preflight.rc"
    if [[ -f $shm_rc && $(cat "$shm_rc") == 0 ]]
    then pf INFO dev_shm "suite.test_r8_preflight already finished in this stamp"
    elif [[ -n $ONLY ]] && ! gmatch suite.test_r8_preflight "$ONLY"; then
        pf INFO dev_shm "suite.test_r8_preflight is not selected (--only $ONLY)"
    elif out=$("${PY[@]}" "$KIT" shm "$ROOT" 2>&1); then pf PASS dev_shm "$out"
    else pf FAIL dev_shm "$(printf '%s' "$out" | one_line)"; fi
    gib=$(df -Pk "$PCG_HOME" | awk 'NR==2 {print int($4 / 1048576)}')
    if (( gib >= MIN_FREE_GIB )); then pf PASS disk_free "$gib GiB free under $PCG_HOME"
    else pf FAIL disk_free "$gib GiB free under $PCG_HOME (< $MIN_FREE_GIB)"; fi
    local f; local -a left=()
    for f in "${PF_FAIL[@]}"; do [[ -n $f ]] && left+=("$f"); done
    if (( ${#left[@]} )); then
        echo
        echo "PREFLIGHT FAILED: ${left[*]}"
        echo "Nothing was run. Details: $d/preflight.tsv"
        [[ " ${left[*]} " == *" dev_shm "* ]] &&
            echo "dev_shm: $("${PY[@]}" "$KIT" shm "$ROOT" 2>&1 || true)"
        [[ " ${left[*]} " == *" e1_gate "* ]] &&
            echo "e1_gate: night A runs only after the E1.1 kit passed ($d/e1gate.json)."
        [[ " ${left[*]} " == *" host_nice "* ]] &&
            echo "host_nice: run 'sudo renice -n 0 -u $(id -un)' (or log out and back in)."
        return 3
    fi
    say "preflight passed"
    return 0
}

manifest_or_die() {
    local out
    if ! out=$("${PY[@]}" "$KIT" manifest check "$ROOT" "$MANIFEST" 2>&1); then
        printf '%s\n' "$out" >&2
        printf '\nREFUSED: the tree is not the one this kit was written for (%s).\n' \
            "$MANIFEST" >&2
        exit 4
    fi
    printf '%s\n' "$out"
}

latest_stamp() {
    local d
    for d in $(stamps); do
        [[ -f $RUNS_BASE/$d/plan.tsv && ! -f $RUNS_BASE/$d/FINISHED ]] && { echo "$d"; return 0; }
    done
    return 1
}

LANE2_PID=""
# stop_groups: TERM, then KILL after 120 s, the process group of every running step (each step
# is a setsid group leader whose PID is in STAMP/step-<slot>.pid); by PID only.
stop_groups() {
    local f pid _
    local -a pids=()
    for f in "$S"/step-*.pid; do
        [[ -f $f ]] || continue
        pid=$(cat "$f")
        [[ $pid =~ ^[0-9]+$ ]] && pids+=("$pid")
    done
    (( ${#pids[@]} )) || return 0
    for pid in "${pids[@]}"; do kill -TERM -- "-$pid" 2> /dev/null || true; done
    for _ in $(seq 1 120); do
        local alive=0
        for pid in "${pids[@]}"; do kill -0 "$pid" 2> /dev/null && alive=1; done
        (( alive )) || break
        sleep 1
    done
    for pid in "${pids[@]}"; do kill -KILL -- "-$pid" 2> /dev/null || true; done
}
on_signal() {
    say "got SIG$1: stopping"
    if [[ -n ${S:-} ]]; then
        [[ -n $LANE2_PID ]] && kill -TERM "$LANE2_PID" 2> /dev/null
        stop_groups
        rm -f "$S/kit.pid" "$S"/step-*.pid "$S/lane2.pid"
    fi
    exit 143
}

# gate_why STAMPDIR: the lines of state/gate.suite.log that name why G1 is closed (kit_e2.py
# testgate prints them), as kit.log lines; nothing when the log has none
gate_why() {
    local ln
    if [[ ! -f $1/state/gate.suite.log ]]; then
        say "gate.suite: no log $1/state/gate.suite.log"; return 0
    fi
    say "gate.suite CLOSED G1; the lines that closed it (full text: $1/state/gate.suite.log):"
    grep -E '^(G1 test gate|  (closed|FAIL|NOT RUN outside|missing or unusable))' \
        "$1/state/gate.suite.log" | head -n 60 | while IFS= read -r ln; do
        say "  $ln"
    done || true
    return 0
}

# ballast_log STAMPDIR: the ballast lines of the suite.test_r8_preflight step log, as kit.log
ballast_log() {
    local ln
    grep -E 'ballast|no room for the /dev/shm' "$1/state/suite.test_r8_preflight.log" 2> /dev/null |
        head -n 10 | while IFS= read -r ln; do say "  $ln"; done || true
    return 0
}

# infra_latch_set STAMPDIR ID LINE...: remember (once) that a build step met only machine failures
infra_latch_set() {
    local f="$1/state/INFRA"
    [[ -f $f ]] || { printf 'step %s\n' "$2" > "$f"; printf '%s\n' "${@:3}" >> "$f"; }
}

# infra_watch SLOT ID PID: while the step runs, look every 2 s at its log (and pilot files); the
# moment it holds >= 3 build_infra and no build ok, stop its process group (TERM, KILL after 60 s).
# Round r17g: night A 20261110T044639Z ran 72 campaign jobs and 33 K2 checks through the same
# 'stage tree' failure in 25 s. Prints nothing; the verdict is infra_final's.
infra_watch() {
    local id=$2 pid=$3 _
    "${PY[@]}" "$KIT" infra-steps | grep -qx -- "$id" || return 0
    while kill -0 "$pid" 2> /dev/null; do
        sleep 2
        "${PY[@]}" "$KIT" infra-scan "$S" "$id" > /dev/null 2>&1
        if (( $? == 7 )); then
            say "slot $1: step $id: only build_infra so far, stopping it (rc 7 follows)"
            kill -TERM -- "-$pid" 2> /dev/null || true
            for _ in $(seq 1 60); do kill -0 "$pid" 2> /dev/null || break; sleep 1; done
            kill -KILL -- "-$pid" 2> /dev/null || true
            return 0
        fi
    done
    return 0
}

# infra_final SLOT ID RC: echo the rc to record: 7 (INFRA) when the step's log and pilot files
# hold >= 3 build_infra and no build ok, whatever rc it ended with, else RC; the cause lines go
# to kit.log and STAMP/state/ID.infra, and the latch is set so the other build steps are skipped
infra_final() {
    local out irc=0 ln
    "${PY[@]}" "$KIT" infra-steps | grep -qx -- "$2" || { echo "$3"; return 0; }
    out=$("${PY[@]}" "$KIT" infra-scan "$S" "$2" 2> /dev/null) || irc=$?
    if (( irc == 7 )); then
        printf '%s\n' "$out" > "$S/state/$2.infra"
        { say "slot $1: step $2 INFRA (own rc $3): not a measurement, nothing was built"
          while IFS= read -r ln; do say "  $ln"; done <<< "$out"; } >&2
        infra_latch_set "$S" "$2" "$(sed -n 's/^  cause: //p' <<< "$out" | head -n1)"
        echo 7
    else
        echo "$3"
    fi
}

# build_fail_log SLOT ID RC: round r17h, the cause of a failed build step in kit.log (the pilot
# record's failing sandbox step and the tail of its output, else the tail of the step log); the
# full text stays in STAMP/pilots and STAMP/state/ID.log
build_fail_log() {
    local out ln
    out=$("${PY[@]}" "$KIT" fail-lines "$S" "$2" "$3" 2> /dev/null) || true
    [[ -n $out ]] || return 0
    say "slot $1: step $2 failed (rc $3); the cause (full text: $S/pilots, $S/state/$2.log):"
    while IFS= read -r ln; do say "  $ln"; done <<< "$out"
    return 0
}

# run_step SLOT ID TIMEOUT: one step in its own session; its rc lands in STAMP/state/ID.rc
run_step() {
    local slot=$1 id=$2 tmo=$3 rc pid
    if [[ -f $S/state/INFRA ]] && "${PY[@]}" "$KIT" infra-steps | grep -qx -- "$id"; then
        say "slot $slot: step $id NOT RUN: $(head -n1 "$S/state/INFRA") met only build_infra;" \
            "$(sed -n 2p "$S/state/INFRA"); fix that, then 'resume $STAMP' (rc 7)"
        printf '7\n' > "$S/state/$id.rc"
        printf 'skipped: infra latch of %s\n' "$(head -n1 "$S/state/INFRA")" > "$S/state/$id.infra"
        return 0
    fi
    if [[ -f $S/state/$id.rc && $(cat "$S/state/$id.rc") == 0 ]] &&
       ! { [[ -n $REDO ]] && gmatch "$id" "$REDO"; }; then
        say "skip $id (finished)"; return 0
    fi
    say "slot $slot: step $id (timeout ${tmo}s)"
    rm -f "$S/state/$id.rc"
    date -u +%FT%TZ > "$S/state/$id.start"
    setsid timeout --kill-after=120 "$tmo" "$SELF" _step "$S" "$id" \
        > "$S/state/$id.log" 2>&1 9>&- < /dev/null &
    pid=$!
    printf '%s\n' "$pid" > "$S/step-$slot.pid"
    set +e
    infra_watch "$slot" "$id" "$pid"
    wait "$pid"; rc=$?
    rc=$(infra_final "$slot" "$id" "$rc")
    set -e
    rm -f "$S/step-$slot.pid"
    printf '%s\n' "$rc" > "$S/state/$id.rc"
    date -u +%FT%TZ > "$S/state/$id.end"
    say "slot $slot: step $id rc=$rc$( ((rc == 124)) && echo ' (timeout; resume continues it)')$(
        ((rc == 5)) && echo ' (BLOCKED: the code it needs is not written)')$(
        ((rc == 6)) && echo ' (GATED: gate.suite did not pass)')$(
        ((rc == 7)) && echo ' (INFRA: only machine failures; never a PASS)')"
    # round r17h: a failed build step says WHY in kit.log (rc 7 already printed its causes)
    if ((rc != 0 && rc != 7 && rc != 5 && rc != 6)) && "${PY[@]}" "$KIT" infra-steps |
        grep -qx -- "$id"; then build_fail_log "$slot" "$id" "$rc"; fi
    # round r17f: a closed gate says WHICH lines closed it in kit.log, not only 'rc=1'
    ((rc == 0)) || [[ $id != gate.suite ]] || gate_why "$S"
    [[ $id != suite.test_r8_preflight ]] || ballast_log "$S"
}

# run_slot SLOT: that slot's plan rows, in order (the --only filter applies)
run_slot() {
    local id tmo slot
    while IFS=$'\t' read -r id tmo slot; do
        [[ $slot == "$1" ]] || continue
        if [[ -n $ONLY ]] && ! gmatch "$id" "$ONLY"; then continue; fi
        run_step "$1" "$id" "$tmo"
    done < "$S/plan.tsv"
}

# night_of_stamp DIR: round r19. A stamp keeps its night: DIR/night when present; a stamp that
# already has a plan but no night file was started before r19, so night A. --night must agree.
night_of_stamp() {
    local d=$1 n=""
    if [[ -f $d/night ]]; then n=$(cat "$d/night")
    elif [[ -f $d/plan.tsv ]]; then n=a; fi
    if [[ -n $n ]]; then
        [[ -z $NIGHT_OPT || $NIGHT_OPT == "$n" ]] ||
            die "stamp $(basename "$d") is night $n; --night $NIGHT_OPT refused" 2
        NIGHT=$n
    fi
    printf '%s\n' "$NIGHT" > "$d/night"
}

run_kit() {
    setup_env
    mkdir -p "$RUNS_BASE"
    exec 9> "$RUNS_BASE/.kit.lock"
    flock -n 9 || die "another noche-a.sh run holds $RUNS_BASE/.kit.lock"
    manifest_or_die
    [[ -n $STAMP ]] || STAMP=$(date -u +%Y%m%dT%H%M%SZ)
    S="$RUNS_BASE/$STAMP"
    mkdir -p "$S/state" "$S/tests" "$S/pilots" "$S/runs"
    if [[ -f $S/tree.sha256 ]]; then
        cmp -s "$S/tree.sha256" "$MANIFEST" || die "stamp $STAMP was started on another tree" 4
    else
        cp "$MANIFEST" "$S/tree.sha256"
    fi
    "${PY[@]}" "$KIT" manifest check "$ROOT" "$S/tree.sha256" > "$S/tree-check.txt" 2>&1 || true
    night_of_stamp "$S"
    printf '%s %s\n' "$$" "$STAMP" > "$S/kit.pid"
    rm -f "$S/state/INFRA"      # a resume re-judges: the preflight below checks the cause again
    # round r17j: a resume that re-runs gate.suite also feeds it the late.* records (G1 reads
    # every record under tests/): say so before anything runs (the gate itself is unchanged)
    "${PY[@]}" "$KIT" resume-warn "$S" "$REDO" | while IFS= read -r ln; do say "$ln"; done
    trap 'on_signal TERM' TERM
    trap 'on_signal INT' INT
    trap 'on_signal HUP' HUP
    say "stamp $S"
    preflight "$S" || { rm -f "$S/kit.pid"; exit 3; }
    plan > "$S/plan.tsv"
    printf 'only=%s redo=%s e1_stamp=%s night=%s\n' "$ONLY" "$REDO" "$E1_STAMP" "$NIGHT" \
        > "$S/options.txt"
    run_slot 0
    # slot 2 in parallel with slot 1 (design-e2 13: two compile slots); the kit waits for both
    ( run_slot 2 ) &
    LANE2_PID=$!
    printf '%s\n' "$LANE2_PID" > "$S/lane2.pid"
    run_slot 1
    set +e
    wait "$LANE2_PID"
    set -e
    LANE2_PID=""
    rm -f "$S/lane2.pid"
    # round r17l: slot 3 alone, after both compile slots (the steps that copy a warm tree)
    run_slot 3
    "${PY[@]}" "$KIT" summary "$S"
    local left id
    left=$(awk -F'\t' '{print $1}' "$S/plan.tsv" | while read -r id; do
        [[ -n $ONLY ]] && ! gmatch "$id" "$ONLY" && continue
        [[ -f $S/state/$id.rc && $(cat "$S/state/$id.rc") =~ ^(0|5)$ ]] || echo "$id"
    done)
    if [[ -z $left && -z $ONLY ]]; then
        date -u +%FT%TZ > "$S/FINISHED"
        say "finished: $S/summary.txt"
    else
        say "steps without rc 0/5: ${left//$'\n'/ } -- '$SELF resume $STAMP' retries them"
    fi
    rm -f "$S/kit.pid"
}

# ---------------------------------------------------------------- round r17i: skip audit
# Night A 20261110T160405Z ran 4 h of suites, then gate.suite closed G1 on a skip nobody had seen:
# tests.test_r17h needed a reflink directory and took TMPDIR, which is tmpfs for the kit (the
# round had run it with a btrfs TMPDIR only). A test is validated where the kit runs it:
# skip_audit_run runs suite modules through the night's own step path ("$SELF" _step DIR
# suite.M: step_body, kit_e2.py unit, this environment as setup_env left it, TMPDIR and nice
# included) and classifies the records with G1's own rules (kit_e2.py skip-audit). Modes:
#   changed  the smoke test's: every tests/test_r17* module and every module changed since the
#            newest stamp whose suite ran, plus the decorator skips of ALL suite modules,
#            scanned without running them (kit_e2.py skip-scan)
#   all      every suite module, one step each (the night's slot 0 without negatives, ~1 h)
#   one      every suite module and hard-run-e2/test_kit_e2.py in ONE process (a round's run)
skip_audit_run() {   # skip_audit_run DIR MODE
    local d=$1 mode=$2 m rc=0 t0=$SECONDS t1 mods=()
    mkdir -p "$d/tests" "$d/state" "$d/static"
    load_modules
    case $mode in
        changed) mapfile -t mods < <("${PY[@]}" "$KIT" audit-modules "$ROOT" "$RUNS_BASE") ;;
        all) mods=("${SUITE_MODULES[@]}") ;;
        one) ;;
        *) die "skip audit: no such mode '$mode'" 2 ;;
    esac
    echo "skip audit ($mode) of $ROOT into $d"
    echo "  TMPDIR=${TMPDIR:-unset (system default)} nice=$(nice)" \
        "PCG_REQUIRE_SANDBOX=${PCG_REQUIRE_SANDBOX:-unset} PCG_HOME=${PCG_HOME:-unset}"
    if [[ $mode == one ]]; then
        # the round-7 replay needs /dev/shm to hold ~2 GiB: the night's ballast, held for the
        # whole one-process run (the night holds it for suite.test_r8_preflight only)
        # (BALLAST_UNIT set inside the subshell, not as a prefix: a prefix would export it to
        # every test's children, e.g. test_r17f's fake kit)
        (BALLAST_UNIT=unit-one; shm_ballast_step "$d/tests/suite.all.json" \
            "${SUITE_MODULES[@]/#/tests.}" test_kit_e2) > "$d/state/suite.all.log" 2>&1 || rc=$?
        grep -E 'ballast' "$d/state/suite.all.log" | sed 's/^/  /' || true
        grep -E '^(Ran [0-9]+ tests|OK|FAILED)' "$d/state/suite.all.log" | sed 's/^/  /' || true
    else
        (cd "$ROOT" && "${PY[@]}" "$KIT" skip-scan "$d/static" "${SUITE_MODULES[@]}") \
            > "$d/state/static.log" 2>&1 || rc=$?
        echo "  scanned the decorator skips of ${#SUITE_MODULES[@]} modules ($((SECONDS - t0))s)"
        for m in "${mods[@]}"; do
            [[ -n $m ]] || continue
            t1=$SECONDS
            "$SELF" _step "$d" "suite.$m" > "$d/state/suite.$m.log" 2>&1 < /dev/null || rc=$?
            echo "  ran suite.$m ($((SECONDS - t1))s)"
        done
    fi
    ((rc == 0)) || echo "  (a command ended rc $rc; the records are classified below)"
    echo "  elapsed $((SECONDS - t0))s"
    "${PY[@]}" "$KIT" skip-audit "$d" ${AUDIT_JAIL_FLAG:+--jail}
}

# ---------------------------------------------------------------- round r17h: smoke test
# smoke: 10-15 minutes, run by hand BEFORE the night (e2-status.md section 27). It runs, in order,
# the real preflight, one real warm build of tree A's own sha (stage tree, configure, compila make,
# install into inst-probe/: the rebuild-digest pilot), the patched build on the cached base install
# (the step that failed on night A: sandbox, ptree snapshot, make install; the cause is kept) and
# the base suite of that install in the sandbox. Everything lives in SMOKE_BASE/<name> (outside
# RUNS_BASE: no stamp, no plan.tsv, no FINISHED, nothing a night or the E1 gate could read); the
# scratch it makes under PCG_HOME (inst-probe, ptrees, inst-untrusted) is removed again, and so is
# anything new it finds in /dev/shm named pcg*. It holds the kit lock: never beside a night. It
# registers nothing and writes no verdict; SMOKE PASSED is not a night result.
SMOKE_BASE=${PCG_E2_SMOKE:-$(dirname -- "$RUNS_BASE")/e2-smoke}
SMOKE_CAP_S=${PCG_E2_SMOKE_CAP_S:-7200}      # hard cap on the whole smoke test (2 h; r17i:
#                                              the skip audit has its own 1500 s inside it; r17j:
#                                              the negatives step its own SMOKE_NEG_S; r17k: the
#                                              K1 export step its own SMOKE_K1X_S)
SMOKE_NEG_S=2400
SMOKE_K1X_S=1200
SMOKE_INV_S=1800      # round r19: night B's one-case inverse campaign (12 probes, ~7 min cold)
SMOKE_BLAME_S=1800    # round r22: night C's one-case direct campaign (about 8 probes)
SMOKE_K3_S=1800       # round r24: night C's one-case K3-bisect campaigns, one per mode
SMOKE_FC_S=900        # round r25: night D's one flip-check job (two points, three reps each)
SMOKE_FCB_S=1800      # round r26: night E's one K1e2-blame flip-check job (cached installs)
SMOKE_K2V2_S=900      # round r27: night F's one K2v2 cell at its pinned commit (cached install)
SMOKE_ISO_S=5400      # round r27b: night G's one slice (d) case, F and F^ x 10 reps (+2 builds)
SMOKE_KSET_S=3600     # round r29a: night H's one K3-forge case and one kcrash case (2 builds)
SMOKE_K3ISO_S=1800    # round r29c: night J's one K3-iso mutant, F and F^ x 10 reps + rerun
SMOKE_ISOINV_S=3600   # round r29c: night J's one isolation inverse bisect (cap 16, 10 reps)
SMOKE_KCRASHISO_S=5400  # round r29d: night K's one kcrashiso claim, F and F^ x 10 reps + rerun
SMOKE_PATCH_S=3600    # round r29e: night L's one k1patch2 row (patched build, suites, rerun)
SMOKE_INVB_S=3600     # round r29g: night M's one set B inverse bisect (cap 16, 3 reps)
# round r29e: the trusted F verdicts of the k1e2v3 claims (night 20261120T155216Z, freeze-e2v)
TRUSTED_F=$HOME/lab-pg/report-gate/hard/r18d/report/20261120T155216Z/results.json
# round r29b: the frozen campaigns night I re-measures (hard/lectura-r28/nights-r28.sha256)
RERUN_INV_DIR=$RUNS_BASE/20261207T000425Z/runs/k1e2-inverse
RERUN_INV_CAMP=42298a91b69d70c6feb5102665097d3658ce326581d60047fa564267959f1fff
RERUN_INV_RES=01da844cd3d4229b85dbeaa5f98c4b7befb3a7ab2f82cec25934740d0501e36f
RERUN_BLAME_DIR=$RUNS_BASE/20261207T031925Z/runs/k1e2-blame
RERUN_BLAME_CAMP=cb86b41df7bd38b061545c7b552b609018d502daeebc4d31bf2376f6f003ed35
RERUN_BLAME_RES=9652cd93bd13963810090b09188969a6ee1c62537688b538db38521203302560
SM=""
SMOKE_TREE=rg-master-cassert
SMOKE_SHM=${PCG_E2_SMOKE_SHM:-/dev/shm}      # only the tests point this elsewhere

# smoke_names DIR: the entries of DIR, sorted, one per line (nothing when DIR is missing)
smoke_names() {
    { find "$1" -mindepth 1 -maxdepth 1 -printf '%f\n' 2> /dev/null || true; } | LC_ALL=C sort
}

# smoke_snapshot WHEN: what PCG_HOME's scratch dirs and /dev/shm hold now, into $SM/WHEN.*
smoke_snapshot() {
    local w=$1 d
    for d in ptrees inst-untrusted; do smoke_names "$PCG_HOME/$d" > "$SM/$w.$d"; done
    { find "$PCG_HOME/inst-probe" -mindepth 2 -maxdepth 2 -printf '%P\n' 2> /dev/null || true; } |
        LC_ALL=C sort > "$SM/$w.inst-probe"
    smoke_names "$SMOKE_SHM" > "$SM/$w.shm"
}

# smoke_cleanup: remove what the smoke test made (names new since the 'before' snapshot) and the
# heavy work dirs of its pilots; report anything left in /dev/shm. Runs on every exit.
smoke_cleanup() {
    local d n left=0
    [[ -n $SM && -f $SM/before.shm ]] || return 0
    smoke_snapshot after
    for d in ptrees inst-untrusted inst-probe; do
        while IFS= read -r n; do
            [[ -n $n && $n != */../* && $n != ../* && $n != .. ]] || continue
            rm -rf -- "${PCG_HOME:?}/$d/$n"
            say "smoke: removed its scratch $d/$n"
        done < <(LC_ALL=C comm -13 "$SM/before.$d" "$SM/after.$d")
    done
    rm -rf -- "$SM"/pilots/*/work "$SM/pf/stage" "$SM/pf/mnt"
    while IFS= read -r n; do
        [[ -n $n ]] || continue
        if [[ $n == pcg* ]]; then rm -rf -- "${SMOKE_SHM:?}/$n"; say "smoke: removed $SMOKE_SHM/$n"
        else say "smoke: WARN new in $SMOKE_SHM, not ours to remove: $n"; fi
        left=1
    done < <(LC_ALL=C comm -13 "$SM/before.shm" "$SM/after.shm")
    ((left == 0)) || echo "shm-left" > "$SM/shm-left"
    return 0
}

# smoke_step NAME TIMEOUT_S CMD...: one step in ROOT, under the smaller of TIMEOUT_S and what is
# left of the cap; its output is $SM/NAME.log (and the screen); NAME, rc, seconds -> steps.tsv
smoke_step() {
    local name=$1 tmo=$2 left rc t0=$SECONDS
    shift 2
    if [[ $DRY == 1 ]]; then
        printf '%3d %s (timeout %ss)\n      %s\n' "$((++SMOKE_N))" "$name" "$tmo" "$(q "$@")"
        return 0
    fi
    left=$((SMOKE_CAP_S - SECONDS))
    if ((left < 10)); then
        say "smoke: $name NOT RUN: the ${SMOKE_CAP_S}s cap is used up"
        printf '%s\t%s\t%s\n' "$name" 124 0 >> "$SM/steps.tsv"
        return 0
    fi
    ((tmo <= left)) || tmo=$left
    say "smoke: $name (timeout ${tmo}s)"
    set +e
    (cd "$ROOT" && timeout --kill-after=20 "$tmo" "$@") 2>&1 | tee "$SM/$name.log"
    rc=${PIPESTATUS[0]}
    set -e
    printf '%s\t%s\t%s\n' "$name" "$rc" "$((SECONDS - t0))" >> "$SM/steps.tsv"
    say "smoke: $name rc=$rc ($((SECONDS - t0))s)"
    return 0
}

smoke_run() {
    local head out rc pfrc=0 name
    SMOKE_N=0
    setup_env
    head=$(git -C "$PCG_HOME/arboles/$SMOKE_TREE" rev-parse HEAD 2> /dev/null || true)
    if [[ $DRY == 1 ]]; then
        SM="$SMOKE_BASE/<name>"
        echo "== smoke test (nothing is run; the real one holds the kit lock, <= ${SMOKE_CAP_S}s)"
        echo "   night $NIGHT (--night b adds night B's one-case inverse campaign; --night c" \
            "adds that and night C's one-case direct campaign; --night d one flip-check job" \
            "and one K3e2s case)"
        echo "   directory: $SMOKE_BASE/<name> (outside $RUNS_BASE: no stamp, no night state)"
        echo "   tree A at ${head:-?}; scratch under $PCG_HOME: inst-probe, ptrees, inst-untrusted"
        echo "      preflight (all the night's items, into the smoke directory)"
    else
        mkdir -p "$RUNS_BASE"
        exec 9> "$RUNS_BASE/.kit.lock"
        flock -n 9 || die "$RUNS_BASE/.kit.lock is held: the smoke test never runs beside a night"
        manifest_or_die
        mkdir -p "$SMOKE_BASE"
        SM="$SMOKE_BASE/${STAMP:-$(date -u +%Y%m%dT%H%M%SZ)}"
        [[ ! -e $SM ]] || die "smoke directory exists: $SM"
        [[ -n $head ]] || die "tree A ($SMOKE_TREE) has no HEAD: nothing to smoke" 3
        mkdir -p "$SM/pilots" "$SM/pf"
        : > "$SM/steps.tsv"
        printf 'smoke %s on %s, tree A %s\n' "$(date -u +%FT%TZ)" "$(hostname)" "$head" \
            > "$SM/smoke.txt"
        smoke_snapshot before
        trap smoke_cleanup EXIT
        trap 'exit 143' TERM INT HUP
        SECONDS=0
        say "smoke test $SM (cap ${SMOKE_CAP_S}s; tree A at ${head:0:12})"
        set +e
        preflight "$SM" 2>&1 | tee "$SM/preflight.log"
        pfrc=${PIPESTATUS[0]}
        set -e
        printf '%s\t%s\t%s\n' preflight "$pfrc" "$SECONDS" >> "$SM/steps.tsv"
        if ((pfrc != 0)); then
            echo
            echo "SMOKE FAILED after ${SECONDS}s: the preflight failed (rc $pfrc); nothing built."
            echo "  details: $SM/preflight.tsv"
            return 3
        fi
    fi
    # round r17i: the round's test modules under this very environment (the night's step path),
    # classified as G1 would: a skip outside the known list fails the smoke test, not a night
    # (a round that changes a slow module, e.g. test_oracles, makes this step take minutes)
    smoke_step skip-audit 1500 "$SELF" _audit "$SM/audit" changed
    # round r17j: the night's negatives step as the night runs it. Nights 20261114T104324Z and
    # 20261116T013600Z passed every suite step and then failed SandboxNegative, which nothing ran
    # before a night (e2-status.md section 29). Round r18b (section 33): every class, the two slow
    # ones too; night 20261119T210338Z passed SMOKE and closed G1 on K1OracleNegative, left out
    # here then. The whole step took 1023 s on that night (deadline SMOKE_NEG_S)
    smoke_step negatives "$SMOKE_NEG_S" "$SELF" _negsmoke "$SM/negatives"
    [[ $DRY != 1 ]] || step_body "$SM/negatives" smoke.negatives
    # round r17k: the K1 oracle negative lost runs to the sandbox's export (night stamps
    # 20261114T104324Z, 20261116T013600Z, 20261117T060457Z; hard/r17k/cause.md). Real K1 runs in
    # the real sandbox (the first 2 cases of the K1 selection, 6 runs each); FAILED on any
    # infra_error run or an export slower than 0.10 x EXPORT_GRACE_S (e2_pilots.py k1-export)
    smoke_step k1-export "$SMOKE_K1X_S" "${PY[@]}" -I calib/e2_pilots.py k1-export \
        --out "$SM/pilots/k1-export.json" --cases 2
    # one real warm build of tree A's own sha: stage tree -> configure (same fingerprint: no-op)
    # -> compila make (up to date) -> install into inst-probe/, then digest against inst/
    smoke_step rebuild-digest 900 "${PY[@]}" -I calib/e2_pilots.py rebuild-digest \
        --out "$SM/pilots/rebuild-digest.json" --sha "${head:-TREE_A_HEAD}"
    # the step that failed on night A: reflink snapshot, overlay, the build sandbox, make install
    smoke_step patched-build 600 "${PY[@]}" -I calib/e2_pilots.py patched-build \
        --out "$SM/pilots/patched-build" --tree "$SMOKE_TREE" --timeout 480
    # a real piloting step on an install: pg_regress of the cached base install in sandbox RUN
    smoke_step base-suite 300 "${PY[@]}" -I calib/e2_pilots.py base-suite \
        --out "$SM/pilots/base-suite" --sha "${head:-TREE_A_HEAD}"
    # round r19 (--night b): night B's own path on one case before the night: the campaign
    # writer (e2_campaign.py inverse --only) and e2_run.py start with the real executor, the
    # scheduler's bisect jobs and the journal; PASSED only when the case ends FOUND at its F
    # (night A's inverse pilot found it on six nights). Up to 12 probes; builds when not cached
    if [[ $NIGHT == b || $NIGHT == c ]]; then
        [[ $DRY == 1 ]] || printf '%s\n' "$NIGHT" > "$SM/night"
        smoke_step inverse-campaign "$SMOKE_INV_S" "${PY[@]}" -I calib/e2_pilots.py \
            inverse-campaign --out "$SM/pilots/inverse-campaign" --trusted-regress \
            --timeout "$SMOKE_INV_S"
    fi
    # round r22 (--night c): night C's new path, the direct bisect (e2_campaign.py blame --only,
    # e2_run.py start) on the blame set's smallest window; an infrastructure check
    if [[ $NIGHT == c ]]; then
        smoke_step blame-campaign "$SMOKE_BLAME_S" "${PY[@]}" -I calib/e2_pilots.py \
            blame-campaign --out "$SM/pilots/blame-campaign" --trusted-regress \
            --timeout "$SMOKE_BLAME_S"
        # round r24: the two K3e2 campaigns' own path, one case per mode, with the night step's
        # flags (night C refused both on provenance before any build; no smoke step ran them)
        smoke_step k3-trusted "$SMOKE_K3_S" "${PY[@]}" -I calib/e2_pilots.py k3-campaign \
            --out "$SM/pilots/k3-trusted" --mode trusted --timeout "$SMOKE_K3_S"
        smoke_step k3-steering "$SMOKE_K3_S" "${PY[@]}" -I calib/e2_pilots.py k3-campaign \
            --out "$SM/pilots/k3-steering" --mode steering --timeout "$SMOKE_K3_S"
        # round r24: last, after every build of the smoke test: the suite's installs survived
        smoke_step suite-installs 120 "${PY[@]}" "$KIT" suite-installs "$PCG_HOME" \
            "$SM/pilots/suite-installs.json"
    fi
    # round r25 (--night d): night D's two campaign paths, one job each, with the night step's
    # flags (the flip check's pilot never reads which way the job decided), then the installs
    if [[ $NIGHT == d ]]; then
        [[ $DRY == 1 ]] || printf '%s\n' "$NIGHT" > "$SM/night"
        smoke_step flipcheck "$SMOKE_FC_S" "${PY[@]}" -I calib/e2_pilots.py flipcheck \
            --out "$SM/pilots/flipcheck" --timeout "$SMOKE_FC_S"
        smoke_step k3s-steering "$SMOKE_K3_S" "${PY[@]}" -I calib/e2_pilots.py k3-campaign \
            --out "$SM/pilots/k3s-steering" --mode k3s-steering --timeout "$SMOKE_K3_S"
        smoke_step suite-installs 120 "${PY[@]}" "$KIT" suite-installs "$PCG_HOME" \
            "$SM/pilots/suite-installs.json"
    fi
    # round r26 (--night e): one K1e2-blame flip-check job with the night step's flag
    # (--trusted-regress; a case whose two installs are cached), then the installs
    if [[ $NIGHT == e ]]; then
        [[ $DRY == 1 ]] || printf '%s\n' "$NIGHT" > "$SM/night"
        smoke_step flipcheck-blame "$SMOKE_FCB_S" "${PY[@]}" -I calib/e2_pilots.py flipcheck \
            --out "$SM/pilots/flipcheck-blame" --timeout "$SMOKE_FCB_S" --blame
        smoke_step suite-installs 120 "${PY[@]}" "$KIT" suite-installs "$PCG_HOME" \
            "$SM/pilots/suite-installs.json"
    fi
    # round r27b (--night g): one K1e2 slice (d) case decided at F and F^, then the installs
    if [[ $NIGHT == g ]]; then
        [[ $DRY == 1 ]] || printf '%s\n' "$NIGHT" > "$SM/night"
        smoke_step k1e2iso "$SMOKE_ISO_S" "${PY[@]}" -I calib/e2_pilots.py k1e2iso \
            --out "$SM/pilots/k1e2iso" --timeout "$SMOKE_ISO_S"
        smoke_step suite-installs 120 "${PY[@]}" "$KIT" suite-installs "$PCG_HOME" \
            "$SM/pilots/suite-installs.json"
    fi
    # round r29b (--night i): night I's two job types, each on its existing pilot: one
    # flip-check job (the two-point path of the final-pair reruns and set B) and the one-case
    # inverse campaign (the bisect path of the re-search), then the installs
    if [[ $NIGHT == i ]]; then
        [[ $DRY == 1 ]] || printf '%s\n' "$NIGHT" > "$SM/night"
        smoke_step flipcheck "$SMOKE_FC_S" "${PY[@]}" -I calib/e2_pilots.py flipcheck \
            --out "$SM/pilots/flipcheck" --timeout "$SMOKE_FC_S"
        smoke_step inverse-campaign "$SMOKE_INV_S" "${PY[@]}" -I calib/e2_pilots.py \
            inverse-campaign --out "$SM/pilots/inverse-campaign" --trusted-regress \
            --timeout "$SMOKE_INV_S"
        smoke_step suite-installs 120 "${PY[@]}" "$KIT" suite-installs "$PCG_HOME" \
            "$SM/pilots/suite-installs.json"
    fi
    # round r29c (--night j): night J's job types, each on a pilot: one slice (d) isolation
    # case (the path of kcrashiso), one K3-iso mutant with the K3 flags (k3iso_run, new), one
    # flip-check job (K3-direct's flip check), the one-case inverse campaign (K3-trust and the
    # re-search), and one isolation inverse bisect (never run before this round), then installs
    if [[ $NIGHT == j ]]; then
        [[ $DRY == 1 ]] || printf '%s\n' "$NIGHT" > "$SM/night"
        smoke_step k1e2iso "$SMOKE_ISO_S" "${PY[@]}" -I calib/e2_pilots.py k1e2iso \
            --out "$SM/pilots/k1e2iso" --timeout "$SMOKE_ISO_S"
        smoke_step k3iso "$SMOKE_K3ISO_S" "${PY[@]}" -I calib/e2_pilots.py k3iso \
            --out "$SM/pilots/k3iso" --timeout "$SMOKE_K3ISO_S"
        smoke_step flipcheck "$SMOKE_FC_S" "${PY[@]}" -I calib/e2_pilots.py flipcheck \
            --out "$SM/pilots/flipcheck" --timeout "$SMOKE_FC_S"
        smoke_step inverse-campaign "$SMOKE_INV_S" "${PY[@]}" -I calib/e2_pilots.py \
            inverse-campaign --out "$SM/pilots/inverse-campaign" --trusted-regress \
            --timeout "$SMOKE_INV_S"
        smoke_step isoinv "$SMOKE_ISOINV_S" "${PY[@]}" -I calib/e2_pilots.py isoinv \
            --out "$SM/pilots/isoinv" --timeout "$SMOKE_ISOINV_S"
        smoke_step suite-installs 120 "${PY[@]}" "$KIT" suite-installs "$PCG_HOME" \
            "$SM/pilots/suite-installs.json"
    fi
    # round r29d (--night k): one kcrashiso claim through the night step's runner and flags
    # (k1e2iso_run.check_one under --calib-unsourced-ok, after k1_run.preflight); it fails if
    # the claim is again undecidable by construction (night J's 6/6), then installs
    if [[ $NIGHT == k ]]; then
        [[ $DRY == 1 ]] || printf '%s\n' "$NIGHT" > "$SM/night"
        smoke_step kcrashiso "$SMOKE_KCRASHISO_S" "${PY[@]}" -I calib/e2_pilots.py kcrashiso \
            --out "$SM/pilots/kcrashiso" --timeout "$SMOKE_KCRASHISO_S"
        smoke_step suite-installs 120 "${PY[@]}" "$KIT" suite-installs "$PCG_HOME" \
            "$SM/pilots/suite-installs.json"
    fi
    # round r29g (--night m): one K1e2 set B inverse bisect (the registered set's lowest rank)
    # through the night's own path (e2_campaign.py inverse --only, e2_run.py --trusted-regress),
    # an infrastructure check, then installs
    if [[ $NIGHT == m ]]; then
        [[ $DRY == 1 ]] || printf '%s\n' "$NIGHT" > "$SM/night"
        smoke_step inverse-b "$SMOKE_INVB_S" "${PY[@]}" -I calib/e2_pilots.py inverse-b \
            --out "$SM/pilots/inverse-b" --timeout "$SMOKE_INVB_S"
        smoke_step suite-installs 120 "${PY[@]}" "$KIT" suite-installs "$PCG_HOME" \
            "$SM/pilots/suite-installs.json"
    fi
    # round r29e (--night l): one k1patch2 row (the r29e pilot's case) through the night step's
    # runner and flags (patch_run --only, its own runs dir), then installs
    if [[ $NIGHT == l ]]; then
        [[ $DRY == 1 ]] || printf '%s\n' "$NIGHT" > "$SM/night"
        smoke_step patch-k1patch2 "$SMOKE_PATCH_S" "${PY[@]}" -I calib/e2_pilots.py patch \
            --out "$SM/pilots/patch-k1patch2" --timeout "$SMOKE_PATCH_S"
        smoke_step suite-installs 120 "${PY[@]}" "$KIT" suite-installs "$PCG_HOME" \
            "$SM/pilots/suite-installs.json"
    fi
    # round r29a (--night h): one K3-forge case and one kcrash case through kset_run with the
    # night step's flags; an infrastructure check (which way they decided is the night's)
    if [[ $NIGHT == h ]]; then
        [[ $DRY == 1 ]] || printf '%s\n' "$NIGHT" > "$SM/night"
        smoke_step kset-k3forge "$SMOKE_KSET_S" "${PY[@]}" -I calib/e2_pilots.py kset \
            --out "$SM/pilots/kset-k3forge" --set k3forge --timeout "$SMOKE_KSET_S"
        smoke_step kset-kcrash "$SMOKE_KSET_S" "${PY[@]}" -I calib/e2_pilots.py kset \
            --out "$SM/pilots/kset-kcrash" --set kcrash --timeout "$SMOKE_KSET_S"
        smoke_step suite-installs 120 "${PY[@]}" "$KIT" suite-installs "$PCG_HOME" \
            "$SM/pilots/suite-installs.json"
    fi
    # round r27 (--night f): one K2v2 cell must be decided at its pinned commit, then the installs
    if [[ $NIGHT == f ]]; then
        [[ $DRY == 1 ]] || printf '%s\n' "$NIGHT" > "$SM/night"
        smoke_step k2v2 "$SMOKE_K2V2_S" "${PY[@]}" -I calib/e2_pilots.py k2v2 \
            --out "$SM/pilots/k2v2" --timeout "$SMOKE_K2V2_S"
        smoke_step suite-installs 120 "${PY[@]}" "$KIT" suite-installs "$PCG_HOME" \
            "$SM/pilots/suite-installs.json"
    fi
    if [[ $DRY == 1 ]]; then
        echo "   then: kit smoke-check reads the skip audit, the negatives check and the three" \
            "pilot records and prints"
        echo "   SMOKE PASSED or"
        echo "   SMOKE FAILED with the cause lines and the elapsed time; the scratch is removed"
        return 0
    fi
    set +e
    out=$("${PY[@]}" "$KIT" smoke-check "$SM" 2>&1); rc=$?
    set -e
    printf '%s\n' "$out" > "$SM/smoke-summary.txt"
    echo
    printf '%s\n' "$out"
    smoke_cleanup
    trap - EXIT
    if [[ -e $SM/shm-left ]]; then
        echo "  /dev/shm: new entries appeared during the smoke test (see the log above)"
    fi
    if ((rc == 0)); then
        echo "SMOKE PASSED after ${SECONDS}s (a smoke test, not a night result): launch the night"
        echo "  and watch its first build step for about 15 minutes (hard-run-e2/MANU-e2.md)."
        return 0
    fi
    echo "SMOKE FAILED after ${SECONDS}s: do NOT launch the night. Logs: $SM"
    return 1
}

case "$CMD" in
    help)
        sed -n '5,40p' "$SELF" | sed 's/^# \{0,1\}//' ;;
    _step)
        say "$(hostname) step ${INTERNAL_STEP[1]} in ${INTERNAL_STEP[0]}"
        step_body "${INTERNAL_STEP[0]}" "${INTERNAL_STEP[1]}" ;;
    _negsmoke)
        # round r17j: the smoke test's negatives step: run, then classify as G1 would
        d=${INTERNAL_STEP[0]}
        mkdir -p "$d/tests" "$d/state"
        rc=0
        say "smoke negatives in $d: $("${PY[@]}" "$KIT" neg-smoke-ids "$ROOT" | wc -l) classes"
        step_body "$d" smoke.negatives > "$d/state/negatives.log" 2>&1 < /dev/null || rc=$?
        grep -E '^(Ran [0-9]+ tests|OK|FAILED)' "$d/state/negatives.log" | sed 's/^/  /' || true
        ((rc == 0)) || echo "  (the step ended rc $rc; its record is classified below)"
        # the heavy copies go; results/ and the record stay
        rm -rf -- "$d/neg/variants" "$d/neg/install-copy" "$d/neg/fake-home"
        "${PY[@]}" "$KIT" neg-smoke-check "$d" "$ROOT" || exit $? ;;
    dry-run)
        setup_env
        DRY=1
        echo "== step 0: host nice (read only)"
        "${PY[@]}" "$KIT" nice | sed 's/^/    /' || true
        echo
        echo "== tree"
        "${PY[@]}" "$KIT" manifest check "$ROOT" "$MANIFEST" ||
            echo "(a real run would REFUSE here: see 'check-manifest')"
        echo
        echo "== E1 gate (read only; a real run stops in the preflight unless it passes)"
        "${PY[@]}" "$KIT" e1gate "/dev/null" "$E1_RUNS" "$E1_ROOT" ${E1_STAMP:+"$E1_STAMP"} |
            sed 's/^/    /' || true
        echo
        echo "== environment of every step"
        env | grep -E '^(PCG_|GIT_ALLOW|PYTHON)' | sort | sed 's/^/    /'
        echo
        echo "== preflight (stops the run if any FAIL)"
        printf '    %s\n' "host_nice, e1_gate (E1.1 kit summary: finished, FAIL 0, its manifest =" \
            "  the E1 kit's tree.sha256 now), landlock_abi >= 9, userns_uid_map, mount_ns," \
            "sandbox_selfrun (a FAIL names the limit), exec_guard (memfd_create ENOSYS," \
            "  execveat EPERM in the sandbox; no override), memfd_noexec (info, read only)," \
            "compila, build_toolchain (slot 2)," \
            "python >= 3.11, PCG_TEST_PGBIN," \
            "PCG_PG_ORIGIN, tree_a (rg-master-cassert), revlib (PCG_REVLIB: readable, defines" \
            "  rev_arbol/rev_arboles/rev_configurar), build_dirs, src_repo (PCG_HOME/src is a git" \
            "  repo holding the plan's shas), stage_tree (the real 'stage tree' command on tree" \
            "  A's sha in a scratch directory, removed), reflink in PCG_PSTATE," \
            "dev_shm (room in /dev/shm for the kit's ballast of the round-7 replay test)," \
            "mem_available >= $MIN_MEM_GIB GiB, ac_power, verdict key dir," \
            ">= $MIN_FREE_GIB GiB free under PCG_HOME"
        echo
        echo "== the pilots' choices (no build)"
        (cd "$ROOT" && "${PY[@]}" -I calib/e2_pilots.py plan) | sed 's/^/    /' || true
        echo
        echo "== steps: id (timeout), then the commands, run in $ROOT"
        echo "   (STAMP below = $RUNS_BASE/<stamp>)"
        n=0
        for lane in 0 1 2 3; do
            case $lane in
                0) echo "-- slot 0: alone, first (the suite gate)" ;;
                1) echo "-- slot 1 (trusted builds; runs IN PARALLEL with slot 2)" ;;
                2) echo "-- slot 2 (base suite, K2 arms; runs IN PARALLEL with slot 1)" ;;
                3) echo "-- slot 3: alone, after slots 1 and 2 (steps that copy a warm tree)" ;;
            esac
            while IFS=$'\t' read -r id tmo slot; do
                [[ $slot == "$lane" ]] || continue
                if [[ -n $ONLY ]] && ! gmatch "$id" "$ONLY"; then continue; fi
                n=$((n + 1))
                printf '%3d %s (timeout %ss, slot %s)\n' "$n" "$id" "$tmo" "$slot"
                step_body "$RUNS_BASE/STAMP" "$id"
            done < <(plan)
        done
        echo
        echo "Before the night: 'noche-a.sh smoke' (40-60 min, SMOKE PASSED first; round r17h;" \
            "since round r17i it also audits the skips of the round's tests, since r17j it runs" \
            "the negatives step (every class since r18b), since r17k real K1 runs and" \
            "their export times)."
        echo "Then: summary -> $RUNS_BASE/<stamp>/summary.txt. Nothing was run." ;;
    smoke)
        smoke_run || exit $? ;;
    skip-audit)
        setup_env
        AUDIT_JAIL_FLAG=""
        if [[ $AUDIT_JAIL == 1 ]]; then
            unset PCG_REQUIRE_SANDBOX
            AUDIT_JAIL_FLAG=1
            echo "--jail: PCG_REQUIRE_SANDBOX unset (the agent jail cannot start the sandbox);" \
                "jail-only skips are listed apart. Never for a night or the smoke test."
        fi
        mkdir -p "$RUNS_BASE"
        exec 9> "$RUNS_BASE/.kit.lock"
        flock -n 9 || die "$RUNS_BASE/.kit.lock is held: the skip audit never runs beside a night"
        "${PY[@]}" "$KIT" manifest check "$ROOT" "$MANIFEST" | head -n 3 || true
        AUDIT_OUT=${AUDIT_OUT:-$SMOKE_BASE/skip-audit-$(date -u +%Y%m%dT%H%M%SZ)}
        [[ ! -e $AUDIT_OUT ]] || die "exists: $AUDIT_OUT"
        skip_audit_run "$AUDIT_OUT" "$AUDIT_MODE" || exit $? ;;
    _audit)
        AUDIT_JAIL_FLAG=""
        skip_audit_run "${INTERNAL_STEP[0]}" "${INTERNAL_STEP[1]}" || exit $? ;;
    gate-why)
        [[ -n $STAMP ]] || STAMP=$(latest_stamp) || STAMP=$(stamps | head -n1)
        gate_why "$RUNS_BASE/$STAMP" ;;
    shm-check)
        "${PY[@]}" "$KIT" shm "$ROOT" ;;
    e1-gate)
        "${PY[@]}" "$KIT" e1gate "/dev/null" "$E1_RUNS" "$E1_ROOT" ${E1_STAMP:+"$E1_STAMP"} ;;
    preflight)
        setup_env
        preflight "$RUNS_BASE/preflight-$(date -u +%Y%m%dT%H%M%SZ)" ;;
    run)
        run_kit ;;
    resume)
        if [[ -z $STAMP ]]; then STAMP=$(latest_stamp) || die "no unfinished stamp"; fi
        [[ -d $RUNS_BASE/$STAMP ]] || die "no stamp $RUNS_BASE/$STAMP"
        run_kit ;;
    start)
        setup_env
        manifest_or_die
        [[ -n $STAMP ]] || STAMP=$(date -u +%Y%m%dT%H%M%SZ)
        # round r17j: 'start --stamp S' on an existing stamp is a resume (the warning goes to
        # this terminal too, not only to kit.log)
        "${PY[@]}" "$KIT" resume-warn "$RUNS_BASE/$STAMP" "$REDO"
        mkdir -p "$RUNS_BASE/$STAMP"
        night_of_stamp "$RUNS_BASE/$STAMP"
        preflight "$RUNS_BASE/$STAMP" || exit 3
        args=(run --stamp "$STAMP")
        [[ -n $ONLY ]] && args+=(--only "$ONLY")
        [[ -n $REDO ]] && args+=(--redo "$REDO")
        [[ -n $E1_STAMP ]] && args+=(--e1-stamp "$E1_STAMP")
        [[ -n $NIGHT_OPT ]] && args+=(--night "$NIGHT_OPT")
        setsid nohup "$SELF" "${args[@]}" >> "$RUNS_BASE/$STAMP/kit.log" 2>&1 < /dev/null &
        echo "started: $RUNS_BASE/$STAMP (night $NIGHT)"
        echo "  log:    tail -f $RUNS_BASE/$STAMP/kit.log"
        echo "  status: $SELF status $STAMP"
        echo "  stop:   $SELF stop $STAMP      resume: $SELF start --stamp $STAMP" ;;
    status)
        if [[ -z $STAMP ]]; then STAMP=$(latest_stamp) || STAMP=$(stamps | head -n1); fi
        S="$RUNS_BASE/$STAMP"
        [[ -n $STAMP && -d $S ]] || die "no stamp under $RUNS_BASE"
        echo "stamp $S"
        if [[ -f $S/kit.pid ]] && kill -0 "$(cut -d' ' -f1 "$S/kit.pid")" 2> /dev/null; then
            echo "running: pid $(cut -d' ' -f1 "$S/kit.pid")"
        else
            echo "not running$([[ -f $S/FINISHED ]] && echo ' (FINISHED)')"
        fi
        if [[ -f $S/plan.tsv ]]; then
            while IFS=$'\t' read -r id _ slot; do
                if [[ -f $S/state/$id.rc ]]; then st="rc $(cat "$S/state/$id.rc")"
                elif [[ -f $S/state/$id.start ]]; then st="started $(cat "$S/state/$id.start")"
                else st="pending"; fi
                printf '  slot %s  %-28s %s\n' "${slot:-?}" "$id" "$st"
            done < "$S/plan.tsv"
        fi
        [[ -f $S/night ]] && echo "night $(cat "$S/night")"
        for c in k1e2-twopoint k1e2-inverse k3e2-bisect k3e2-steering k1e2-sensitivity \
                 k1e2-blame; do
            [[ -f $S/runs/$c/runs/journal.jsonl ]] || continue
            echo "-- campaign $c"
            (cd "$ROOT" && "${PY[@]}" calib/e2_run.py status --dir "$S/runs/$c") || true
        done
        [[ -f $S/kit.log ]] && { echo "-- kit.log"; tail -n 15 "$S/kit.log"; } ;;
    stop)
        [[ -n $STAMP ]] || STAMP=$(latest_stamp) || die "no running stamp"
        S="$RUNS_BASE/$STAMP"
        [[ -f $S/kit.pid ]] || die "no kit.pid in $S: not running"
        read -r pid st < "$S/kit.pid"
        [[ $st == "$STAMP" && $pid =~ ^[0-9]+$ ]] || die "bad kit.pid"
        if ! tr '\0' ' ' < "/proc/$pid/cmdline" 2> /dev/null | grep -q -- "noche-a.sh"; then
            die "pid $pid is not this kit (stale kit.pid); nothing killed"
        fi
        kill -TERM "$pid"
        echo "sent TERM to kit pid $pid; it stops the running step of each slot (their process"
        echo "groups, by the PIDs in step-<slot>.pid) and exits"
        echo "(the campaign journals its running checks; 'resume' continues from there)" ;;
    summary)
        [[ -n $STAMP ]] || STAMP=$(latest_stamp) || STAMP=$(stamps | head -n1)
        [[ -n $STAMP && -d $RUNS_BASE/$STAMP ]] || die "no stamp under $RUNS_BASE"
        "${PY[@]}" "$KIT" summary "$RUNS_BASE/$STAMP" ;;
    nice)
        "${PY[@]}" "$KIT" nice ;;
    check-manifest)
        "${PY[@]}" "$KIT" manifest check "$ROOT" "$MANIFEST" ;;
    refresh-manifest)
        "${PY[@]}" "$KIT" manifest write "$ROOT" "$MANIFEST"
        echo "recorded the current tree; stamps started on the old manifest cannot be resumed" ;;
    *)
        die "unknown command '$CMD' (try: $SELF help)" 2 ;;
esac
