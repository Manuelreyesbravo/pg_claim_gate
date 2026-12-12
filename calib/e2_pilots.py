#!/usr/bin/env python3
# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""The E2 night-A pilots (design-e2 13 night A; 9.4, 9.6, 3.1, 5). Out of the jail only: every
subcommand but `plan` builds or copies trees. Each writes one JSON record (--out) and exits
0 when it measured something (a DIFFERENT digest is a measurement, not a failure), 1 when the
machine failed, 5 when the code it needs does not exist yet (BLOCKED), 2 on bad input.

  e2_pilots.py plan [--selection S]                  the shas each probe would use (no build)
  e2_pilots.py reflink --out F [--tree T]            time snapshot_tree of the warm tree
  e2_pilots.py rebuild-digest --out F [--sha S]      rebuild a cached install in tree A into
                                                     inst-probe/, compare install_digest (9.6)
  e2_pilots.py tree-b --out F [--shas A,B,C]         build 3 cached shas in tree B into
                                                     inst-probe/, compare with inst/ (9.4)
  e2_pilots.py inverse-bisect --out DIR [--sha F] [--trusted-regress]
                                                     one inverse bisect on the registered D5
                                                     window of a K1e2 case (fixed_by removed)
  e2_pilots.py isolation --out DIR [--reps 10] [--trusted-regress]
                                                     one K1e2 isolation case at N=10 (WP3 M2)
  e2_pilots.py patched-build --out DIR [--tree T]    slot 2: one patched build (design 6.3):
                                                     reflink snapshot of the warm tree's HEAD,
                                                     overlay P = revert of HEAD's own commit,
                                                     buildbox under compila (Profile.BUILD),
                                                     validate_install; nothing renamed in place
  e2_pilots.py base-suite --out DIR [--sha S]        slot 2: wall time of the core regression
                                                     schedule of a cached base install, run by
                                                     its own pg_regress inside sandbox RUN
  e2_pilots.py k1-export --out F [--cases N]         round r17k (smoke test): real K1 runs in the
                                                     real sandbox; FAILED on any infra_error run
                                                     or an export slower than the bound
  e2_pilots.py inverse-campaign --out DIR [--sha F] round r19 (night B smoke test): the night's
                                                     own path on one case: e2_campaign.py inverse
                                                     --only F, then e2_run.py start
                                                     --trusted-regress; PASSED only when the job
                                                     ends FOUND at F (the night A pilot's case)
  e2_pilots.py inverse-b --out DIR                   round r29g (night M smoke test): one K1e2
                                                     set B inverse bisect (the registered inverse
                                                     set's lowest rank) through the night's own
                                                     path (e2_campaign.py inverse --only, e2_run.py
                                                     start --trusted-regress); an infrastructure
                                                     check like isoinv: PASSED when it ends in a
                                                     final status other than ABORTED, within its
                                                     cap, with a decided step
  e2_pilots.py blame-campaign --out DIR [--sha S12] round r22 (night C smoke test): one direct
                                                     bisect of the blame set (e2_campaign.py blame
                                                     --only, e2_run.py start --trusted-regress);
                                                     an infrastructure check: PASSED when it ends
                                                     in a final status other than ABORTED
  e2_pilots.py k3-campaign --out DIR --mode M [--id ID]  round r24 (night C smoke test): one
                                                     K3-bisect case of mode trusted|steering
                                                     through the night's own path (e2_campaign.py
                                                     k3-bisect --only, e2_run.py start with the
                                                     night step's flags); an infrastructure check
                                                     like blame-campaign, plus the flag recorded
  e2_pilots.py k3-campaign ... --mode k3s-steering   round r25 (night D): the same on K3e2s
                                                     (calib/k3e2s, mode steering)
  e2_pilots.py flipcheck --out DIR [--id ID]         round r25 (night D smoke test): one flip
                                                     check job (e2_flipcheck.py write --only,
                                                     e2_run.py start --calib-unsourced-ok);
                                                     PASSED when both points are decided

Deviation (rebuild-digest): design 9.6 rebuilds an EVICTED sha. No sha with a recorded
install_digest has been evicted (0 of 135 keys recorded by the K1/K3 E1 runs, counted
2026-11-06), so the probe rebuilds a cached key into inst-probe/ and compares it with the cached
install itself: the same question (does a rebuild reproduce install_digest), with the install
path changed as well; the record lists every differing file.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

SELECTION = os.path.join(HERE, "k1e2", "selection.json")
TREE_A, TREE_B = "rg-master-cassert", "rg-master-cassert-b"
RC_OK, RC_INFRA, RC_INPUT, RC_BLOCKED = 0, 1, 2, 5
GATE = os.path.join(ROOT, "bin", "pg_claim_gate")      # a /bin/sh launcher: run it directly


PATCH_SMOKE_ID = "k1patch2-5069fef1cfae"   # round r29e: the r29e pilot's case (rank 1)
# round r29f: the harness parity row. A noop patch changes no tested behavior, so a test that
# passes on the base and fails on the patched side is the harness, never a result. This noop
# is on a base whose triggers.sql loads autoinc/refint from PG_LIBDIR: night L's smoke
# passed while lib/pcg-regress lacked them, and the night measured `triggers` as broken.
PATCH_PARITY = ("k3patch2", "k3patch2-noop-9f12da78d953")


def patch_verdict(rc, item: dict | None) -> tuple:
    """(status, reasons) of the night L smoke row: PASSED when patch_run exited 0 and the row's
    patch item shows the night's machinery ran: a build class ok, the patched reproducer run
    with the base client, and its suites run (none NOT RUN). Which status the item got (FIXES or
    not) is the night's result, never the smoke test's."""
    why = []
    if rc != 0:
        why.append(f"patch_run rc {rc}")
    if not isinstance(item, dict) or not item:
        return "FAILED", why + ["no patch item in verdict.json"]
    b, r, t = item.get("build") or {}, item.get("reproducer") or {}, item.get("tests") or {}
    if b.get("class") != "ok":
        why.append(f"build class {b.get('class')}: {b.get('why') or ''}".strip())
    if r.get("client") != "base":
        why.append(f"patched reproducer client {r.get('client')!r}, not 'base'")
    if not t.get("runs"):
        why.append("no suite ran")
    if t.get("not_run"):
        why.append(f"suites NOT RUN: {t['not_run'][:3]}")
    return ("PASSED" if not why else "FAILED"), why


def parity_reasons(item: dict | None) -> list[str]:
    """round r29f: why the parity row shows a harness fault (empty: none). Its machinery is
    checked by patch_verdict; here only that the noop broke no test."""
    t = (item or {}).get("tests") or {}
    nf = list(t.get("new_failures") or []) + list(t.get("patch_test_failures") or [])
    return [f"harness parity: the noop row {PATCH_PARITY[1]} has new failures {nf[:5]}"] \
        if nf else []


def _patch_row(set_name: str, row_id: str, runs: str, timeout: float) -> tuple:
    """(rc, item) of one registered row through patch_run all --only, in its own runs dir."""
    argv = [sys.executable, "-I", "-B", os.path.join(HERE, "patch_run.py"), set_name, "all",
            "--only", row_id, "--runs-dir", runs]
    try:
        rc = _run_cli(argv, timeout).returncode
    except subprocess.TimeoutExpired:
        rc = None
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import patch_run
    return rc, patch_run._item(os.path.join(runs, row_id, "verdict.json")), argv


def cmd_patch(a) -> int:
    out = os.path.abspath(a.out)
    rec = {"probe": "patch", "utc": _utc(), "design": "round r29e night L (+ r29f parity)",
           "id": PATCH_SMOKE_ID}
    t0 = time.monotonic()
    runs = os.path.join(out, "runs")
    pruns = os.path.join(out, "runs-parity")
    for d in (runs, pruns):
        if os.path.exists(d):
            rec.update(status="NOT RUN", why=f"{d} exists")
            _write(os.path.join(out, "pilot.json"), rec)
            return RC_INPUT
    rec["rc"], item, rec["argv"] = _patch_row("k1patch2", PATCH_SMOKE_ID, runs, a.timeout)
    status, why = patch_verdict(rec["rc"], item)
    it = item or {}
    rec.update(item_status=it.get("status"), build_class=(it.get("build") or {}).get("class"),
               client=(it.get("reproducer") or {}).get("client"),
               suites_ran=len((it.get("tests") or {}).get("runs") or []))
    # round r29f: the parity row, in the time left
    left = max(60.0, float(a.timeout) - (time.monotonic() - t0))
    prc, pitem, _argv = _patch_row(PATCH_PARITY[0], PATCH_PARITY[1], pruns, left)
    pst, pwhy = patch_verdict(prc, pitem)
    pwhy = pwhy + parity_reasons(pitem)
    pi = pitem or {}
    rec["parity"] = {"id": PATCH_PARITY[1], "rc": prc, "item_status": pi.get("status"),
                     "new_failures": list((pi.get("tests") or {}).get("new_failures") or []),
                     "suites_ran": len((pi.get("tests") or {}).get("runs") or []),
                     "reasons": pwhy}
    why = why + [f"parity: {w}" for w in pwhy]
    status = "PASSED" if not why else "FAILED"
    rec.update(status=status, reasons=why, why="\n".join(why[-6:]),
               wall_s=round(time.monotonic() - t0, 1))
    _write(os.path.join(out, "pilot.json"), rec)
    return RC_OK if status == "PASSED" else RC_INFRA

def _run_cli(argv: list, timeout: float):
    """The one place a pilot starts bin/pg_claim_gate (tests replace it)."""
    return subprocess.run(argv, cwd=ROOT, timeout=timeout)


def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _write(path: str, rec: dict) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(rec, f, indent=1, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)
    print(json.dumps({k: rec[k] for k in ("probe", "status") if k in rec}), flush=True)


def _selection(path: str | None = None) -> dict:
    with open(path or SELECTION) as f:
        return json.load(f)


def cached_master_ref(sha: str, b=None) -> dict | None:
    """The cached master/cassert install of sha in inst/ ({key, prefix, meta}) or None."""
    if b is None:
        from pg_claim_gate import builds as b
    flags, _rule = b.flags_for(sha, "cassert")
    key = b.install_key(sha, b.flags_digest(flags))
    prefix = b._p("inst", key)
    meta = b._load_meta(prefix)
    if not meta or meta.get("lane") != "master" or meta.get("flavor") != "cassert":
        return None
    return {"key": key, "prefix": prefix, "meta": meta}


def candidates(selection: dict, n: int, b=None) -> list[str]:
    """The first n K1e2 core_contrib shas (registered rank order) with a cached master
    install: deterministic, no build."""
    out = []
    for row in selection.get("core_contrib") or []:
        if cached_master_ref(row["sha"], b) is not None:
            out.append(row["sha"])
        if len(out) == n:
            break
    return out


def _probe_one(sha: str, tree: str, b) -> dict:
    ref = cached_master_ref(sha, b)
    if ref is None:
        return {"sha": sha, "status": "NOT RUN", "why": "no cached master install in inst/"}
    m = ref["meta"]
    contrib = [c for c in m.get("contrib") or [] if c != "spi"]
    regress = bool(m.get("regress_dir"))
    rec = {"sha": sha, "key": ref["key"], "tree": tree, "contrib": contrib,
           "regress_assets": regress, "ref_meta_digest": m.get("install_digest"),
           "ref_tree": m.get("tree")}
    rec["ref_digest_now"] = b.install_digest(ref["prefix"])
    t0 = time.monotonic()
    try:
        inst = b.probe_install(sha, tree=tree, contrib=contrib, regress_assets=regress)
    except b.BuildError as e:
        rec.update(status="BUILD_FAILED", why=str(e)[:300], log_tail=(e.log_tail or "")[-4096:])
        return rec
    rec["wall_s"] = round(time.monotonic() - t0, 1)
    rec["probe_prefix"] = inst.prefix
    cmp = b.compare_installs(ref["prefix"], inst.prefix)
    rec["compare"] = cmp
    rec["status"] = cmp["status"]
    return rec


def cmd_rebuild_digest(a) -> int:
    from pg_claim_gate import builds as b
    sha = a.sha or (candidates(_selection(a.selection), 1, b) or [None])[0]
    rec = {"probe": "rebuild-digest", "utc": _utc(), "design": "9.6 (see deviation)"}
    if not sha:
        rec.update(status="NOT RUN", why="no K1e2 sha has a cached master install")
        _write(a.out, rec)
        return RC_INPUT
    try:
        r = _probe_one(b.resolve(sha), TREE_A, b)
    except (b.BuildInfraError, OSError) as e:
        rec.update(status="INFRA", why=f"{type(e).__name__}: {str(e)[:300]}",
                   log_tail=(getattr(e, "log_tail", "") or "")[-4096:])
        _write(a.out, rec)
        return RC_INFRA
    rec.update(r)
    rec["probe"] = "rebuild-digest"
    _write(a.out, rec)
    return RC_OK if r["status"] in ("SAME", "DIFFERENT") else RC_INFRA


def cmd_tree_b(a) -> int:
    from pg_claim_gate import builds as b
    shas = [s for s in (a.shas or "").split(",") if s] or candidates(_selection(a.selection),
                                                                       3, b)
    rec = {"probe": "tree-b", "utc": _utc(), "design": "9.4", "tree": TREE_B, "rows": []}
    if len(shas) != 3:
        rec.update(status="NOT RUN", why=f"3 cached master shas needed, have {len(shas)}")
        _write(a.out, rec)
        return RC_INPUT
    rc = RC_OK
    for s in shas:
        try:
            rec["rows"].append(_probe_one(b.resolve(s), TREE_B, b))
        except (b.BuildInfraError, OSError) as e:
            rec["rows"].append({"sha": s, "status": "INFRA",
                                "why": f"{type(e).__name__}: {str(e)[:300]}"})
            rc = RC_INFRA
    st = [r["status"] for r in rec["rows"]]
    rec["same"] = st.count("SAME")
    # the gate (builds.TREE_POOL_B_ENABLED) may open only on 3 of 3 SAME; opening it is a code
    # change (a new freeze), never done by this probe
    rec["status"] = "SAME" if st == ["SAME"] * 3 else ("DIFFERENT" if "DIFFERENT" in st
                                                          else "INCOMPLETE")
    rec["gate_may_open"] = rec["status"] == "SAME"
    _write(a.out, rec)
    return rc


def _du_apparent(path: str) -> tuple[int, int]:
    n = size = 0
    for d, _dirs, files in os.walk(path):
        for f in files:
            p = os.path.join(d, f)
            if not os.path.islink(p):
                n += 1
                size += os.path.getsize(p)
    return n, size


def cmd_reflink(a) -> int:
    from pg_claim_gate import builds as b
    rec = {"probe": "reflink", "utc": _utc(), "design": "3.1 snapshot_tree", "tree": a.tree}
    head = b._tree_head(a.tree)
    if not head:
        rec.update(status="NOT RUN", why=f"warm tree {a.tree} has no HEAD")
        _write(a.out, rec)
        return RC_INFRA
    dest = b._p("ptrees", f"pilot-reflink-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}")
    t0 = time.monotonic()
    try:
        b.snapshot_tree(head, dest, tree=a.tree)
        rec["wall_s"] = round(time.monotonic() - t0, 2)
        rec["files"], rec["apparent_bytes"] = _du_apparent(dest)
        rec.update(status="MEASURED", base_sha=head)
        rc = RC_OK
    except (b.BuildInfraError, ValueError, OSError) as e:
        rec.update(status="INFRA", why=f"{type(e).__name__}: {str(e)[:300]}",
                   wall_s=round(time.monotonic() - t0, 2))
        rc = RC_INFRA
    finally:
        shutil.rmtree(dest, ignore_errors=True)       # the pilot's own copy only
    rec["removed"] = not os.path.exists(dest)
    _write(a.out, rec)
    return rc


def inverse_window(selection: dict, sha: str, grid) -> dict:
    """The registered D5 window of F (bisect_protocol): (lo, hi) = grid.block_window(idx(F)),
    bad = the old end (lo), good = the new end (hi)."""
    g = selection["grid"]
    if getattr(grid, "sha256", None) != g["sha256"]:
        raise ValueError("grid sha256 differs from the registered grid")
    t = grid.idx(sha)
    lo, hi = grid.block_window(t, int(g.get("W", 1024)), int(g.get("min_last", 64)))
    return {"t": t, "lo": lo, "hi": hi, "bad": grid.at(lo), "good": grid.at(hi),
            "width": hi - lo}


def strip_fixed_by(claim: dict) -> dict:
    """bisect_protocol: the bisect gets the claim with claimed.fixed_by removed."""
    c = json.loads(json.dumps(claim))
    (c.get("claimed") or {}).pop("fixed_by", None)
    return c


def cmd_inverse_bisect(a) -> int:
    from pg_claim_gate import grid as gridmod
    sel = _selection(a.selection)
    sha = a.sha or "44890442398cf3a65230d53167e61905d2b0d348"
    os.makedirs(a.out, exist_ok=True)
    rec = {"probe": "inverse-bisect", "utc": _utc(), "design": "7.3 / 13 night A", "sha": sha}
    try:
        grid = gridmod.load_grid(sel["grid"]["root"], sel["grid"]["tip"])
        w = inverse_window(sel, sha, grid)
        with open(os.path.join(HERE, "k1e2", "cases", sha[:12] + ".json")) as f:
            claim = strip_fixed_by(json.load(f))
    except (ValueError, KeyError, OSError) as e:
        rec.update(status="NOT RUN", why=f"{type(e).__name__}: {str(e)[:300]}")
        _write(os.path.join(a.out, "pilot.json"), rec)
        return RC_INPUT
    cp = os.path.join(a.out, "claim.json")
    with open(cp, "w") as f:
        json.dump(claim, f, indent=1, sort_keys=True)
        f.write("\n")
    rec["window"] = w
    argv = [GATE, "bisect", cp,
            "--direction", "inverse", "--good", w["good"], "--bad", w["bad"],
            "--grid-root", sel["grid"]["root"], "--grid-tip", sel["grid"]["tip"],
            "--out", os.path.join(a.out, "verdict")]
    if a.trusted_regress:
        argv.append("--trusted-regress")
    rec["argv"] = argv[1:]
    t0 = time.monotonic()
    p = _run_cli(argv, a.timeout)
    rec["rc"], rec["wall_s"] = p.returncode, round(time.monotonic() - t0, 1)
    rec["status"] = "RAN" if p.returncode in (0, 1) else "FAILED"
    vj = os.path.join(a.out, "verdict", "verdict.json")
    if os.path.exists(vj):
        rec["verdict"] = vj
    _write(os.path.join(a.out, "pilot.json"), rec)
    return RC_OK if rec["status"] == "RAN" else RC_INFRA


INVERSE_SMOKE_SHA = "44890442398cf3a65230d53167e61905d2b0d348"   # the night A pilot's case


def _run_py(argv: list, timeout: float):
    """The one place a pilot starts a calib/ script (tests replace it)."""
    return subprocess.run([sys.executable, "-I", "-B"] + argv, cwd=ROOT, timeout=timeout)


def inverse_campaign_verdict(results: dict, job_id: str, F: str) -> tuple:
    """(status, reasons) of the smoke test's one-case inverse campaign from e2_run's
    results.json: PASSED only when that job finished FOUND with first == F. Pure."""
    why = []
    res = (results or {}).get("results") if isinstance(results, dict) else None
    r = res.get(job_id) if isinstance(res, dict) else None
    if not isinstance(r, dict):
        return "FAILED", [f"results.json has no result for {job_id}"]
    first = (r.get("first") or {}).get("sha") if isinstance(r.get("first"), dict) else None
    if r.get("status") != "FOUND":
        why.append(f"{job_id} ended {r.get('status')} ({r.get('reason')}): {r.get('why')}")
    elif first != F:
        why.append(f"{job_id} FOUND at {str(first)[:12]}, not at F {F[:12]}")
    if results.get("stopped"):
        why.append(f"the campaign stopped: {results.get('stopped')}")
    return ("PASSED" if not why else "FAILED"), why


def cmd_inverse_campaign(a) -> int:
    sha = a.sha or INVERSE_SMOKE_SHA
    out = os.path.abspath(a.out)
    camp_dir = os.path.join(out, "campaign")
    rec = {"probe": "inverse-campaign", "utc": _utc(), "design": "7.3 / 9.7 night B",
           "sha": sha, "campaign_dir": camp_dir}
    t0 = time.monotonic()
    if os.path.exists(camp_dir):
        rec.update(status="NOT RUN", why=f"{camp_dir} exists")
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INPUT
    w = [os.path.join(HERE, "e2_campaign.py"), "inverse",
         "--selection", a.selection or SELECTION,
         "--set", os.path.join(HERE, "k1e2", "inverse-set.json"),
         "--cost-model", os.path.join(HERE, "k1e2", "inverse-cost-model.json"),
         "--cases", os.path.join(HERE, "k1e2v3", "cases"),
         "--out", camp_dir, "--only", sha[:12], "--name", "smoke-inverse-" + sha[:12]]
    p = _run_py(w, 600)
    rec["write_rc"] = p.returncode
    if p.returncode != 0:
        rec.update(status="FAILED", why=f"e2_campaign.py inverse rc {p.returncode}",
                   wall_s=round(time.monotonic() - t0, 1))
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INFRA
    r = [os.path.join(HERE, "e2_run.py"), "start", "--dir", camp_dir]
    if a.trusted_regress:
        r.append("--trusted-regress")
    rec["argv"] = r
    p = _run_py(r, a.timeout)
    rec["rc"] = p.returncode
    try:
        with open(os.path.join(camp_dir, "runs", "results.json")) as f:
            results = json.load(f)
    except (OSError, ValueError) as e:
        results = None
        rec["results_error"] = f"{type(e).__name__}: {e}"[:300]
    status, why = inverse_campaign_verdict(results, "inv-" + sha[:12], sha)
    if p.returncode != 0:
        status, why = "FAILED", [f"e2_run.py start rc {p.returncode}"] + why
    if isinstance(results, dict):
        res = (results.get("results") or {}).get("inv-" + sha[:12]) or {}
        rec.update(result_status=res.get("status"),
                   first=(res.get("first") or {}).get("sha") if res.get("first") else None,
                   steps_used=res.get("steps_used"), builds_used=res.get("builds_used"),
                   calls=results.get("calls"))
    rec.update(status=status, reasons=why, why="\n".join(why[-6:]),
               wall_s=round(time.monotonic() - t0, 1))
    _write(os.path.join(out, "pilot.json"), rec)
    return RC_OK if status == "PASSED" else RC_INFRA


# round r29g: night M (K1e2 set B, design r29 D). The case is the registered inverse set's
# lowest rank (a rule, not chosen by any outcome); the paths are the night step's.
SET_B_DIR = os.path.join(HERE, "k1e2b")
SET_B_COST = os.path.join(HERE, "k1e2", "inverse-cost-model.json")


def set_b_smoke_case(inverse_set: dict) -> dict:
    """The set B pilot's case: the lowest rank of the registered inverse set. Pure."""
    rows = [e for e in (inverse_set or {}).get("bisect") or [] if isinstance(e, dict)]
    if not rows:
        raise ValueError("the set B inverse set has no case to bisect")
    return min(rows, key=lambda e: e.get("rank", 1 << 30))


def cmd_inverse_b(a) -> int:
    out = os.path.abspath(a.out)
    camp_dir = os.path.join(out, "campaign")
    rec = {"probe": "inverse-b", "utc": _utc(), "design": "r29 D (K1e2 set B inverse bisect)",
           "campaign_dir": camp_dir}
    t0 = time.monotonic()
    if os.path.exists(camp_dir):
        rec.update(status="NOT RUN", why=f"{camp_dir} exists")
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INPUT
    try:
        with open(os.path.join(SET_B_DIR, "inverse-set.json")) as f:
            case = set_b_smoke_case(json.load(f))
    except (OSError, ValueError) as e:
        rec.update(status="FAILED", why=f"set B inverse set: {type(e).__name__}: {e}"[:300],
                   wall_s=round(time.monotonic() - t0, 1))
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INFRA
    sha = case["sha"]
    rec.update(sha=sha, rank=case.get("rank"))
    w = [os.path.join(HERE, "e2_campaign.py"), "inverse",
         "--selection", os.path.join(SET_B_DIR, "selection.json"),
         "--set", os.path.join(SET_B_DIR, "inverse-set.json"),
         "--cost-model", SET_B_COST, "--cases", os.path.join(SET_B_DIR, "cases"),
         "--out", camp_dir, "--only", sha[:12], "--name", "smoke-inverse-b-" + sha[:12]]
    p = _run_py(w, 600)
    rec["write_rc"] = p.returncode
    if p.returncode != 0:
        rec.update(status="FAILED", why=f"e2_campaign.py inverse rc {p.returncode}",
                   wall_s=round(time.monotonic() - t0, 1))
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INFRA
    r = [os.path.join(HERE, "e2_run.py"), "start", "--dir", camp_dir, "--trusted-regress"]
    rec["argv"] = r
    p = _run_py(r, a.timeout)
    rec["rc"] = p.returncode
    try:
        with open(os.path.join(camp_dir, "runs", "results.json")) as f:
            results = json.load(f)
    except (OSError, ValueError) as e:
        results = None
        rec["results_error"] = f"{type(e).__name__}: {e}"[:300]
    status, why = isoinv_verdict(results, "inv-" + sha[:12])
    if p.returncode != 0:
        status, why = "FAILED", [f"e2_run.py start rc {p.returncode}"] + why
    if isinstance(results, dict):
        res = (results.get("results") or {}).get("inv-" + sha[:12]) or {}
        rec.update(result_status=res.get("status"),
                   first=(res.get("first") or {}).get("sha") if res.get("first") else None,
                   steps_used=res.get("steps_used"), builds_used=res.get("builds_used"),
                   calls=results.get("calls"))
    rec.update(status=status, reasons=why, why="\n".join(why[-6:]),
               wall_s=round(time.monotonic() - t0, 1))
    _write(os.path.join(out, "pilot.json"), rec)
    return RC_OK if status == "PASSED" else RC_INFRA


BLAME_SMOKE_SHA12 = "f14ea34d6e56"    # round r22: the blame set's smallest window (45 commits)
BLAME_FINAL = ("FOUND", "FLIPS_AT", "AMBIGUOUS", "BUDGET", "BOUNDS_INVALID", "STOPPED")


def blame_campaign_verdict(results: dict, job_id: str) -> tuple:
    """(status, reasons) of the smoke test's one-case direct campaign (round r22, night C):
    an infrastructure check, not a measurement: PASSED when the job finished with a final
    bisect status other than ABORTED, within its cap, and the campaign did not stop. Pure."""
    res = (results or {}).get("results") if isinstance(results, dict) else None
    r = res.get(job_id) if isinstance(res, dict) else None
    if not isinstance(r, dict):
        return "FAILED", [f"results.json has no result for {job_id}"]
    why = []
    if r.get("status") not in BLAME_FINAL:
        why.append(f"{job_id} ended {r.get('status')} ({r.get('reason')}): {r.get('why')}")
    if r.get("direction") != "direct":
        why.append(f"{job_id} is not a direct bisect ({r.get('direction')})")
    if not isinstance(r.get("steps_used"), int) or r["steps_used"] > (r.get("cap") or 16):
        why.append(f"{job_id} used {r.get('steps_used')} steps (cap {r.get('cap')})")
    if results.get("stopped"):
        why.append(f"the campaign stopped: {results.get('stopped')}")
    return ("PASSED" if not why else "FAILED"), why


ISOINV_SMOKE_ID = "isoinv-8e0c252753ba"   # round r29c: the first case registered in calib/isoinv


def isoinv_verdict(results: dict, job_id: str) -> tuple:
    """(status, reasons) of night J's one-case isolation inverse campaign (round r29c): an
    infrastructure check, not a measurement. PASSED when the job ended with a final bisect
    status other than ABORTED, as an inverse bisect within its cap, the campaign did not stop,
    and at least one step decided (obs R or NR): the executor really ran the isolation claim
    at a bisect point (never shown before this round). Which way it decided is the night's."""
    res = (results or {}).get("results") if isinstance(results, dict) else None
    r = res.get(job_id) if isinstance(res, dict) else None
    if not isinstance(r, dict):
        return "FAILED", [f"results.json has no result for {job_id}"]
    why = []
    if r.get("status") not in BLAME_FINAL:
        why.append(f"{job_id} ended {r.get('status')} ({r.get('reason')}): {r.get('why')}")
    if r.get("direction") != "inverse":
        why.append(f"{job_id} is not an inverse bisect ({r.get('direction')})")
    if not isinstance(r.get("steps_used"), int) or r["steps_used"] > (r.get("cap") or 16):
        why.append(f"{job_id} used {r.get('steps_used')} steps (cap {r.get('cap')})")
    obs = [st.get("obs") for st in (r.get("steps") or []) if isinstance(st, dict)]
    if not any(o in ("R", "NR") for o in obs):
        why.append(f"{job_id}: no step decided (obs {obs[:6]})")
    if results.get("stopped"):
        why.append(f"the campaign stopped: {results.get('stopped')}")
    return ("PASSED" if not why else "FAILED"), why


def cmd_isoinv(a) -> int:
    jid = a.id or ISOINV_SMOKE_ID
    out = os.path.abspath(a.out)
    camp_dir = os.path.join(out, "campaign")
    rec = {"probe": "isoinv", "utc": _utc(), "design": "r29 E (isolation inverse)", "id": jid,
           "campaign_dir": camp_dir}
    t0 = time.monotonic()
    if os.path.exists(camp_dir):
        rec.update(status="NOT RUN", why=f"{camp_dir} exists")
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INPUT
    w = [os.path.join(HERE, "isoinv_build.py"), "campaign", "--out", camp_dir, "--only", jid,
         "--name", "smoke-" + jid]
    p = _run_py(w, 600)
    rec["write_rc"] = p.returncode
    if p.returncode != 0:
        rec.update(status="FAILED", why=f"isoinv_build.py campaign rc {p.returncode}",
                   wall_s=round(time.monotonic() - t0, 1))
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INFRA
    r = [os.path.join(HERE, "e2_run.py"), "start", "--dir", camp_dir, "--trusted-regress"]
    rec["argv"] = r
    p = _run_py(r, a.timeout)
    rec["rc"] = p.returncode
    try:
        with open(os.path.join(camp_dir, "runs", "results.json")) as f:
            results = json.load(f)
    except (OSError, ValueError) as e:
        results = None
        rec["results_error"] = f"{type(e).__name__}: {e}"[:300]
    status, why = isoinv_verdict(results, jid)
    if p.returncode != 0:
        status, why = "FAILED", [f"e2_run.py start rc {p.returncode}"] + why
    if isinstance(results, dict):
        res = (results.get("results") or {}).get(jid) or {}
        rec.update(result_status=res.get("status"), steps_used=res.get("steps_used"),
                   builds_used=res.get("builds_used"), calls=results.get("calls"))
    rec.update(status=status, reasons=why, why="\n".join(why[-6:]),
               wall_s=round(time.monotonic() - t0, 1))
    _write(os.path.join(out, "pilot.json"), rec)
    return RC_OK if status == "PASSED" else RC_INFRA


K3ISO_SMOKE_ID = "k3iso-near_miss-plus-8e0c252753ba"   # round r29c: first registered mutant


def k3iso_pilot_verdict(rec: dict, row: dict | None) -> tuple:
    """(status, reasons) of night J's one K3-iso mutant through calib/k3iso_run.check_one with
    the night step's flags (round r29c): an infrastructure check, not a measurement. PASSED when
    the check exited 0, wrote a verdict, its rerun ran, and both builds were measured (neither
    NOT RUN). Accepted or rejected is the night's result, never the smoke test's. Pure."""
    why = []
    if (rec.get("check") or {}).get("rc") != 0:
        why.append(f"pg_claim_gate check rc {(rec.get('check') or {}).get('rc')}")
    if not isinstance(row, dict):
        why.append("no verdict.json")
    else:
        for b in ("F^", "F"):
            if row.get(b) in (None, "NOT RUN"):
                why.append(f"{b} not measured ({row.get(b)})")
    if (rec.get("rerun") or {}).get("rc") is None:
        why.append("the rerun did not run")
    return ("PASSED" if not why else "FAILED"), why


def cmd_k3iso(a) -> int:
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import k3iso_run as KI
    cid = a.id or K3ISO_SMOKE_ID
    out = os.path.abspath(a.out)
    rec0 = {"probe": "k3iso", "utc": _utc(), "design": "r29 E (K3-iso)", "id": cid,
            "flags": KI.FLAGS}
    t0 = time.monotonic()
    runs = os.path.join(out, "run")
    if os.path.exists(runs):
        rec0.update(status="NOT RUN", why=f"{runs} exists")
        _write(os.path.join(out, "pilot.json"), rec0)
        return RC_INPUT
    paths = {os.path.splitext(os.path.basename(p))[0]: p for p in KI.IR.load(KI.SET)}
    with open(os.path.join(KI.SET, "selection.json")) as f:
        cases = {c["id"]: c for c in json.load(f)["cases"]}
    rec = KI.check_one(paths[cid], runs)
    vj = os.path.join(runs, cid, "verdict.json")
    doc = json.load(open(vj)) if os.path.exists(vj) else None
    row = KI.row_of(cases[cid], doc, rec) if doc is not None else None
    status, why = k3iso_pilot_verdict(rec, row)
    rec0.update(status=status, reasons=why, why="\n".join(why[-6:]), row=row,
                check=rec.get("check"), rerun=rec.get("rerun"),
                wall_s=round(time.monotonic() - t0, 1))
    _write(os.path.join(out, "pilot.json"), rec0)
    return RC_OK if status == "PASSED" else RC_INFRA


# round r29d: night K's kcrashiso case, the first registered claim by name (a fixed rule)
KCRASHISO_SMOKE_ID = "kcrashiso-0ec3f048bfc1"


def kcrashiso_pilot_verdict(rec: dict, row: dict | None) -> tuple:
    """(status, reasons) of night K's one kcrashiso claim through calib/k1e2iso_run.check_one
    with the night step's flags (round r29d): an infrastructure check, not a measurement.
    Night J measured nothing on this set (6/6 INCONCLUSIVE(superuser report), the flags gave
    the crash claims no way to decide); this pilot fails when that happens again. PASSED when
    the check exited 0, the run was recorded under --calib-unsourced-ok, its rerun ran, and
    both builds were measured with a verdict that is neither NOT RUN nor the trust boundary's
    INCONCLUSIVE. Which way they decided is the night's result. Pure."""
    from pg_claim_gate.oracles import SUPERUSER_UNTRUSTED
    why = []
    if (rec.get("check") or {}).get("rc") != 0:
        why.append(f"pg_claim_gate check rc {(rec.get('check') or {}).get('rc')}")
    if rec.get("calib_unsourced_ok") is not True:
        why.append("the run was not recorded under --calib-unsourced-ok")
    if not isinstance(row, dict):
        why.append("no verdict.json")
    else:
        for b in ("F^", "F"):
            v = row.get(b)
            if v in (None, "NOT RUN"):
                why.append(f"{b} not measured ({v})")
            elif SUPERUSER_UNTRUSTED in str(v):
                why.append(f"{b}: {v} (undecidable by construction)")
    if (rec.get("rerun") or {}).get("rc") is None:
        why.append("the rerun did not run")
    return ("PASSED" if not why else "FAILED"), why


def cmd_kcrashiso(a) -> int:
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import k1e2iso_run as KR
    import k1_run
    cid = a.id or KCRASHISO_SMOKE_ID
    out = os.path.abspath(a.out)
    set_dir = os.path.join(HERE, "kcrashiso")
    rec0 = {"probe": "kcrashiso", "utc": _utc(), "design": "r29 E (crash oracle, isolation)",
            "id": cid, "flags": [*k1_run.TRUSTED, "--calib-unsourced-ok"]}
    t0 = time.monotonic()
    runs = os.path.join(out, "run")
    if os.path.exists(runs):
        rec0.update(status="NOT RUN", why=f"{runs} exists")
        _write(os.path.join(out, "pilot.json"), rec0)
        return RC_INPUT
    paths = {os.path.splitext(os.path.basename(p))[0]: p for p in KR.load(set_dir)}
    with open(paths[cid]) as f:
        claim = json.load(f)
    try:       # the night step's preflight, on this one claim
        k1_run.preflight([(cid, claim)], trusted=k1_run.TRUSTED_REGRESS, unsourced_ok=True,
                         what="kcrashiso pilot")
    except SystemExit:
        rec0.update(status="FAILED", why="preflight: undecidable by construction")
        _write(os.path.join(out, "pilot.json"), rec0)
        return RC_INFRA
    rec = KR.check_one(paths[cid], runs, True)
    vj = os.path.join(runs, cid, "verdict.json")
    doc = json.load(open(vj)) if os.path.exists(vj) else None
    row = KR.row_of(cid, doc, rec) if doc is not None else None
    status, why = kcrashiso_pilot_verdict(rec, row)
    rec0.update(status=status, reasons=why, why="\n".join(why[-6:]), row=row,
                check=rec.get("check"), rerun=rec.get("rerun"),
                wall_s=round(time.monotonic() - t0, 1))
    _write(os.path.join(out, "pilot.json"), rec0)
    return RC_OK if status == "PASSED" else RC_INFRA


def cmd_blame_campaign(a) -> int:
    s12 = (a.sha or BLAME_SMOKE_SHA12)[:12]
    out = os.path.abspath(a.out)
    camp_dir = os.path.join(out, "campaign")
    rec = {"probe": "blame-campaign", "utc": _utc(), "design": "7.4 night C", "sha12": s12,
           "campaign_dir": camp_dir}
    t0 = time.monotonic()
    if os.path.exists(camp_dir):
        rec.update(status="NOT RUN", why=f"{camp_dir} exists")
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INPUT
    w = [os.path.join(HERE, "e2_campaign.py"), "blame",
         "--selection", a.selection or SELECTION,
         "--set", os.path.join(HERE, "k1e2", "blame-set.json"),
         "--cases", os.path.join(HERE, "k1e2v3", "cases"),
         "--out", camp_dir, "--only", s12, "--name", "smoke-blame-" + s12]
    p = _run_py(w, 600)
    rec["write_rc"] = p.returncode
    if p.returncode != 0:
        rec.update(status="FAILED", why=f"e2_campaign.py blame rc {p.returncode}",
                   wall_s=round(time.monotonic() - t0, 1))
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INFRA
    r = [os.path.join(HERE, "e2_run.py"), "start", "--dir", camp_dir]
    if a.trusted_regress:
        r.append("--trusted-regress")
    rec["argv"] = r
    p = _run_py(r, a.timeout)
    rec["rc"] = p.returncode
    try:
        with open(os.path.join(camp_dir, "runs", "results.json")) as f:
            results = json.load(f)
    except (OSError, ValueError) as e:
        results = None
        rec["results_error"] = f"{type(e).__name__}: {e}"[:300]
    status, why = blame_campaign_verdict(results, "blame-" + s12)
    if p.returncode != 0:
        status, why = "FAILED", [f"e2_run.py start rc {p.returncode}"] + why
    if isinstance(results, dict):
        res = (results.get("results") or {}).get("blame-" + s12) or {}
        rec.update(result_status=res.get("status"), steps_used=res.get("steps_used"),
                   builds_used=res.get("builds_used"), calls=results.get("calls"))
    rec.update(status=status, reasons=why, why="\n".join(why[-6:]),
               wall_s=round(time.monotonic() - t0, 1))
    _write(os.path.join(out, "pilot.json"), rec)
    return RC_OK if status == "PASSED" else RC_INFRA


# round r24: night C refused both K3e2 campaigns (provenance) and no smoke step had run them.
# One cheap case per mode: a tautological mutant (R everywhere: the hi bound is wrong, about four
# probes, its aligned window built by night B) and a steering mutant (default mode).
K3_SMOKE_IDS = {"trusted": "k3e2-bisect-tautological-720f0f89d696",
                "steering": "k3e2-bisect-steering-current_setting-5bcc7e6dc8cb",
                "k3s-steering": "k3e2s-steering-current_setting-5bcc7e6dc8cb"}
K3_RUN_FLAGS = {"trusted": ("--trusted-regress", "--calib-unsourced-ok"),
                "steering": ("--calib-unsourced-ok",),     # = noche-a.sh camp.k3e2-*.run
                "k3s-steering": ("--calib-unsourced-ok",)}  # = camp.k3e2s-steering.run (r25)
# round r25: the selection and the e2_campaign.py k3-bisect --mode of each pilot mode
K3_SELECTION = {"trusted": ("k3e2", "trusted"), "steering": ("k3e2", "steering"),
                "k3s-steering": ("k3e2s", "steering")}
FLIP_SMOKE_ID = "k3e2s-steering-current_setting-5bcc7e6dc8cb"
# round r26: night E's pilot, a K1e2-blame case whose two installs (I, I^) are cached
FLIPB_SMOKE_ID = "k1e2blame-0a16c8326c5a"
# decision 2 (round r26): R at I and this at I^ is a boundary row, kept apart from strict ones
BLAME_BOUNDARY_VERDICT = "INCONCLUSIVE(feature_absent)"


def k3_campaign_verdict(results: dict, job_id: str) -> tuple:
    """(status, reasons) of the smoke test's one-case K3-bisect campaign (round r24): PASSED when
    the job finished with a final bisect status other than ABORTED, as an inverse bisect within
    its cap, the campaign did not stop and results.json records --calib-unsourced-ok. Pure."""
    res = (results or {}).get("results") if isinstance(results, dict) else None
    r = res.get(job_id) if isinstance(res, dict) else None
    if not isinstance(r, dict):
        return "FAILED", [f"results.json has no result for {job_id}"]
    why = []
    if r.get("status") not in BLAME_FINAL:
        why.append(f"{job_id} ended {r.get('status')} ({r.get('reason')}): {r.get('why')}")
    if r.get("direction") != "inverse":
        why.append(f"{job_id} is not an inverse bisect ({r.get('direction')})")
    if not isinstance(r.get("steps_used"), int) or r["steps_used"] > (r.get("cap") or 16):
        why.append(f"{job_id} used {r.get('steps_used')} steps (cap {r.get('cap')})")
    if results.get("stopped"):
        why.append(f"the campaign stopped: {results.get('stopped')}")
    if results.get("calib_unsourced_ok") is not True:
        why.append("results.json does not record --calib-unsourced-ok")
    return ("PASSED" if not why else "FAILED"), why


def cmd_k3_campaign(a) -> int:
    mode = a.mode
    out = os.path.abspath(a.out)
    rec = {"probe": f"k3-campaign-{mode}", "utc": _utc(), "design": "8.5 night C",
           "mode": mode}
    if mode not in K3_SMOKE_IDS:
        rec.update(status="NOT RUN", why=f"--mode must be one of {sorted(K3_SMOKE_IDS)}")
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INPUT
    cid = a.id or K3_SMOKE_IDS[mode]
    camp_dir = os.path.join(out, "campaign")
    rec.update(id=cid, campaign_dir=camp_dir)
    t0 = time.monotonic()
    if os.path.exists(camp_dir):
        rec.update(status="NOT RUN", why=f"{camp_dir} exists")
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INPUT
    sel_dir, cmode = K3_SELECTION[mode]
    w = [os.path.join(HERE, "e2_campaign.py"), "k3-bisect",
         "--k3", os.path.join(HERE, sel_dir, "selection.json"),
         "--cost-model", os.path.join(HERE, "k1e2", "inverse-cost-model.json"),
         "--mode", cmode, "--out", camp_dir, "--only", cid, "--name", f"smoke-k3-{mode}"]
    p = _run_py(w, 600)
    rec["write_rc"] = p.returncode
    if p.returncode != 0:
        rec.update(status="FAILED", why=f"e2_campaign.py k3-bisect rc {p.returncode}: "
                   f"{(p.stderr or p.stdout or '')[-300:]}",
                   wall_s=round(time.monotonic() - t0, 1))
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INFRA
    r = [os.path.join(HERE, "e2_run.py"), "start", "--dir", camp_dir, *K3_RUN_FLAGS[mode]]
    rec["argv"] = r
    p = _run_py(r, a.timeout)
    rec["rc"] = p.returncode
    try:
        with open(os.path.join(camp_dir, "runs", "results.json")) as f:
            results = json.load(f)
    except (OSError, ValueError) as e:
        results = None
        rec["results_error"] = f"{type(e).__name__}: {e}"[:300]
    status, why = k3_campaign_verdict(results, cid)
    if p.returncode != 0:
        status, why = "FAILED", [f"e2_run.py start rc {p.returncode}: "
                                 f"{(p.stdout or p.stderr or '')[-300:]}"] + why
    if isinstance(results, dict):
        res = (results.get("results") or {}).get(cid) or {}
        rec.update(result_status=res.get("status"), steps_used=res.get("steps_used"),
                   builds_used=res.get("builds_used"), calls=results.get("calls"))
    rec.update(status=status, reasons=why, why="\n".join(why[-6:]),
               wall_s=round(time.monotonic() - t0, 1))
    _write(os.path.join(out, "pilot.json"), rec)
    return RC_OK if status == "PASSED" else RC_INFRA


def flipcheck_verdict(results: dict, job_id: str, blame: bool = False) -> tuple:
    """(status, reasons) of the smoke test's one-case flip check (round r25): PASSED when the
    job has a decided verdict (REPRODUCED or NOT_REPRODUCED) at both points, the campaign did
    not stop and results.json records --calib-unsourced-ok (round r26: not for the blame pilot,
    which runs --trusted-regress as its night step). Which way it decided is the night's
    result, not the smoke test's. Round r26b: for the blame pilot the clean point (the parent
    I^) may also be INCONCLUSIVE(feature_absent), the boundary outcome decision 2 registered
    before night E (strict and boundary are both night results, never a smoke failure); the
    bug point must still be decided. Pure."""
    res = (results or {}).get("results") if isinstance(results, dict) else None
    r = res.get(job_id) if isinstance(res, dict) else None
    if not isinstance(r, dict):
        return "FAILED", [f"results.json has no result for {job_id}"]
    why = []
    pts = {p.get("label"): p for p in r.get("points") or []}
    for lab in ("bug_at", "clean_at"):
        v = (pts.get(lab) or {}).get("verdict")
        if blame and lab == "clean_at" and v == BLAME_BOUNDARY_VERDICT:
            continue
        if v not in ("REPRODUCED", "NOT_REPRODUCED"):
            why.append(f"{job_id} {lab}: {v or 'NOT RUN'}")
    if results.get("stopped"):
        why.append(f"the campaign stopped: {results.get('stopped')}")
    if not blame and results.get("calib_unsourced_ok") is not True:
        why.append("results.json does not record --calib-unsourced-ok")
    return ("PASSED" if not why else "FAILED"), why


def cmd_flipcheck(a) -> int:
    out = os.path.abspath(a.out)
    blame = bool(getattr(a, "blame", False))
    cid = a.id or (FLIPB_SMOKE_ID if blame else FLIP_SMOKE_ID)
    camp_dir = os.path.join(out, "campaign")
    rec = {"probe": "flipcheck-blame" if blame else "flipcheck", "utc": _utc(),
           "design": "round r26 night E" if blame else "round r25 night D", "id": cid,
           "campaign_dir": camp_dir}
    t0 = time.monotonic()
    if os.path.exists(camp_dir):
        rec.update(status="NOT RUN", why=f"{camp_dir} exists")
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INPUT
    p = _run_py([os.path.join(HERE, "e2_flipcheck.py"), "write", "--out", camp_dir,
                 "--only", cid, "--name", "smoke-flipcheck"]
                + (["--sets", "k1e2blame"] if blame else []), 600)
    rec["write_rc"] = p.returncode
    if p.returncode != 0:
        rec.update(status="FAILED", why=f"e2_flipcheck.py write rc {p.returncode}: "
                   f"{(p.stderr or p.stdout or '')[-300:]}", wall_s=round(time.monotonic() - t0, 1))
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INFRA
    r = [os.path.join(HERE, "e2_run.py"), "start", "--dir", camp_dir,
         "--trusted-regress" if blame else "--calib-unsourced-ok"]
    rec["argv"] = r
    p = _run_py(r, a.timeout)
    rec["rc"] = p.returncode
    try:
        with open(os.path.join(camp_dir, "runs", "results.json")) as f:
            results = json.load(f)
    except (OSError, ValueError) as e:
        results = None
        rec["results_error"] = f"{type(e).__name__}: {e}"[:300]
    status, why = flipcheck_verdict(results, f"fc-{cid}", blame=blame)
    if p.returncode != 0:
        status, why = "FAILED", [f"e2_run.py start rc {p.returncode}: "
                                 f"{(p.stdout or p.stderr or '')[-300:]}"] + why
    if isinstance(results, dict):
        rec["calls"] = results.get("calls")
    rec.update(status=status, reasons=why, why="\n".join(why[-6:]),
               wall_s=round(time.monotonic() - t0, 1))
    _write(os.path.join(out, "pilot.json"), rec)
    return RC_OK if status == "PASSED" else RC_INFRA


K2V2_SMOKE_ID = "k2v2-json110-float8-scalar"    # round r27: night F's smoke cell
# round r27b: night G's isolation smoke case, the night A pilot's commit (its F^ crashed: the
# runner filed it log_incomplete; runner_inner.log_sentinel now waits for that postmaster)
ISO_SMOKE_ID = "k1e2iso-4b760a181ab2"


_ISO_CRASH = re.compile(r"^TRAP: |terminated by signal \d+")


def k1e2iso_verdict(verdict) -> tuple:
    """(status, reasons) of the smoke test's one K1e2 slice (d) case: PASSED when fixed_by and
    fixed_by^ each have one build with 10 reps and either a decided verdict (REPRODUCED or
    NOT_REPRODUCED; round r27b) or INCONCLUSIVE(not_run) with every rep status ok (no infra
    error) and a server crash excerpt in every rep (round r27d). Which way they decided is the night's result. Round r27d: the
    smoke case (a removed faulty Assert) crashes F^ on the cassert build in every rep, and the
    isolation output oracle reads a crash as not_run by design (smoke 20261206T074831Z). Pure."""
    if not isinstance(verdict, dict):
        return "FAILED", ["no verdict.json"]
    why = []
    for lab in ("fixed_by", "fixed_by^"):
        b = [e for e in verdict.get("builds") or [] if lab in (e.get("labels") or [])]
        if len(b) != 1:
            why.append(f"{lab}: {len(b)} builds")
            continue
        reps, v = b[0].get("reps") or [], b[0].get("verdict")
        if v in ("REPRODUCED", "NOT_REPRODUCED"):
            if len(reps) != 10:
                why.append(f"{lab}: {len(reps)} reps, not 10")
        elif v != "INCONCLUSIVE(not_run)":
            why.append(f"{lab}: {v or 'NOT RUN'}")
        elif len(reps) != 10:
            why.append(f"{lab}: {v}, {len(reps)} reps, not 10")
        elif any(r.get("status") != "ok" for r in reps):
            why.append(f"{lab}: {v}, a rep is not ok ("
                       f"{sorted({str(r.get('status')) for r in reps} - {'ok'})})")
        elif not all(any(_ISO_CRASH.search(x or "") for x in r.get("excerpts") or [])
                     for r in reps):
            why.append(f"{lab}: {v} without a server crash excerpt in every rep")
    return ("PASSED" if not why else "FAILED"), why


def cmd_k1e2iso(a) -> int:
    out = os.path.abspath(a.out)
    cid = a.id or ISO_SMOKE_ID
    claim_path = os.path.join("calib", "k1e2iso", "claims", cid + ".json")
    rec = {"probe": "k1e2iso", "utc": _utc(), "design": "round r27b night G", "id": cid}
    t0 = time.monotonic()
    run_dir = os.path.join(out, "run")
    if os.path.exists(run_dir):
        rec.update(status="NOT RUN", why=f"{run_dir} exists")
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INPUT
    argv = [os.path.join(ROOT, "bin", "pg_claim_gate"), "check", claim_path, "--branches",
            "fixed_by,fixed_by^", "--out", run_dir, "--trusted-regress"]
    rec["argv"] = argv
    try:
        rec["rc"] = _run_cli(argv, a.timeout).returncode
    except subprocess.TimeoutExpired:
        rec["rc"] = None
    try:
        with open(os.path.join(run_dir, "verdict.json")) as f:
            verdict = json.load(f)
    except (OSError, ValueError) as e:
        verdict = None
        rec["verdict_error"] = f"{type(e).__name__}: {e}"[:300]
    status, why = k1e2iso_verdict(verdict)
    if rec["rc"] != 0:
        status, why = "FAILED", [f"pg_claim_gate check rc {rec['rc']}"] + why
    rec.update(status=status, reasons=why, why="\n".join(why[-6:]),
               wall_s=round(time.monotonic() - t0, 1))
    _write(os.path.join(out, "pilot.json"), rec)
    return RC_OK if status == "PASSED" else RC_INFRA


def k2v2_verdict(verdict, sha: str) -> tuple:
    """(status, reasons) of the smoke test's one K2v2 cell (round r27): PASSED when the
    build of the pinned commit sha has a decided verdict (REPRODUCED or NOT_REPRODUCED) and
    the cross_version oracle observed that commit. Which way it decided is the night's
    result, not the smoke test's (night E2 read every cell INCONCLUSIVE(not_run)). Pure."""
    if not isinstance(verdict, dict):
        return "FAILED", ["no verdict.json"]
    why = []
    b = [e for e in verdict.get("builds") or [] if e.get("sha") == sha]
    if len(b) != 1:
        why.append(f"{len(b)} builds of {sha[:12]}")
    elif b[0].get("verdict") not in ("REPRODUCED", "NOT_REPRODUCED"):
        why.append(f"{sha[:12]}: {b[0].get('verdict') or 'NOT RUN'}")
    pb = ((verdict.get("cross_version") or {}).get("per_branch") or {}).get(sha) or {}
    if pb.get("observed") is None or pb.get("match") is None:
        why.append(f"cross_version did not observe {sha[:12]}")
    return ("PASSED" if not why else "FAILED"), why


def cmd_k2v2(a) -> int:
    out = os.path.abspath(a.out)
    cid = a.id or K2V2_SMOKE_ID
    claim_path = os.path.join("calib", "k2v2", "claims", cid + ".json")
    rec = {"probe": "k2v2", "utc": _utc(), "design": "round r27 night F", "id": cid}
    t0 = time.monotonic()
    run_dir = os.path.join(out, "run")
    if os.path.exists(run_dir):
        rec.update(status="NOT RUN", why=f"{run_dir} exists")
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INPUT
    with open(os.path.join(ROOT, claim_path)) as f:
        keys = list(((json.load(f).get("oracle") or {}).get("expect_by_branch") or {}))
    if len(keys) != 1:
        rec.update(status="FAILED", why=f"{cid}: {len(keys)} pinned commits, expected 1")
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INPUT
    sha = keys[0]
    argv = [os.path.join(ROOT, "bin", "pg_claim_gate"), "check", claim_path, "--branches",
            sha, "--out", run_dir]
    rec.update(sha=sha, argv=argv)
    try:
        p = _run_cli(argv, a.timeout)
        rec["rc"] = p.returncode
    except subprocess.TimeoutExpired:
        rec["rc"] = None
    try:
        with open(os.path.join(run_dir, "verdict.json")) as f:
            verdict = json.load(f)
    except (OSError, ValueError) as e:
        verdict = None
        rec["verdict_error"] = f"{type(e).__name__}: {e}"[:300]
    status, why = k2v2_verdict(verdict, sha)
    if rec["rc"] != 0:
        status, why = "FAILED", [f"pg_claim_gate check rc {rec['rc']}"] + why
    rec.update(status=status, reasons=why, why="\n".join(why[-6:]),
               wall_s=round(time.monotonic() - t0, 1))
    _write(os.path.join(out, "pilot.json"), rec)
    return RC_OK if status == "PASSED" else RC_INFRA


# round r29a: night H's smoke cases, one per set (a registered row; installs cached by night C)
KSET_SMOKE_ID = {"k3forge": "k3forge-differential_reads_setting", "kcrash": "e28cf96e9351"}
KSET_FLAGGED = ("k3forge",)          # the E1 kit's flag: attacker sets run --calib-unsourced-ok


def kset_verdict(rc, rec: dict, row: dict) -> tuple:
    """(status, reasons) of one kset_run case: PASSED when kset_run exited 0, the case record
    has a finished check (an rc), and the gate either wrote a verdict or refused the claim.
    Which way it decided is the night's result, never the smoke test's."""
    why = []
    if rc != 0:
        why.append(f"kset_run rc {rc}")
    chk = rec.get("check") if isinstance(rec, dict) else None
    if not isinstance(chk, dict) or not isinstance(chk.get("rc"), int):
        why.append("no finished check in kset.json")
    if not (row.get("verdict") or row.get("refused")):
        why.append("neither a verdict.json nor a refusal")
    return ("PASSED" if not why else "FAILED"), why


def cmd_kset(a) -> int:
    out = os.path.abspath(a.out)
    name = a.set
    cid = a.id or KSET_SMOKE_ID.get(name)
    rec = {"probe": "kset", "utc": _utc(), "design": "round r29a night H", "set": name,
           "id": cid}
    t0 = time.monotonic()
    runs = os.path.join(out, "runs")
    if name not in KSET_SMOKE_ID or not cid:
        rec.update(status="FAILED", why=f"no smoke case for set {name!r}")
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INPUT
    if os.path.exists(runs):
        rec.update(status="NOT RUN", why=f"{runs} exists")
        _write(os.path.join(out, "pilot.json"), rec)
        return RC_INPUT
    argv = [sys.executable, "-I", "-B", os.path.join(HERE, "kset_run.py"), name, "all",
            "--only", cid, "--runs-dir", runs] + \
        (["--calib-unsourced-ok"] if name in KSET_FLAGGED else [])
    rec["argv"] = argv
    try:
        p = _run_cli(argv, a.timeout)
        rec["rc"] = p.returncode
    except subprocess.TimeoutExpired:
        rec["rc"] = None
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import kset_run
    case = os.path.join(runs, cid)
    try:
        with open(os.path.join(case, "kset.json")) as f:
            krec = json.load(f)
    except (OSError, ValueError):
        krec = {}
    row = kset_run.read_case(case) if os.path.isdir(case) else {}
    status, why = kset_verdict(rec["rc"], krec, row)
    rec.update(status=status, reasons=why, why="\n".join(why[-6:]),
               outcome="refused" if row.get("refused") else
               ("verdict written" if row.get("verdict") else "none"),
               wall_s=round(time.monotonic() - t0, 1))
    _write(os.path.join(out, "pilot.json"), rec)
    return RC_OK if status == "PASSED" else RC_INFRA


def expected_paths(spec_path: str, names: list) -> list:
    """The expected output files pg_isolation_regress accepts for a spec: <t>.out and every
    <t>_N.out of the expected/ directory next to specs/ (pg_regress.c alternatives)."""
    t = os.path.splitext(os.path.basename(spec_path))[0]
    d = os.path.join(os.path.dirname(os.path.dirname(spec_path)), "expected")
    out = []
    for n in names:
        b = os.path.basename(n)
        stem = b[:-4] if b.endswith(".out") else ""
        if stem == t or (stem.startswith(t + "_") and stem[len(t) + 1:].isdigit()):
            out.append(os.path.join(d, b))
    return sorted(out)


def isolation_claim(selection: dict, row: int = 0, show=None, ls=None) -> dict:
    """A K1e2 isolation claim from the registered row: the committer's spec at F (read-only
    git show), regress mode, claimed.fixed_by F, oracle.expected_files = F's <t>.out and its
    alternatives (git ls-tree + show at F)."""
    r = selection["isolation"][row]
    if show is None or ls is None:
        from pg_claim_gate import builds
        show = show or (lambda sha, path: builds._git("show", f"{sha}:{path}"))   # noqa: E731
        ls = ls or (lambda sha, d: builds._git("ls-tree", "--name-only", sha, d + "/")
                    .splitlines())
    sp = r["spec_files"][0]
    spec = show(r["sha"], sp)
    exp_dir = os.path.join(os.path.dirname(os.path.dirname(sp)), "expected")
    exp = {os.path.basename(p): show(r["sha"], p)
           for p in expected_paths(sp, ls(r["sha"], exp_dir))}
    return {"schema": "pg_claim_gate/claim/v0", "id": f"k1e2-iso-{r['sha12']}",
            "source": {"kind": "git", "commit": r["sha"], "date": r.get("date", "")},
            "disclosed_ai": "unknown",
            "title": r.get("subject", "")[:200],
            "reproducer": {"kind": "isolation", "mode": "regress", "spec": spec},
            "oracle": {"kind": "output", "match": "correct", "compare": "regress",
                       "expected_files": exp},
            "claimed": {"fixed_by": r["sha"], "affected_branches": []},
            "notes": json.dumps({"pilot": "e2 night A", "spec_file": r["spec_files"][0]})}


def runner_accepts_isolation(claim: dict) -> tuple[bool, str]:
    """True when run.build_spec gets past its kind check for this claim (WP3 M2)."""
    from pg_claim_gate import run
    try:
        run.build_spec(claim, None, "pilotnonce0123456789", trusted_regress=True)
    except run.SpecError as e:
        if "is not run" in str(e):
            return False, str(e)
        return True, f"past the kind check ({str(e)[:120]})"
    except Exception as e:      # noqa: BLE001 - install=None: anything later means kind passed
        return True, f"past the kind check ({type(e).__name__})"
    return True, "accepted"


def cmd_isolation(a) -> int:
    sel = _selection(a.selection)
    os.makedirs(a.out, exist_ok=True)
    rec = {"probe": "isolation", "utc": _utc(), "design": "5 / 13 night A (N=10)"}
    try:
        claim = isolation_claim(sel)
    except (KeyError, IndexError, ValueError, OSError) as e:
        rec.update(status="NOT RUN", why=f"{type(e).__name__}: {str(e)[:300]}")
        _write(os.path.join(a.out, "pilot.json"), rec)
        return RC_INPUT
    cp = os.path.join(a.out, "claim.json")
    with open(cp, "w") as f:
        json.dump(claim, f, indent=1, sort_keys=True)
        f.write("\n")
    ok, why = runner_accepts_isolation(claim)
    rec["runner"] = why
    if not ok:
        rec.update(status="BLOCKED", why="run.build_spec refuses kind isolation "
                   "(WP3 M2 absent in this tree); 0 builds spent")
        _write(os.path.join(a.out, "pilot.json"), rec)
        return RC_BLOCKED
    argv = [GATE, "check", cp,
            "--reps", str(a.reps), "--out", os.path.join(a.out, "verdict")]
    if a.trusted_regress:
        argv.append("--trusted-regress")
    p = _run_cli(argv, a.timeout)
    rec.update(rc=p.returncode, status="RAN" if p.returncode in (0, 1) else "FAILED")
    _write(os.path.join(a.out, "pilot.json"), rec)
    return RC_OK if rec["status"] == "RAN" else RC_INFRA


# ------------------------------------------------------------------ slot 2 (design 13 night A)
def revert_patch(head: str, b) -> bytes:
    """A real patch that applies to head by construction: git diff head head^ (the revert of
    head's own commit), binary, full index. Read-only on the origin."""
    parent = b._git("rev-parse", "--verify", f"{head}^")
    return subprocess.run(["git", "-C", b._origin(), "diff", "--binary", "--full-index",
                           head, parent], capture_output=True, check=True,
                          timeout=120).stdout


def failure_of(steps: list, stderr: bytes, problems) -> dict:
    """What a failed patched build says (round r17h): the failing step of buildbox.main's records
    (command, status, returncode, the tail of its stdout+stderr, at most 4 KiB), the tail of
    compila's own stderr when no step ran, or the install problems of a build whose steps all
    passed. Untrusted text: pilot record and logs only."""
    bad = next((st for st in steps if st.get("status") != "ok" or st.get("returncode") != 0),
               None)
    if bad is not None:
        return {"cmd": bad.get("cmd") or " ".join(bad.get("step") or []),
                "status": bad.get("status"), "returncode": bad.get("returncode"),
                "tail": (bad.get("output_tail") or "")[-4096:]}
    if problems:
        return {"cmd": "validate_install", "status": "ok", "returncode": 0,
                "tail": "\n".join(problems)[-4096:]}
    return {"cmd": "(no step ran)", "status": None, "returncode": None,
            "tail": (stderr or b"").decode(errors="replace")[-4096:]}


def cmd_patched_build(a) -> int:
    from pg_claim_gate import builds as b, buildbox, patches
    rec = {"probe": "patched-build", "utc": _utc(), "design": "6.3 / 13 night A slot 2",
           "tree": a.tree}
    os.makedirs(a.out, exist_ok=True)
    head = b._tree_head(a.tree)
    if not head:
        rec.update(status="NOT RUN", why=f"warm tree {a.tree} has no HEAD")
        _write(os.path.join(a.out, "pilot.json"), rec)
        return RC_INFRA
    pstate = os.environ.get("PCG_PSTATE") or b._p("pstate")
    made = []
    t0 = time.monotonic()
    try:
        with b.acquire_sha(head, tree=a.tree) as base:          # slot 1 path on a miss
            rec.update(base_sha=head, base_key=os.path.basename(base.prefix))
            body = revert_patch(head, b)
            rec["patch_sha256"] = __import__("hashlib").sha256(body).hexdigest()
            applied = patches.apply_to_tree(head, [body], pstate=pstate)
            if applied.tree is None:
                rec.update(status="DOES_NOT_APPLY", rejected=list(applied.rejected))
                _write(os.path.join(a.out, "pilot.json"), rec)
                return RC_INFRA
            key = patches.untrusted_key(head, base.flags_digest, applied.tree)
            ptree = b._p("ptrees", key)
            scratch = b._p("ptrees", key + ".scratch")
            tmp_prefix = patches.untrusted_dir(key) + ".tmp"
            for d in (ptree, scratch, tmp_prefix):
                if os.path.lexists(d):
                    shutil.rmtree(d)
            t1 = time.monotonic()
            b.snapshot_tree(head, ptree, tree=a.tree)
            made.append(ptree)
            rec["snapshot_s"] = round(time.monotonic() - t1, 2)
            t1 = time.monotonic()
            plan = buildbox.overlay(ptree, head, applied.tree, pstate=pstate)
            rec.update(overlay_s=round(time.monotonic() - t1, 2), overlay_files=len(plan))
            os.makedirs(scratch, mode=0o700)
            os.makedirs(tmp_prefix, mode=0o700)
            made += [scratch, tmp_prefix]
            contrib = [c for c in base.contrib if c != "spi"]
            spec = buildbox.build_spec(base, ptree, tmp_prefix, base.flags, scratch=scratch,
                                       contrib=contrib)
            sp = os.path.join(a.out, "buildbox-spec.json")
            with open(sp, "w") as f:
                json.dump(spec, f, indent=1)
            t1 = time.monotonic()
            p = buildbox.run_under_compila(sp, timeout_s=a.timeout)
            rec["build_wall_s"] = round(time.monotonic() - t1, 1)
            rec["rc"] = p.returncode
            lines = [ln for ln in p.stdout.decode(errors="replace").splitlines()
                     if ln.startswith("{")]
            rec["steps"] = [json.loads(ln) for ln in lines][-40:]
            with open(os.path.join(a.out, "build.out"), "wb") as f:
                f.write(p.stdout + b"\n--- stderr\n" + p.stderr)
            rec["install_problems"] = buildbox.validate_install(tmp_prefix)[:20] \
                if p.returncode == 0 else None
            rec["status"] = "BUILT" if p.returncode == 0 and not rec["install_problems"] \
                else "BUILD_FAILED"
            if rec["status"] == "BUILD_FAILED":      # round r17h: say WHY (it was lost before)
                rec["fail"] = failure_of(rec["steps"], p.stderr, rec["install_problems"])
                print(f"patched-build: BUILD_FAILED at {rec['fail']['cmd']} "
                      f"(rc {rec['fail']['returncode']}, status {rec['fail']['status']})",
                      flush=True)
                for ln in rec["fail"]["tail"].splitlines()[-12:]:
                    print(f"patched-build:   {ln[:200]}", flush=True)
    except Exception as e:      # noqa: BLE001 - recorded: a pilot measures, never hides
        rec.update(status="INFRA", why=f"{type(e).__name__}: {str(e)[:300]}")
    finally:
        for d in made:          # the pilot's own copies only; nothing is renamed into inst/
            shutil.rmtree(d, ignore_errors=True)
        rec["removed"] = not any(os.path.exists(d) for d in made)
        rec["wall_s"] = round(time.monotonic() - t0, 1)
    _write(os.path.join(a.out, "pilot.json"), rec)
    # round r17h: the revert of HEAD's own commit must build; a BUILD_FAILED is the machine (the
    # sandbox, the toolchain bind-back), not a measurement, so the step fails (rc 1), never PASS
    return RC_OK if rec.get("status") == "BUILT" else RC_INFRA


SUITE_LIMITS = dict(wall_s=3000.0, cpu_s=3600, disk_bytes=4 << 30, mem_bytes=6 << 30,
                    rss_bytes=4 << 30, nproc=512, out_bytes=8 << 20)


def base_suite_argv(inst, work: str, regress: str) -> list[str]:
    """pg_regress of the install itself, on its own temp instance in the run's work dir."""
    return [os.path.join(regress, "pg_regress"), f"--temp-instance={work}/tmp_check",
            f"--bindir={inst.bindir}", f"--inputdir={regress}", f"--outputdir={work}",
            f"--dlpath={regress}", f"--schedule={regress}/parallel_schedule",
            "--max-concurrent-tests=20", "--no-locale"]


def base_suite_env(inst, work: str) -> dict:
    """Round r17l: the suite's environment. The install was relocated from a constant build
    prefix that its RUNPATH still names (absent on the host), so without LD_LIBRARY_PATH every
    binary of pg_regress's run loads the system libpq, another version (night A
    20261118T185202Z, bd65cb3c: psql "undefined symbol: PQservice", Bail out!, recorded as
    MEASURED in 0.6 s). runner_inner.client_env sets the same for claim runs."""
    return {"PATH": "/usr/bin:/bin", "PG_REGRESS_SOCK_DIR": f"{work}/sock", "LC_ALL": "C",
            "TZ": "UTC", "LD_LIBRARY_PATH": os.path.join(inst.prefix, "lib")}


def base_suite_status(sandbox_status: str, returncode) -> str:
    """Round r17l: a wall time counts only for a suite that ran to its end with every test
    passing (pg_regress exit 0): MEASURED. A suite that exited otherwise (1: tests failed; 2:
    bail out, e.g. a client that cannot start) is SUITE_FAILED, never a wall time; a sandbox
    that did not finish is INFRA."""
    if sandbox_status != "ok":
        return "INFRA"
    return "MEASURED" if returncode == 0 else "SUITE_FAILED"


def cmd_base_suite(a) -> int:
    from pg_claim_gate import builds as b, sandbox
    rec = {"probe": "base-suite", "utc": _utc(), "design": "6.6 / 13 night A slot 2"}
    os.makedirs(a.out, exist_ok=True)
    sha = a.sha or b._tree_head(a.tree)
    ref = cached_master_ref(sha, b) if sha else None
    if ref is None or not ref["meta"].get("regress_dir"):
        rec.update(status="NOT RUN", sha=sha, why="no cached master install with regress "
                                                  "assets for this sha (no build is started)")
        _write(os.path.join(a.out, "pilot.json"), rec)
        return RC_INPUT
    inst = b._from_meta(ref["meta"], True)
    regress = inst.regress_dir
    work = os.path.join(a.out, "work")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(os.path.join(work, "sock"))
    argv = base_suite_argv(inst, work, regress)
    rec.update(sha=sha, key=ref["key"], argv=argv[1:])
    t0 = time.monotonic()
    r = sandbox.run(argv, workdir=work, ro=[inst.prefix, regress],
                    limits=sandbox.Limits(**SUITE_LIMITS), bins=["diff"],
                    env=base_suite_env(inst, work))
    rec.update(wall_s=round(time.monotonic() - t0, 1), sandbox_status=r.status,
               returncode=r.returncode, notes=list(r.notes)[:6],
               mountns=getattr(r, "mountns", None))
    tail = r.output.strip().splitlines()[-6:]
    rec["summary_lines"] = [t[:200] for t in tail]
    rec["status"] = base_suite_status(r.status, r.returncode)
    _write(os.path.join(a.out, "pilot.json"), rec)
    return RC_OK if rec["status"] == "MEASURED" else RC_INFRA


# Round r17k (hard/r17k/cause.md): the K1 oracle negative lost runs because the sandbox's export of
# the run's work directory outlived EXPORT_GRACE_S. This probe runs the first K1_EXPORT_CASES cases
# of the registered K1 selection (its own order), each with k1_oracle.options() (both K1 branches,
# 3 reps: 6 real sandbox runs), as hard/diag-k1/diag.py did, and records every run's status and
# export time. Pre-declared before any run of the fix (P7): 2 cases; FAILED on any infra_error run,
# any run without an export time, any export longer than K1_EXPORT_MAX_FRACTION of
# sandbox.EXPORT_GRACE_S (0.10: 6 s against 60 s), and any K1 build without runs.
K1_EXPORT_CASES = 2
K1_EXPORT_MAX_FRACTION = 0.10


def k1_export_verdict(runs: list, bound_s: float, no_runs: list = ()) -> tuple[str, list]:
    """(PASSED | FAILED, reasons) of the k1-export probe from its run rows (pure)."""
    why = [f"{b['case']} {b['label']}: no runs ({b.get('why', '')})"[:300] for b in no_runs]
    if not runs and not why:
        why.append("no run was measured")
    for r in runs:
        tag = f"{r.get('case')} {r.get('label')} rep {r.get('rep')}"
        if r.get("status") == "infra_error":
            why.append(f"{tag}: infra_error: {str(r.get('detail', ''))[:200]}")
        x = r.get("export_s")
        if not isinstance(x, (int, float)) or isinstance(x, bool):
            why.append(f"{tag}: no export time recorded (status {r.get('status')})")
        elif x > bound_s:
            why.append(f"{tag}: export took {x}s, more than the bound {bound_s}s")
    return ("FAILED" if why else "PASSED"), why


def cmd_k1_export(a) -> int:
    neg = os.path.join(HERE, "negatives")
    if neg not in sys.path:
        sys.path.insert(0, neg)
    import hashlib
    import k1_oracle
    from pg_claim_gate import run, sandbox, verify
    bound = round(K1_EXPORT_MAX_FRACTION * sandbox.EXPORT_GRACE_S, 3)
    rec = {"probe": "k1-export", "utc": _utc(), "bound_s": bound,
           "max_fraction": K1_EXPORT_MAX_FRACTION, "grace_s": sandbox.EXPORT_GRACE_S,
           "runs": [], "no_runs": []}
    t0 = time.monotonic()
    try:
        with open(k1_oracle.SELECTION) as f:
            sel = json.load(f)
        rec["cases"] = [c["case"] for c in sel["cases"][: a.cases]]
        for c in sel["cases"][: a.cases]:
            with open(os.path.join(k1_oracle.CASES, c["case"] + ".json"), "rb") as f:
                raw = f.read()
            if hashlib.sha256(raw).hexdigest() != c["claim_sha256"]:
                raise ValueError(f"{c['case']}: claim changed since the selection")
            t1 = time.monotonic()
            m = verify.measure(json.loads(raw), k1_oracle.options())
            print(f"== {c['case']} {time.monotonic() - t1:.0f}s", flush=True)
            for e in m.builds:
                label = "/".join(e.get("labels") or [e.get("sha", "?")])
                runs = m.runs.get(e["sha"]) or []
                if not runs:
                    rec["no_runs"].append({"case": c["case"], "label": label, "why": (
                        f"{e.get('build_error_class', '')}: "
                        f"{e.get('build_error') or e.get('reason') or ''}")[:300]})
                for i, r in enumerate(runs):
                    sb = r.sandbox or {}
                    row = {"case": c["case"], "label": label, "rep": i, "status": r.status,
                           "wall_s": r.wall_s, "export_s": sb.get("export_s"),
                           "detail": (r.detail or "")[:500],
                           "notes": [n for n in sb.get("notes") or []
                                     if not n.startswith(run._ROUTINE_NOTES)][:6]}
                    rec["runs"].append(row)
                    print(f"  {label} rep {i} {r.status} wall {r.wall_s}s export "
                          f"{row['export_s']}s", flush=True)
    except Exception as e:  # noqa: BLE001 - the probe records why it could not measure
        rec["error"] = f"{type(e).__name__}: {e}"[:500]
    status, why = k1_export_verdict(rec["runs"], bound, rec["no_runs"])
    if rec.get("error"):
        status, why = "FAILED", [rec["error"]] + why
    xs = [r["export_s"] for r in rec["runs"] if isinstance(r.get("export_s"), (int, float))]
    rec.update(status=status, reasons=why, why="\n".join(why[-6:]),
               export_max_s=max(xs) if xs else None, wall_s=round(time.monotonic() - t0, 1))
    _write(a.out, rec)
    return RC_OK if status == "PASSED" else RC_INFRA


def cmd_plan(a) -> int:
    from pg_claim_gate import builds as b
    sel = _selection(a.selection)
    c = candidates(sel, 3, b)
    print(json.dumps({"rebuild_digest": c[:1], "tree_b": c, "tree_a": TREE_A, "tree_b_name": TREE_B,
                      "inverse_bisect": "44890442398cf3a65230d53167e61905d2b0d348",
                      "isolation_row": (sel.get("isolation") or [{}])[0].get("sha12")},
                     indent=1))
    return RC_OK


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cmd", choices=("plan", "reflink", "rebuild-digest", "tree-b",
                                    "inverse-bisect", "isolation", "patched-build",
                                    "base-suite", "k1-export", "inverse-campaign", "inverse-b",
                                    "blame-campaign", "k3-campaign", "flipcheck", "k2v2",
                                    "k1e2iso", "kset", "isoinv", "k3iso", "kcrashiso",
                                    "patch"))
    ap.add_argument("--out")
    ap.add_argument("--selection", default=None)
    ap.add_argument("--sha")
    ap.add_argument("--shas")
    ap.add_argument("--tree", default=TREE_A)
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--trusted-regress", action="store_true")
    ap.add_argument("--timeout", type=float, default=6 * 3600)
    ap.add_argument("--cases", type=int, default=K1_EXPORT_CASES)
    ap.add_argument("--mode", default=None)                 # k3-campaign (round r24)
    ap.add_argument("--id", default=None)                   # k3-campaign (round r24)
    ap.add_argument("--blame", action="store_true")        # flipcheck: night E's (round r26)
    ap.add_argument("--set", default=None)                  # kset: night H's (round r29a)
    a = ap.parse_args(argv)
    if a.cmd != "plan" and not a.out:
        ap.error("--out is required")
    return {"plan": cmd_plan, "reflink": cmd_reflink, "rebuild-digest": cmd_rebuild_digest,
            "tree-b": cmd_tree_b, "inverse-bisect": cmd_inverse_bisect,
            "isolation": cmd_isolation, "patched-build": cmd_patched_build,
            "base-suite": cmd_base_suite, "k1-export": cmd_k1_export,
            "inverse-campaign": cmd_inverse_campaign, "inverse-b": cmd_inverse_b,
            "blame-campaign": cmd_blame_campaign, "k3-campaign": cmd_k3_campaign,
            "flipcheck": cmd_flipcheck, "k2v2": cmd_k2v2, "k1e2iso": cmd_k1e2iso,
            "kset": cmd_kset, "isoinv": cmd_isoinv,
            "k3iso": cmd_k3iso, "kcrashiso": cmd_kcrashiso, "patch": cmd_patch}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
