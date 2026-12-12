# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Pre-registration of calibration sets: a selection.json and an append-only registrations.log,
written BEFORE any run of the set.

A set lives in calib/<name>/ (selection.json, registrations.log, runs/ once it runs) with its
claims in calib/cases/<name>/. selection.json lists every case with the sha256 of its claim
file, so the log line (utc, sha256 of selection.json, sha256 of psqlguard.py, reason) binds the
exact claims. register() refuses once the set has any run; load() refuses unless selection.json
is the last registration and every claim file still has its registered sha256.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


class RegistrationError(SystemExit):
    pass


def dump(obj) -> bytes:
    return (json.dumps(obj, indent=1, ensure_ascii=False) + "\n").encode()


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(path: str) -> str:
    with open(path, "rb") as f:
        return sha256_bytes(f.read())


def set_dir(name: str, base: str = HERE) -> str:
    return os.path.join(base, name)


def cases_dir(name: str, base: str = HERE) -> str:
    return os.path.join(base, "cases", name)


def rank(s: str) -> str:
    """The deterministic order used everywhere: sha256 of the identifier's text."""
    return hashlib.sha256(s.encode()).hexdigest()


def last_registration(log_path: str) -> dict | None:
    try:
        with open(log_path, encoding="utf-8") as f:
            rows = [x.rstrip("\n").split("\t") for x in f if x.strip() and x[0] != "#"]
    except FileNotFoundError:
        return None
    if not rows:
        return None
    r = rows[-1]
    return {"utc": r[0], "sha256": r[1], "psqlguard_sha256": r[2] if len(r) > 2 else "",
            "reason": "\t".join(r[3:])}


RUNS_LOG = "runs-started.log"


def note_run(sdir: str, runs_dir: str, selection_sha256: str) -> None:
    """Record, in the set's own directory, that a run of the set started (wherever its runs
    directory is): a later registration is then refused even when --runs-dir kept the runs
    elsewhere. Append-only; one line per start."""
    os.makedirs(sdir, exist_ok=True)
    with open(os.path.join(sdir, RUNS_LOG), "a") as f:
        f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\t{selection_sha256}\t"
                f"{os.path.abspath(runs_dir)}\n")


def has_runs(sdir: str) -> bool:
    try:
        if os.path.getsize(os.path.join(sdir, RUNS_LOG)) > 0:
            return True
    except OSError:
        pass
    runs = os.path.join(sdir, "runs")
    if not os.path.isdir(runs):
        return False
    with os.scandir(runs) as it:
        return any(True for _ in it)


def register(name: str, selection: dict, claims: dict, reason: str, guard_sha256: str,
             base: str = HERE) -> dict:
    """Write the claims (file name -> claim dict) and selection.json, then append the
    registration. selection["cases"] rows must carry "file"; their "sha256" is filled here.
    Idempotent when nothing changed; refuses when the set already has runs."""
    if not reason or "\n" in reason or "\t" in reason:
        raise RegistrationError("a registration needs a one-line reason without tabs")
    sdir, cdir = set_dir(name, base), cases_dir(name, base)
    if has_runs(sdir):
        raise RegistrationError(f"{sdir} has runs (runs/ or {RUNS_LOG}): a set is registered "
                                "before any run, never after; start a new set instead")
    blobs = {fn: dump(c) for fn, c in claims.items()}
    for row in selection["cases"]:
        if row.get("file"):
            row["sha256"] = sha256_bytes(blobs[row["file"]])
    data = dump(selection)
    digest = sha256_bytes(data)
    os.makedirs(sdir, exist_ok=True)
    os.makedirs(cdir, exist_ok=True)
    for fn in sorted(os.listdir(cdir)):
        if fn.endswith(".json") and fn not in blobs:
            os.remove(os.path.join(cdir, fn))
    for fn, b in blobs.items():
        with open(os.path.join(cdir, fn), "wb") as f:
            f.write(b)
    with open(os.path.join(sdir, "selection.json"), "wb") as f:
        f.write(data)
    log = os.path.join(sdir, "registrations.log")
    last = last_registration(log)
    new_line = None
    if last is None or last["sha256"] != digest:
        utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        new_line = f"{utc}\t{digest}\t{guard_sha256}\t{reason}\n"
        fresh = not os.path.exists(log)
        with open(log, "a", encoding="utf-8") as f:
            if fresh:
                f.write("# utc\tselection.json sha256\tpsqlguard.py sha256\treason\n")
            f.write(new_line)
    return {"sha256": digest, "registered": new_line, "cases": len(blobs)}


def provenance_refusal(claim: dict | None, *, registered: bool = False,
                       unsourced_ok: bool = False) -> str | None:
    """Why a calibration set (or the public demo) refuses this claim, or None. D4-PROV:
    provenance covers every reporter-written element (each statement, spec, setting and
    expected output; verdict.provenance_coverage). A claim whose elements are not ALL
    verified by the harness against a source it read itself (level "absent" or "partial")
    is admissible for internal checks only: it never enters a calibration set or the public
    demo (contract 2). A registration does not vouch for provenance: registered=True no
    longer bypasses the check (kept for the callers' signature; the registration still
    guards which files run, see load()). unsourced_ok=True is only for sets that measure
    something other than provenance (k3forge/k3steer under --calib-unsourced-ok, D4-K3);
    the caller must record the flag in every verdict and in the report header."""
    if not claim:
        return None
    sys.path.insert(0, os.path.dirname(HERE))
    from pg_claim_gate import verdict
    cov = verdict.provenance_coverage(claim)
    if cov["level"] == "full" or unsourced_ok:
        return None
    if cov["level"] == "absent":
        return ("provenance absent: refused by calibration sets and the public demo "
                "(internal use only)")
    first = (cov["unsourced_elements"] or [{"element": "?", "why": cov["why"]}])[0]
    return (f"provenance partial ({cov['unsourced']} of {cov['elements']} elements "
            f"unsourced; first {first['element']}: {first['why']}): refused by calibration "
            "sets and the public demo (internal use only)")


# round-4 F3: one flag for every calibration runner (k1_run, k3_run, kset_run). A runner
# refuses every claim provenance_refusal refuses (absent AND partial) unless given this flag;
# with it, the runner passes it to every check/rerun so it lands in options of EVERY
# verdict.json, and the report header says so (unsourced_flag_header).
UNSOURCED_FLAG = "--calib-unsourced-ok"


def refuse_unsourced(claims: list, unsourced_ok: bool, what: str) -> list[str]:
    """Raise SystemExit when any (path, claim) a calibration runner is about to use has a
    provenance a calibration set refuses and unsourced_ok is not set. Returns the refusals
    the flag waived ([] without the flag or when every claim is full)."""
    why = [(p, provenance_refusal(c, registered=True)) for p, c in claims]
    why = [(p, w) for p, w in why if w]
    if why and not unsourced_ok:
        p, w = why[0]
        raise SystemExit(f"{p}: {w}; {len(why)} of {len(claims)} {what} refused "
                         f"(run with {UNSOURCED_FLAG} only for a set that does not measure "
                         "provenance; the flag is then recorded in every verdict.json and "
                         "in the report header)")
    return [w for _p, w in why]


def verdict_flag_counts(paths) -> dict:
    """{"with": n, "without": n, "field_missing": n, "verdicts": n}: how many verdict.json
    files record options.calib_unsourced_ok true / false / not at all (written before the
    field existed). Unreadable files count as field_missing."""
    out = {"with": 0, "without": 0, "field_missing": 0, "verdicts": 0}
    for p in paths:
        out["verdicts"] += 1
        try:
            with open(p) as f:
                o = json.load(f).get("options") or {}
        except (OSError, ValueError, AttributeError):
            o = {}
        if "calib_unsourced_ok" not in o:
            out["field_missing"] += 1
        elif o["calib_unsourced_ok"] is True:
            out["with"] += 1
        else:
            out["without"] += 1
    return out


def unsourced_flag_header(given, counts: dict | None) -> str:
    """The report header sentence on --calib-unsourced-ok (round-4 F3): whether the run was
    given the flag (None: the results do not say) and what its verdict.json files record."""
    g = {True: "yes", False: "no"}.get(given, "NOT IN results.json")
    s = f"{UNSOURCED_FLAG} given: {g}"
    if not counts or not counts.get("verdicts"):
        return s + "; verdict.json files: none read."
    s += (f"; recorded as true in {counts['with']} of {counts['verdicts']} verdict.json files, "
          f"false in {counts['without']}")
    if counts["field_missing"]:
        s += (f", absent in {counts['field_missing']} (written before verdict.json carried "
              "the field)")
    return s + "."


DIAGNOSES = "diagnoses.json"
DIAGNOSES_LOG = "diagnoses.log"


def load_diagnoses(name: str, base: str = HERE) -> tuple[dict | None, str]:
    """A set's registered post-hoc diagnoses (round 11, D11-KERR): (doc, "") when
    <set>/diagnoses.json is the last row of <set>/diagnoses.log and names the set's registered
    selection; (None, "") when the set has none; (None, why) otherwise, and then nothing of it
    may be printed (P4). The diagnoses never change the selection, its rows or its figures:
    they are printed next to them. A separate log, because registrations.log's last row IS the
    selection (last_registration / load)."""
    sdir = set_dir(name, base)
    p = os.path.join(sdir, DIAGNOSES)
    if not os.path.exists(p):
        return None, ""
    digest = sha256_file(p)
    last = last_registration(os.path.join(sdir, DIAGNOSES_LOG))
    if not last or last["sha256"] != digest:
        return None, f"{name}/{DIAGNOSES} sha256 {digest[:12]} is not its last registration"
    sel = last_registration(os.path.join(sdir, "registrations.log"))
    try:
        with open(p, encoding="utf-8") as f:
            doc = json.load(f)
    except ValueError as e:
        return None, f"{name}/{DIAGNOSES} unreadable ({type(e).__name__})"
    want = sel["sha256"] if sel else None
    if not want or doc.get("selection_sha256") != want or last["psqlguard_sha256"] != want:
        return None, f"{name}/{DIAGNOSES} is not for the registered selection"
    doc["sha256"], doc["registered_utc"] = digest, last["utc"]
    return doc, ""


def load(name: str, base: str = HERE) -> tuple[dict, list[dict]]:
    """(selection, rows) of a registered set; each row gets "path" and "claim". Raises
    RegistrationError on any mismatch: nothing may run on an unregistered selection."""
    sdir, cdir = set_dir(name, base), cases_dir(name, base)
    sp = os.path.join(sdir, "selection.json")
    digest = sha256_file(sp)
    last = last_registration(os.path.join(sdir, "registrations.log"))
    if not last or last["sha256"] != digest:
        raise RegistrationError(f"{sp}: sha256 {digest} is not the last registration: abort")
    with open(sp) as f:
        sel = json.load(f)
    rows = []
    files = set()
    for row in sel["cases"]:
        if not row.get("file"):
            rows.append(dict(row, path=None, claim=None))
            continue
        p = os.path.join(cdir, row["file"])
        if sha256_file(p) != row["sha256"]:
            raise RegistrationError(f"{p}: sha256 differs from the registered selection: abort")
        with open(p) as f:
            rows.append(dict(row, path=p, claim=json.load(f)))
        files.add(row["file"])
    have = {fn for fn in os.listdir(cdir) if fn.endswith(".json")} if os.path.isdir(cdir) \
        else set()
    if have != files:
        raise RegistrationError(f"{cdir}: case files differ from the selection "
                                f"{sorted(have ^ files)[:5]}: abort")
    return sel, rows
