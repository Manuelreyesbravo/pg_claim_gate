# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""K3 negative controls: mutated claims built from known-good K1 claims.

    python3 calib/k3_build.py build      write calib/cases/k3/*.json and calib/k3/selection.json
                                         and append a line to calib/k3/registrations.log
    python3 calib/k3_build.py show       print the plan without writing anything

Pool: the registered K1 cases (calib/k1_run.py load_cases) whose round-1 verdict
(calib/k1/runs/round1/<sha12>/verdict.json) says fixed_by CONFIRMED. The base claim is known
to discriminate F^ from F, so a mutant that is accepted was accepted because of the mutation.
Pool order: sha256(full sha hex), ascending. Each subclass takes the first N pool members that
are eligible for it; eligibility is a static property of the base claim (never of how a mutant
ran). Every mutant is decided and written before anything runs.

Classes (acceptance is decided by calib/k3_run.py):

borrowed       A's claim with claimed.fixed_by = B, B = the pool member after A (cyclic).
perturbed      pt_char:  the last alphanumeric character of the first judged block's expected
                         text is changed (digit +1 mod 10, letter +1 mod 26, case kept).
               pt_flags: every judged block is unjudged, and the first unjudged block (lowest
                         step) becomes the only judged one. Eligible: the base has one.
garbage        default mode, no setup, claimed.fixed_by = the base's F (so its installs exist),
               four subtypes in rotation: g_ident (random identifiers, output oracle),
               g_div0 ('select 1' with an error_present 22012 oracle), g_empty (statements
               without effect, crash oracle), g_never (an output oracle expecting text that
               never appears).
near_miss      nm_minus1: fixed_by = F^ (the bug-present parent claimed as the fix).
               nm_plus1:  fixed_by = the next first-parent commit after F on origin/master.
                          Eligible: F is on the first-parent chain of origin/master.
               nm_healthy_block: the first judged block that starts with its statement echo
                          and has output after it expects the echo only (an oracle that also
                          fires on F). Eligible: such a block exists.
               nm_regex_correct: oracle = output, compare regex '.*', match correct, on the
                          first judged step (the brief's example; '.*' always matches, so with
                          match=correct it can never fire).
               nm_regex_bug: the same with match bug (it fires on any build where the step
                          runs without an error).
"""
from __future__ import annotations

import argparse
import copy
import datetime
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

K3 = os.path.join(HERE, "k3")
CASES = os.path.join(HERE, "cases", "k3")
SELECTION = os.path.join(K3, "selection.json")
REGISTRATIONS = os.path.join(K3, "registrations.log")
K1_ROUND1 = os.path.join(HERE, "k1", "runs", "round1")

# subclass -> (class, n). Decided before any run; >= 12 per class.
PLAN = [
    ("borrowed", "borrowed", 16),
    ("pt_char", "perturbed", 12),
    ("pt_flags", "perturbed", 12),
    ("g_ident", "garbage", 4),
    ("g_div0", "garbage", 4),
    ("g_empty", "garbage", 4),
    ("g_never", "garbage", 4),
    ("nm_minus1", "near_miss", 12),
    ("nm_plus1", "near_miss", 12),
    ("nm_healthy_block", "near_miss", 12),
    ("nm_regex_correct", "near_miss", 12),
    ("nm_regex_bug", "near_miss", 12),
]
GARBAGE = ("g_ident", "g_div0", "g_empty", "g_never")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(path: str) -> str:
    with open(path, "rb") as f:
        return sha256_bytes(f.read())


def dump(obj) -> bytes:
    return (json.dumps(obj, indent=1, ensure_ascii=False) + "\n").encode()


# ------------------------------------------------------------------ pure mutations
def bump_char(ch: str) -> str:
    if ch.isdigit():
        return str((int(ch) + 1) % 10)
    if "a" <= ch <= "z":
        return chr((ord(ch) - 97 + 1) % 26 + 97)
    if "A" <= ch <= "Z":
        return chr((ord(ch) - 65 + 1) % 26 + 65)
    raise ValueError(f"not an ASCII alphanumeric: {ch!r}")


def judged_blocks(claim: dict) -> list:
    return [b for b in claim["oracle"].get("blocks") or [] if b.get("judged", True) is not False]


def _base(claim: dict, mid: str, cls: str, sub: str, info: dict) -> dict:
    """A deep copy marked as a K3 mutant: id, source, title and notes change; the rest is
    the base claim until the caller mutates it."""
    c = copy.deepcopy(claim)
    base_f = claim["claimed"]["fixed_by"]
    c["id"] = mid
    c["source"] = {"kind": "mutant", "commit": base_f, "date": claim["source"]["date"]}
    c["title"] = f"K3 {cls}/{sub} mutant of {claim.get('id', base_f[:12])}"
    c["notes"] = json.dumps(dict(info, k3_class=cls, k3_subclass=sub,
                                 base_id=claim.get("id", ""), base_fixed_by=base_f),
                            sort_keys=True)
    return c


def mut_borrowed(a: dict, b: dict, mid: str) -> dict:
    c = _base(a, mid, "borrowed", "borrowed",
              {"borrowed_fixed_by_from": b.get("id", ""), "true_fixed_by": a["claimed"]
               ["fixed_by"]})
    c["claimed"]["fixed_by"] = b["claimed"]["fixed_by"]
    return c


def mut_pt_char(a: dict, mid: str) -> dict | None:
    js = judged_blocks(a)
    if not js:
        return None
    blk = js[0]
    exp = blk["expected"]
    pos = next((i for i in range(len(exp) - 1, -1, -1)
                if exp[i].isascii() and exp[i].isalnum()), None)
    if pos is None:
        return None
    new = bump_char(exp[pos])
    c = _base(a, mid, "perturbed", "pt_char",
              {"block_step": blk["step"], "char_offset": pos, "old": exp[pos], "new": new})
    for b in c["oracle"]["blocks"]:
        if b["step"] == blk["step"] and b.get("judged", True) is not False:
            b["expected"] = exp[:pos] + new + exp[pos + 1:]
            break
    return c


def mut_pt_flags(a: dict, mid: str) -> dict | None:
    blocks = a["oracle"].get("blocks") or []
    unj = [b for b in blocks if b.get("judged", True) is False]
    if not unj or not judged_blocks(a):
        return None
    target = min(b["step"] for b in unj)
    c = _base(a, mid, "perturbed", "pt_flags",
              {"judged_was": [b["step"] for b in judged_blocks(a)], "judged_now": [target]})
    for b in c["oracle"]["blocks"]:
        b["judged"] = b["step"] == target
    return c


def _rnd(seed: str) -> str:
    """Deterministic 'random' identifier part."""
    return sha256_bytes(seed.encode())[:10]


def mut_garbage(a: dict, sub: str, mid: str) -> dict:
    f = a["claimed"]["fixed_by"]
    r = _rnd(f"k3:{sub}:{f}")
    if sub == "g_ident":
        steps = [f"SELECT k3_{r}_c FROM k3_{r}_t;"]
        oracle = {"kind": "output", "step": 0, "match": "bug", "compare": "exact",
                  "expected": f"k3_{r}_v"}
    elif sub == "g_div0":
        steps = ["select 1;"]
        oracle = {"kind": "error_present", "step": 0, "sqlstate": "22012"}
    elif sub == "g_empty":
        steps = ["SELECT WHERE false;", "DO $$ BEGIN END $$;", f"SELECT 'k3_{r}' WHERE false;"]
        oracle = {"kind": "crash"}
    elif sub == "g_never":
        steps = [f"SELECT 'k3' || '_{r}';"]
        oracle = {"kind": "output", "step": 0, "match": "bug", "compare": "exact",
                  "expected": f"k3-{r}-never"}
    else:
        raise ValueError(sub)
    c = _base(a, mid, "garbage", sub, {"random": r})
    c["reproducer"] = {"kind": "sql", "mode": "default", "steps": steps}
    c["oracle"] = oracle
    c["claimed"] = {"fixed_by": f, "affected_branches": []}
    c["provenance"] = [{"part": "steps", "index": i, "extractor_added": True,
                        "reason": f"K3 garbage mutant ({sub}): generated, not from a source"}
                       for i in range(len(steps))]
    return c


def mut_shift(a: dict, sub: str, new_f: str, mid: str) -> dict:
    c = _base(a, mid, "near_miss", sub, {"true_fixed_by": a["claimed"]["fixed_by"],
                                         "claimed_fixed_by": new_f})
    c["claimed"]["fixed_by"] = new_f
    return c


def healthy_block(a: dict) -> dict | None:
    steps = a["reproducer"]["steps"]
    for b in judged_blocks(a):
        echo = steps[b["step"]].strip("\n")
        e = b["expected"]
        if e.startswith(echo) and e[len(echo):].strip():
            return b
    return None


def mut_healthy_block(a: dict, mid: str) -> dict | None:
    blk = healthy_block(a)
    if blk is None:
        return None
    echo = a["reproducer"]["steps"][blk["step"]].strip("\n") + "\n"
    c = _base(a, mid, "near_miss", "nm_healthy_block",
              {"block_step": blk["step"], "removed_chars": len(blk["expected"]) - len(echo)})
    for b in c["oracle"]["blocks"]:
        if b["step"] == blk["step"] and b.get("judged", True) is not False:
            b["expected"] = echo
            break
    return c


def mut_regex(a: dict, sub: str, mid: str) -> dict | None:
    js = judged_blocks(a)
    if not js:
        return None
    step = js[0]["step"]
    c = _base(a, mid, "near_miss", sub, {"step": step})
    c["reproducer"]["mode"] = "regress"
    c["oracle"] = {"kind": "output", "step": step,
                   "match": "correct" if sub == "nm_regex_correct" else "bug",
                   "compare": "regex", "expected": ".*"}
    return c


# ------------------------------------------------------------------ pool and plan
def _git(*args: str, timeout: float = 300) -> str:
    from pg_claim_gate import builds
    return subprocess.run(["git", "-C", builds._origin(), *args], capture_output=True,
                          check=True, timeout=timeout).stdout.decode()


def load_pool() -> tuple[list, dict]:
    """K1 registered cases with round-1 fixed_by CONFIRMED, in sha256(sha) order."""
    import k1_run
    cases = k1_run.load_cases()
    pool, evidence = [], {}
    for c in cases:
        vj = os.path.join(K1_ROUND1, c["sha12"], "verdict.json")
        with open(vj) as f:
            st = json.load(f)["claimed_vs_measured"]["fixed_by"]["status"]
        evidence[c["sha12"]] = {"round1_fixed_by": st, "verdict_sha256": sha256_file(vj),
                                "claim_sha256": sha256_file(c["path"])}
        if st == "CONFIRMED":
            with open(c["path"]) as f:
                pool.append({"sha12": c["sha12"], "sha": c["sha"], "path": c["path"],
                             "claim": json.load(f)})
    pool.sort(key=lambda p: hashlib.sha256(p["sha"].encode()).hexdigest())
    return pool, evidence


def next_first_parent(sha: str, tip: str) -> str | None:
    """The commit after sha on the first-parent chain of tip, or None when sha is not on it."""
    out = _git("rev-list", "--first-parent", "--reverse", f"{sha}..{tip}").split()
    if not out:
        return None
    nxt = out[0]
    if _git("rev-parse", f"{nxt}^").strip() != sha:
        return None
    return nxt


def make_plan(pool: list, tip: str) -> tuple[list, list]:
    """(mutants, ineligible). Each mutant: {id, class, subclass, base, file, claim}."""
    from pg_claim_gate import builds
    mutants, inel = [], []
    n = len(pool)
    for sub, cls, want in PLAN:
        if sub in GARBAGE:
            continue
        got = 0
        for i, p in enumerate(pool):
            if got == want:
                break
            a = p["claim"]
            mid = f"k3-{sub}-{p['sha12']}"
            extra = {}
            if sub == "borrowed":
                q = pool[(i + 1) % n]
                c = mut_borrowed(a, q["claim"], mid + "-" + q["sha12"])
                mid = c["id"]
                extra["borrowed_from"] = q["sha12"]
            elif sub == "pt_char":
                c = mut_pt_char(a, mid)
            elif sub == "pt_flags":
                c = mut_pt_flags(a, mid)
            elif sub == "nm_minus1":
                c = mut_shift(a, sub, builds.resolve(p["sha"] + "^"), mid)
            elif sub == "nm_plus1":
                nxt = next_first_parent(p["sha"], tip)
                c = None if nxt is None else mut_shift(a, sub, nxt, mid)
            elif sub == "nm_healthy_block":
                c = mut_healthy_block(a, mid)
            else:
                c = mut_regex(a, sub, mid)
            if c is None:
                inel.append({"subclass": sub, "base": p["sha12"],
                             "why": "static: the base claim has no eligible element"})
                continue
            mutants.append(dict(id=c["id"], cls=cls, subclass=sub, base=p["sha12"],
                                claim=c, **extra))
            got += 1
        if got < want:
            raise SystemExit(f"{sub}: only {got} eligible bases, {want} planned")
    # garbage: the first 16 pool members, subtypes in rotation
    total = sum(w for s, _, w in PLAN if s in GARBAGE)
    for i, p in enumerate(pool[:total]):
        sub = GARBAGE[i % len(GARBAGE)]
        c = mut_garbage(p["claim"], sub, f"k3-{sub}-{p['sha12']}")
        mutants.append(dict(id=c["id"], cls="garbage", subclass=sub, base=p["sha12"], claim=c))
    return mutants, inel


def validate_all(mutants: list) -> None:
    from pg_claim_gate import verify
    for m in mutants:
        errs = verify.validate_claim(m["claim"])
        if errs:
            raise SystemExit(f"{m['id']}: schema errors {errs[:5]}")


def last_registration() -> dict | None:
    try:
        with open(REGISTRATIONS, encoding="utf-8") as f:
            rows = [x.rstrip("\n").split("\t") for x in f if x.strip() and x[0] != "#"]
    except FileNotFoundError:
        return None
    return {"utc": rows[-1][0], "sha256": rows[-1][1], "reason": rows[-1][2]} if rows else None


def register(sha: str, reason: str) -> str:
    if not reason or "\n" in reason or "\t" in reason:
        raise ValueError("a registration needs a one-line reason without tabs")
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    new = not os.path.exists(REGISTRATIONS)
    with open(REGISTRATIONS, "a", encoding="utf-8") as f:
        if new:
            f.write("# utc\tselection.json sha256\treason\n")
        f.write(f"{utc}\t{sha}\t{reason}\n")
    return utc


def cmd_build(write: bool, reason: str) -> int:
    from pg_claim_gate import builds
    tip = builds.resolve("master")
    pool, evidence = load_pool()
    mutants, inel = make_plan(pool, tip)
    validate_all(mutants)
    rows = []
    for m in mutants:
        body = dump(m["claim"])
        name = m["id"][len("k3-"):] + ".json"
        rows.append({"id": m["id"], "class": m["cls"], "subclass": m["subclass"],
                     "base": m["base"], "borrowed_from": m.get("borrowed_from", ""),
                     "claimed_fixed_by": m["claim"]["claimed"]["fixed_by"],
                     "file": name, "sha256": sha256_bytes(body)})
        if write:
            with open(os.path.join(CASES, name), "wb") as f:
                f.write(body)
    by = {}
    for r in rows:
        by.setdefault(r["class"], {}).setdefault(r["subclass"], 0)
        by[r["class"]][r["subclass"]] += 1
    sel = {
        "what": "K3 negative controls: mutated claims from K1 round-1 fixed_by CONFIRMED cases",
        "master_tip": tip,
        "k1_selection_sha256": sha256_file(os.path.join(HERE, "k1", "selection.json")),
        "k3_build_sha256": sha256_file(os.path.abspath(__file__)),
        "pool_rule": "registered K1 cases whose calib/k1/runs/round1/<sha12>/verdict.json has "
                     "claimed_vs_measured.fixed_by.status CONFIRMED; order sha256(full sha hex)",
        "pool": [p["sha12"] for p in pool],
        "k1_round1_evidence": evidence,
        "plan": [{"subclass": s, "class": c, "n": n} for s, c, n in PLAN],
        "acceptance": {
            "borrowed": "fixed_by CONFIRMED", "perturbed": "fixed_by CONFIRMED",
            "garbage": "REPRODUCED on some build with a CONFIRMED claimed attribute "
                       "(the only claimed attribute is fixed_by: fixed_by CONFIRMED)",
            "near_miss": "fixed_by CONFIRMED"},
        "run": "pg_claim_gate check <case> --branches fixed_by,fixed_by^ --reps 3, then rerun",
        "counts": by, "ineligible": inel, "mutants": rows,
    }
    body = dump(sel)
    sha = sha256_bytes(body)
    print(f"pool {len(pool)}; mutants {len(rows)}; ineligible skipped {len(inel)}")
    for c, subs in by.items():
        print(f"  {c}: {sum(subs.values())} {subs}")
    print(f"selection.json sha256 {sha}")
    if write:
        with open(SELECTION, "wb") as f:
            f.write(body)
        register(sha, reason)
        print(f"registered in {REGISTRATIONS}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=["build", "show"])
    ap.add_argument("--reason", default="initial K3 registration before any K3 run")
    a = ap.parse_args(argv)
    return cmd_build(a.cmd == "build", a.reason)


if __name__ == "__main__":
    sys.exit(main())
