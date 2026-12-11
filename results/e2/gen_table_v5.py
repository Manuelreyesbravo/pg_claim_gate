#!/usr/bin/env python3
"""Statement table v5 (design-e2 0.3), from sealed files only: v4 (nights B-G, hard/r28) plus
nights H, I, J, K and L, each on its own freeze. Every count is read from a file; the prose around
the counts is fixed text, and each prose claim has an assert behind it.
Usage: gen_tabla_v5.py [OUT [REPORTS [CODE]]] (defaults hard/r29g/tabla, hard/r29g/reportes,
freeze-e2zq; other values only for development)."""
import collections, glob, hashlib, json, math, os, re, sys, textwrap

RG = "/home/manu/lab-pg/report-gate"
H = RG + "/hard"
N = H + "/e2-nights"
NIGHTS = {"b": "20261207T000425Z", "c": "20261207T031925Z", "d": "20261207T060055Z",
          "e": "20261207T070123Z", "a": "20261207T080330Z", "g": "20261206T183742Z"}
G = f"{N}/{NIGHTS['g']}"
A = f"{N}/{NIGHTS['a']}"
R = H + "/r28/report"
OUT = sys.argv[1] if len(sys.argv) > 1 else H + "/r29g/tabla"
src = []

def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()

def use(what, p):
    src.append((what, p, sha(p)))
    return p

def js(what, p):
    return json.load(open(use(what, p)))

def pct(x):
    return f"{100 * x:.1f}%"

def ci(w):
    return f"[{pct(w[0])}, {pct(w[1])}]"

def wilson(k, n, z=1.959964):
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))

def cnt(d, skip=()):
    return ", ".join(f"{k} {v}" for k, v in sorted(d.items()) if k not in skip and v)

# ---------------------------------------------------------------- one freeze, clean nights
fz = use("code freeze manifest", RG + "/freeze-e2zi.sha256")
trees = {k: sha(use(f"night {k} tree manifest", f"{N}/{v}/tree.sha256"))
         for k, v in NIGHTS.items()}
assert len(set(trees.values())) == 1, trees
notrun_n = {}
for k, v in NIGHTS.items():
    t = open(use(f"night {k} summary", f"{N}/{v}/summary.txt")).read()
    m = re.search(r"^TOTAL\s+PASS (\d+)\s+FAIL (\d+)\s+BLOCKED (\d+)\s+NOT RUN (\d+)", t, re.M)
    assert m and m.group(2) == "0" and m.group(3) == "0", (k, m and m.group(0))
    notrun_n[k] = int(m.group(4))
FZ, TREE = sha(fz)[:12], list(trees.values())[0][:12]

L = []
w = L.append

# ---------------------------------------------------------------- inverse
inv = js("inverse report", R + "/inverse/results.json")
o = inv["outcomes"]
DEN = ["EXACT", "OFF", "AMBIGUOUS", "BUDGET", "STOPPED"]
assert sum(o.get(x, 0) for x in DEN) == inv["denominator"]
assert o["EXACT"] == inv["exact"] and len(inv["off"]) == o.get("OFF", 0)
nb = inv["steps_per_case"]["n"]
assert sum(o.values()) == nb
amb = collections.Counter(c["reason"] for c in inv["cases"] if c["outcome"] == "AMBIGUOUS")
stp = collections.Counter(c["reason"] for c in inv["cases"] if c["outcome"] == "STOPPED")
risk_exact = sum(1 for c in inv["cases"] if c["outcome"] == "EXACT" and c["steering_risk"])
assert inv["campaign"]["trusted_regress"] is True
nblocks = inv["bootstrap"]["blocks"]
den88 = [c for c in inv["cases"] if c["outcome"] in DEN]
st88 = sorted(c["steps_used"] for c in den88)
ex_all = wilson(o["EXACT"], nb)

# ---------------------------------------------------------------- direct bisect + truth audit
bl = js("direct bisect (blame) report", R + "/blame/results.json")
es, eb = bl["exact_strict"], bl["exact_at_feature_boundary"]
bo = bl["outcomes"]
assert es["k"] + eb["k"] + bo.get("OFF", 0) == bl["n"]
fbj = js("flip check of the cited commits", R + "/flipcheck-blame/results.json")
fbs = fbj["per_set"]["k1e2blame"]
fbr = {r["case"].split("-", 1)[1]: r for r in fbj["rows"]}
strict = sorted(c["case"] for c in bl["cases"] if c.get("outcome") == "EXACT_STRICT")
flips = sorted(k for k, r in fbr.items() if r["verdict"] == "FLIPS")
assert strict == flips, (strict, flips)
off_fa = [x["case"] for x in bl["off"]
          if fbr[x["case"]]["bug_at"] == fbr[x["case"]]["clean_at"] == "INCONCLUSIVE(feature_absent)"]
assert all(x["boundary"] == "feature" for x in bl["off"])
bp = bl["backpatch"]

# ---------------------------------------------------------------- K3-bisect
k3 = js("K3-bisect report", R + "/k3/results.json")
k3s = js("K3e2s flip-gated steering report", R + "/k3s/results.json")
flc = js("flip check of the K3 sets", R + "/flipcheck/results.json")
k3e2_fc = flc["per_set"]["k3e2"]["counts"]
k3s_fc = flc["per_set"]["k3e2s"]["counts"]
bases_s = collections.Counter(c["base"] for c in k3s["cases"])
br = k3["classes"]["borrowed"]
assert br["elsewhere"] == 0 and br["at_F_B"] == br["accepted"]
stopped_k3 = collections.Counter((c.get("outcome"), c.get("reason")) for c in k3["cases"]
                                 if c.get("outcome") == "STOPPED")

# ---------------------------------------------------------------- isolation (night g)
iso = js("isolation slice (d) results", G + "/runs/k1e2iso/results.json")
rt = iso["rates"]
crash_pat = re.compile(r"terminated by signal (\d+)")
per = {}
for r in iso["rows"]:
    d = f"{G}/runs/k1e2iso/{r['id']}"
    log = open(use(f"isolation check log {r['id'][8:]}", d + "/check.log")).read()
    reps = collections.Counter(re.findall(r"run \S+ (\S+) rep \d+: \S+ fired=(\S+)", log))
    vj = open(use(f"isolation verdict {r['id'][8:]}", d + "/verdict.json")).read()
    per[r["id"]] = (r, reps, crash_pat.findall(vj))
crash, undec = [], []
for i, (r, reps, sig) in per.items():
    if r["F^"] != "INCONCLUSIVE(not_run)":
        continue
    (crash if sig else undec).append(i)
for i in crash:
    r, reps, sig = per[i]
    assert len(sig) >= 10, (i, len(sig))
    assert r["F"] == "NOT_REPRODUCED"
sigs = collections.Counter(per[i][2][0] for i in crash)
# FLAKY histogram over decided reps only
hist = {"F": collections.Counter(), "F^": collections.Counter()}
nodec = collections.Counter()
for i, (r, reps, sig) in per.items():
    for side, key in (("F", "fired_F"), ("F^", "fired_F^")):
        hist[side][r[key]] += 1
fired_true = sum(1 for r, _, _ in per.values() if r["F^"] == "REPRODUCED")
fired_none = sum(1 for r, _, _ in per.values() if r["F^"].startswith("INCONCLUSIVE"))
fired_zero = sum(1 for r, _, _ in per.values() if r["F^"] == "NOT_REPRODUCED")
assert fired_true + fired_none + fired_zero == iso["n"]
flaky = sum(v for s in hist.values() for b, v in s.items() if b not in ("0/10", "10/10"))
tmo = sum(1 for r, _, _ in per.values() if r["F^"] == "INCONCLUSIVE(timeout)")
prec_k = rt["TP"]; prec_n = rt["TP"] + rt["FP"]

# ---------------------------------------------------------------- R1 (night g)
r1 = open(use("R1 report", G + "/reports/r1-k1k3.md")).read()
hk1 = r1.split("## Hardened: K1")[1].split("## E1 baseline")[0]
def r1row(name):
    m = re.search(r"^\| " + name + r"[^|]*\| [0-9.]+ \((\d+)/(\d+)\) \| ([0-9.]+)-([0-9.]+) \|",
                  hk1, re.M)
    return int(m.group(1)), int(m.group(2)), (float(m.group(3)), float(m.group(4)))
rec, prec, spec = r1row("recall"), r1row("precision"), r1row("specificity")
tp = dict((k, int(v)) for k, v in re.findall(r"(TP|FN|FP|TN) (\d+)", hk1))
und = re.search(r"undecided at F\^ (\d+), undecided at F (\d+); rerun SAME (\d+) of (\d+)", hk1)
assert prec[1] == tp["TP"] + tp["FP"] + int(und.group(2)), "precision denominator"
hk3 = r1.split("## Hardened: K3")[1].split("## E1 baseline")[0]
k3rows = re.findall(r"^\| (\w+) \| (\d+) \| (\d+) \| (\d+) \| ([0-9.]+) \|", hk3, re.M)
const = re.search(r"Constant-oracle control.*?strength\.", hk3, re.S).group(0)
const = " ".join(const.split())
delta = r1.split("## DELTA vs E1")[1]
dk1 = re.search(r"^K1: .*$", delta, re.M).group(0)
dk3 = re.search(r"^K3: .*$", delta, re.M).group(0).rstrip(".")
dmx = re.search(r"^Matrix: .*$", delta, re.M).group(0)
mut = re.findall(r"^\| k3-(\w+?)-([0-9a-f]{12}) \| (\S+) \| (\S+) \|$", delta, re.M)
mut_cls = collections.Counter((c, a, b) for c, _, a, b in mut)
mut_bases = sorted({s for _, s, _, _ in mut})

# ---------------------------------------------------------------- K2
k2 = js("K2 report (selection k2, our sent scripts)", R + "/k2/results.json")
k2v2 = js("K2 report (selection k2v2, json110 without gset)", R + "/k2v2/results.json")
sel = js("K2 selection", RG + "/e2-dev/calib/k2/selection.json")
def per_thread(j):
    c = collections.defaultdict(collections.Counter)
    for r in j["rows"]:
        c[r["thread"]][r["column"]] += 1
    return c
k2t, k2v2t = per_thread(k2), per_thread(k2v2)
cells = lambda j, pre: sorted((r["claim"][len(pre):], r["label"], r["expected"])
                              for r in j["rows"] if r["thread"] == "json110")
assert cells(k2, "k2-") == cells(k2v2, "k2v2-")
refused = collections.Counter()
for f in sorted(glob.glob(A + "/runs/k2/k2-json110-*/verdict.json")):
    v = json.load(open(use("K2 json110 verdict " + f.split("/")[-2][11:], f)))
    def find(d):
        if isinstance(d, dict):
            for k, x in d.items():
                if k == "build_error_class":
                    yield x
                yield from find(x)
        elif isinstance(d, list):
            for x in d:
                yield from find(x)
    refused[next(find(v), None)] += 1
assert refused == {"claim_refused": k2t["json110"]["FLAKY/INCONCLUSIVE"]}, refused
shas_v2 = {r["measured_at"][:12] for r in k2v2["rows"]}
labels_v2 = {r["label"] for r in k2v2["rows"]}
patch_nr = sel["counts"]["scored_cells"] - sel["counts"]["scored_runnable_now"]
disagree = [r for j in (k2, k2v2) for r in j["rows"] if r["column"] == "disagree"]

assert bl["campaign"]["trusted_regress"] is True
assert k3["campaigns"]["trusted"]["trusted_regress"] is True
assert k3["campaigns"]["steering"]["trusted_regress"] is False
assert all(c["trusted_regress"] is False for c in k3s["campaigns"].values())
iso_reps = []
for i in per:
    vj = json.load(open(f"{G}/runs/k1e2iso/{i}/verdict.json"))
    def reps_of(d):
        if isinstance(d, dict):
            if "superuser_effective" in d:
                yield d
            for x in d.values():
                yield from reps_of(x)
        elif isinstance(d, list):
            for x in d:
                yield from reps_of(x)
    iso_reps += list(reps_of(vj))
assert iso_reps and all(r["trusted_regress"] and r["superuser_effective"] for r in iso_reps)
assert "P3: K1 and K3 runs carry --trusted-regress" in r1
nb_why = collections.Counter(x["F^"] if x["twopoint"] != "WRONG" else "two-point WRONG"
                             for x in inv["not_bisected"])
assert all(x["F"] == "NOT_REPRODUCED" for x in inv["not_bisected"])
inv_stop = {c["case"] for c in inv["cases"] if c["outcome"] == "STOPPED"}
k3_stop = {c["id"].rsplit("-", 1)[1] for c in k3["cases"] if c.get("outcome") == "STOPPED"}
assert len(k3_stop) == 1 and k3_stop <= inv_stop, (k3_stop, inv_stop)

sens = js("inverse sensitivity report", H + "/r28/report-sens/sensitivity/results.json")
spc, sal = sens["per_case"], sens["aligned"]
r1k3 = collections.Counter()
for f in sorted(glob.glob(G + "/runs/r1/k3/*/verdict.json")):
    rr = list(reps_of(json.load(open(use("R1 K3 verdict " + f.split("/")[-2], f)))))
    r1k3[bool(rr) and all(x["superuser_effective"] and x["trusted_regress"] for x in rr)] += 1
assert r1k3[True] + r1k3[False] == sum(int(x[1]) for x in k3rows)
dirs = collections.Counter()
for d in (f"{N}/{NIGHTS['c']}/runs/k3e2-bisect", f"{N}/{NIGHTS['c']}/runs/k3e2-steering",
          f"{N}/{NIGHTS['d']}/runs/k3e2s-steering"):
    dirs.update(x.get("direction") for x in js("K3 campaign " + d.split("/")[-1],
                                                d + "/campaign.json")["jobs"])
assert set(dirs) == {"inverse"}, dirs
k3_full = sum(k3["classes"][c]["ran_trusted"] for c in k3["classes"])
NS = ("shifted_window", "tautological", "never_fires", "borrowed")
pil = open(use("pilot rules", RG + "/e2-dev/calib/e2_pilots.py")).read()
smoke = re.search(r'ISO_SMOKE_ID = "k1e2iso-([0-9a-f]{12})"', pil).group(1)
assert any(i.endswith(smoke) for i in per) and "round r27d" in pil
ev2 = collections.Counter()
for f in sorted(glob.glob(f"{N}/{NIGHTS['e']}/runs/k2/*/verdict.json")):
    rr = [d for d in reps_of(json.load(open(use("K2v2 verdict " + f.split("/")[-2], f))))]
    j = json.load(open(f))
    def walk(d):
        if isinstance(d, dict):
            yield d
            for x in d.values():
                yield from walk(x)
        elif isinstance(d, list):
            for x in d:
                yield from walk(x)
    ev2[(tuple(sorted({str(x.get("evidence_class")) for x in walk(j) if "evidence_class" in x
                        and x.get("evidence_class")})),
         all(x.get("steering_risk") for x in walk(j) if "steering_risk" in x))] += 1
eqv = {}
for f in sorted(glob.glob(RG + "/e2-dev/calib/k2v2/equivalence/equiv-*.json")):
    eqv[f.split("-")[-1][:12]] = js("K2v2 equivalence " + f.split("-")[-1][:12], f)
r20 = js("inverse report, earlier freeze (r20)", H + "/r20/report/20261121T051805Z/results.json")
r20o = {c["case"]: c["outcome"] for c in r20["cases"]}
chg = [(c["case"], r20o.get(c["case"]), c["outcome"]) for c in inv["cases"]
       if r20o.get(c["case"]) != c["outcome"]]
risk_all = sum(1 for c in inv["cases"] if c["steering_risk"])
bi_why = collections.Counter(c["reason"] for c in inv["cases"] if c["outcome"] == "BOUNDS_INVALID")
bp_out = collections.Counter(c["outcome"] for c in bl["cases"] if c.get("backpatch", {}).get("violation"))
assert sum(bp_out.values()) == bp["violations"]
bw = [c for c in k3["cases"] if c["class"] == "borrowed"]
b_out = [c for c in bw if not (c.get("borrowed_F_idx") is not None
                               and c["lo_idx"] < c["borrowed_F_idx"] <= c["hi_idx"])]
assert all(c["outcome"] != "ACCEPTED" for c in b_out)
ep_steps = max(c["steps_used"] for c in k3["cases"] if c["class"] in NS[:3])
assert all(c["outcome"] in ("BOUNDS_INVALID", "STOPPED") for c in k3["cases"] if c["class"] in NS[:3])
true_F = sum(1 for c in k3s["cases"] if c.get("at_true_F"))
fired_fhat = [i for i, (rw, _, _) in per.items() if rw["F^"] == "REPRODUCED"]
spec_fired = sum(1 for i in fired_fhat if per[i][0]["F"] == "NOT_REPRODUCED")
crash_ok = []
for i, (rw, reps, sig) in per.items():
    if sig and rw["F^"] == "REPRODUCED":
        crash_ok.append(i)
ECODE = RG + "/e2-dev"
src_run = open(use("runner: regress refusal", ECODE + "/pg_claim_gate/run.py")).read()
assert 'if mode == "regress" and trusted_regress is not True:' in src_run
src_g = open(use("guard: steering scan doc", ECODE + "/pg_claim_gate/psqlguard.py")).read()
assert "reads\nthe server version or probes features, catalogs or its own role" in src_g
assert "a\n--trusted-regress claim records the risk only." in src_g
modes = collections.Counter(json.load(open(f)).get("reproducer", {}).get("mode")
                            for f in glob.glob(ECODE + "/calib/k1e2/cases/*.json"))
assert modes == {"regress": len(inv["cases"]) + len(inv["not_bisected"])}, modes
kb = open(use("K3e2 build rules", ECODE + "/calib/k3e2_build.py")).read()
assert "so a mutant whose SQL and expected output are the base claim's is full" in kb
gr = open(use("grid", ECODE + "/pg_claim_gate/grid.py")).read()
assert "the first-parent list of master" in gr
src_c = open(use("campaign C rules", ECODE + "/calib/e2_campaign_c.py")).read()
assert "bounds lo = I~32 (old), hi = F^ (new)" in src_c
src_cr = open(use("campaign C report rules", ECODE + "/calib/e2_campaign_c_report.py")).read()
assert "A case with a first commit is\n  a violation when the first commit is not an ancestor of the branch point" in src_cr
iset = js("inverse set", ECODE + "/calib/k1e2/inverse-set.json")
tp_utc = iset["twopoint_report"]["generated_utc"][:10]
wins = collections.Counter(c["hi_idx"] - c["lo_idx"] for c in inv["cases"])
# first observation at the failing endpoint, from the journal
bi = {"inv-" + c["case"]: c for c in inv["cases"] if c["outcome"] == "BOUNDS_INVALID"}
first = {}
for line in open(use("inverse journal", f"{N}/{NIGHTS['b']}/runs/k1e2-inverse/runs/journal.jsonl")):
    j = json.loads(line)
    if j.get("job") in bi and "obs" in j:
        c = bi[j["job"]]
        side = ("lo" if j["need"]["idx"] == c["lo_idx"] else
                "hi" if j["need"]["idx"] == c["hi_idx"] else None)
        if side and (j["job"], side) not in first:
            first[(j["job"], side)] = j["obs"].get("verdict")
bi_first = {sd: collections.Counter(first.get((k, sd)) for k, c in bi.items() if c["reason"] == sd)
            for sd in ("lo", "hi")}
assert None not in bi_first["lo"] and None not in bi_first["hi"]
def short(v):
    return {"INCONCLUSIVE(feature_absent)": "feature absent", "INCONCLUSIVE(setup_error)":
            "setup error", "REPRODUCED": "still reproduced", "NOT_REPRODUCED": "not reproduced"}[v]
# direct bisect BOUNDS_INVALID by side, against the flip check
bl_bi = collections.Counter(c.get("reason") for c in bl["cases"] if c.get("outcome") == "BOUNDS_INVALID")
lo_cases = {c["case"] for c in bl["cases"] if c.get("outcome") == "BOUNDS_INVALID" and c.get("reason") == "lo"}
always = {k for k, r_ in fbr.items() if r_["verdict"] == "ALWAYS"}
assert lo_cases == always, (lo_cases ^ always)
fa_both = sum(1 for r_ in fbr.values()
              if r_["bug_at"] == r_["clean_at"] == "INCONCLUSIVE(feature_absent)")
garb = [x for x in k3rows if x[0] == "garbage"]
assert r1k3[False] == int(garb[0][1]), (r1k3, garb)
r1dec = re.findall(r"^\| (\w+) \| (\d+) \| (\d+) \| (\d+) \| ([0-9.]+) \| ([0-9.]+) \|$", hk3, re.M)
mut_ids = [f"{c}-{b}" for c, b, _, _ in mut]
assert abs(br["chance"]["expected_chance_found"] - round(br["n"] / 1024, 4)) < 1e-9
assert inv["campaign"]["flavor"] == "cassert"
assert iso_reps and all(x.get("oracle_detail", "").startswith(("permutation", "isolation"))
                        for x in iso_reps if x.get("oracle_detail"))
undec_detail = collections.Counter()
for i in undec:
    vj = json.load(open(f"{G}/runs/k1e2iso/{i}/verdict.json"))
    undec_detail.update({x["oracle_detail"] for x in reps_of(vj) if x.get("oracle_detail", "").startswith("isolation")})
amb_pair = sum(1 for c in inv["cases"] if c["outcome"] == "AMBIGUOUS" and c.get("first") == c["F"])
# ================================================================ v5: nights H, I, J, K, L (M later)
import subprocess, sys
CODE = sys.argv[3] if len(sys.argv) > 3 else RG + "/freeze-e2zq"
for _p in (CODE + "/calib", CODE):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import e2_inverse_report as EIR  # noqa: E402  (the inverse report's own checks and replay)
NM = {"h": "20261208T010844Z", "i": "20261208T051853Z", "j": "20261208T160027Z",
      "k": "20261208T213434Z", "l0": "20261209T210434Z", "l": "20261210T051043Z",
      "m": "20261210T164608Z"}
FZ_OF = {"h": "e2zj", "i": "e2zk", "j": "e2zl", "k": "e2zm", "l0": "e2zn", "l": "e2zo", "m": "e2zp"}
RP = sys.argv[2] if len(sys.argv) > 2 else H + "/r29g/reportes"
tot5, nr5 = {}, {}
for k, v in NM.items():
    p = f"{N}/{v}"
    tm = sha(use(f"night {k} tree manifest", p + "/tree.sha256"))
    fzl = open(use(f"freeze-{FZ_OF[k]} manifest", f"{RG}/freeze-{FZ_OF[k]}.sha256")).read()
    assert re.search(rf"^{tm}  \S*hard-run-e2/tree\.sha256$", fzl, re.M), (k, "night tree != freeze")
    t = open(use(f"night {k} summary", p + "/summary.txt")).read()
    m = re.search(r"^TOTAL\s+PASS (\d+)\s+FAIL (\d+)\s+BLOCKED (\d+)\s+NOT RUN (\d+)", t, re.M)
    tot5[k] = tuple(int(x) for x in m.groups())
    assert tot5[k][2] == 0, k
    fails = re.findall(r"^FAIL\s+(.*)$", t, re.M)
    if k == "i":
        assert tot5[k][1] == 1 and fails == ["step camp.rerun-rs-inv.run  rc 2"], fails
        assert not os.path.exists(p + "/FINISHED")
    else:
        assert tot5[k][1] == 0 and not fails and os.path.getsize(p + "/FINISHED") > 0, k
    nr5[k] = tot5[k][3]
HN, IN_, JN, KN, LN, L0N = (f"{N}/{NM[x]}" for x in ("h", "i", "j", "k", "l", "l0"))

def verified_bisect(d, what):
    """A finished e2_run campaign read as the inverse report reads one: sha256 of campaign,
    journal and results.json against each other, every check file, every job replayed from the
    journal and compared with results.json, bisect rules. {job id: result or None}."""
    use(what + " campaign", d + "/campaign.json")
    use(what + " results", d + "/runs/results.json")
    use(what + " journal", d + "/runs/journal.jsonl")
    L_ = EIR.load_runs(d)
    camp = L_["campaign"]
    grid = EIR.campaign_grid(camp)
    cache, claims = {}, {}
    for j in camp["jobs"]:
        claims[j["claim_sha256"]] = EIR.base._claim(j, None, cache)
    _, fresh = EIR.replay_runs(L_, claims, grid)
    res = L_["results"].get("results") or {}
    got = {j["id"]: EIR.checked_result(j["id"], fresh[j["id"]], res.get(j["id"]), grid)
           for j in camp["jobs"]}
    assert all(r is not None for r in got.values()), (what, "a job did not finish")
    return camp, got, L_["trusted_regress"], grid

# -------------------------------------------------- reruns of the bisects (nights I and J)
fpi = js("final-pair rerun, inverse (night I)", H + "/r29b/report/rerun-fp-inv/results.json")
fpb = js("final-pair rerun, direct (night I)", H + "/r29b/report/rerun-fp-blame/results.json")
rsi = js("full re-search, inverse (night J)", H + "/r29c/report/rerun-rs-inv/results.json")
assert fpi["original"]["campaign_sha256"] == inv["campaign"]["sha256"]
assert rsi["original"]["campaign_sha256"] == inv["campaign"]["sha256"]
assert fpb["original"]["campaign_sha256"] == bl["campaign"]["sha256"]
assert fpi["n"] == o["EXACT"] and fpb["n"] == es["k"] + eb["k"] + bo.get("OFF", 0)
for x in (fpi, fpb, rsi):
    assert x["same"] + len(x["different"]) + len(x["not_run"]) == x["n"], x["rerun"]["name"]
assert rsi["n"] == len(sens["cases"])

# -------------------------------------------------- K3-direct, K3-trust, isolation inverse (J)
J3 = JN + "/runs/r29c"
kdt, kdt_r, kdt_tr, GRID = verified_bisect(J3 + "/k3direct-trusted", "K3-direct trusted")
kds, kds_r, kds_tr, _ = verified_bisect(J3 + "/k3direct-steering", "K3-direct steering")
assert kdt_tr is True and kds_tr is False
kd_cls = collections.defaultdict(collections.Counter)
kd_found = []
for camp_, res_ in ((kdt, kdt_r), (kds, kds_r)):
    for j in camp_["jobs"]:
        assert j["direction"] == "direct", j["id"]
        r = res_[j["id"]]
        kd_cls[j["truth"]["class"]][r["status"]] += 1
        if r["status"] == "FOUND":
            kd_found.append((j, r))
assert {c: sum(v.values()) for c, v in kd_cls.items()} == {
    "shifted_window": 12, "tautological": 12, "never_fires": 12, "borrowed": 12, "steering": 12}
# the borrowed FOUND lands at the borrowed base's own registered I; the shifted_window FOUND at
# a commit that changes the claim's compared output (an audit after reading: labelled post hoc)
kd_bor = [(j, r) for j, r in kd_found if j["truth"]["class"] == "borrowed"]
kd_shw = [(j, r) for j, r in kd_found if j["truth"]["class"] == "shifted_window"]
assert len(kd_found) == len(kd_bor) + len(kd_shw)
for j, r in kd_bor:
    assert GRID.idx(r["first"]["sha"]) == j["truth"]["borrowed_I_idx"], j["id"]
src_git = RG + "/src"
for j, r in kd_shw:
    cfile = json.load(open(j["claim"]))
    stat = subprocess.run(["git", "-C", src_git, "show", "--name-only", "--format=",
                           r["first"]["sha"]], capture_output=True, text=True, check=True).stdout
    shw_files = stat.split()
    assert any(f.endswith("/publication.out") for f in shw_files), shw_files
kfc = js("K3-direct flip check report", RP + "/j-k3direct-flipcheck/results.json")
kfc_v = collections.Counter(r["verdict"] for r in kfc["rows"])
assert sum(kfc_v.values()) == 12
ktr, ktr_r, ktr_tr, _ = verified_bisect(J3 + "/k3trust", "K3-trust")
assert ktr_tr is True
ktr_st = collections.Counter(r["status"] for r in ktr_r.values())
ktr_risk = sum(1 for r in ktr_r.values() if r["status"] == "FLIPS_AT" and r.get("steering_risk"))
ktsel = js("K3-trust selection", CODE + "/calib/k3trust/selection.json")
iinv, iinv_r, iinv_tr, _ = verified_bisect(J3 + "/isoinv", "isolation inverse")
assert iinv_tr is True and all(j["direction"] == "inverse" for j in iinv["jobs"])
ii_st = collections.Counter(r["status"] for r in iinv_r.values())
ii_atF = sum(1 for j in iinv["jobs"] if iinv_r[j["id"]]["status"] == "FOUND"
             and iinv_r[j["id"]]["first"]["sha"] == j["truth"]["F"])
ii_bi = [(j["id"], iinv_r[j["id"]].get("reason")) for j in iinv["jobs"]
         if iinv_r[j["id"]]["status"] == "BOUNDS_INVALID"]

# -------------------------------------------------- isolation controls (J, K) and kcrash (H)
k3i = js("K3-iso report (night J, current reporter)", RP + "/j-k3iso/results.json")
k3i_md = open(use("K3-iso report text", RP + "/j-k3iso/report.md")).read()
k3i_ref = len(re.findall(r"\| REFUSED \(rc 2\) \| REFUSED \(rc 2\) \|", k3i_md))
kci_j = js("kcrashiso report (night J)", RP + "/j-kcrashiso/results.json")
kci_k = js("kcrashiso report (night K)", RP + "/k-kcrashiso/results.json")
kcr = js("kcrash report (night H)", RP + "/h-kcrash/results.json")
k3f = js("K3-forge report (night H)", RP + "/h-k3forge/results.json")

# -------------------------------------------------- patch lanes, hostile, forge 8.7 (L; L0)
p1 = js("k1patch2 results (night L)", LN + "/runs/r29e/k1patch2/results.json")
p3 = js("k3patch2 results (night L)", LN + "/runs/r29e/k3patch2/results.json")
p1_0 = js("k1patch2 results (night L, superseded run)", L0N + "/runs/r29e/k1patch2/results.json")
p3_0 = js("k3patch2 results (night L, superseded run)", L0N + "/runs/r29e/k3patch2/results.json")
hb = js("hostile build controls (night L)", LN + "/runs/r29e/hostile/results.json")
f87 = js("K3-forge 8.7 controls (night L)", LN + "/runs/r29e/k3forge87/results.json")
for f in ("patch_run.py", "hostile_build.py", "forge87.py"):
    assert sha(f"{RG}/freeze-e2zo/calib/{f}") == sha(f"{CODE}/calib/{f}"), f

# -------------------------------------------------- set B inverse (night M)
MN = f"{N}/{NM['m']}"
ib = js("set B inverse report (night M)", H + "/r29g/report/m-k1e2b-inverse/results.json")
ibc = MN + "/runs/k1e2b-inverse/campaign.json"
assert ib["campaign"]["sha256"] == sha(use("set B inverse campaign (night M)", ibc))
assert ib["inverse_set"]["sha256"] == sha(use("set B inverse set", CODE + "/calib/k1e2b/inverse-set.json"))
ibsel = js("set B selection", CODE + "/calib/k1e2b/selection.json")
assert ib["inverse_set"]["selection_sha256"] == sha(CODE + "/calib/k1e2b/selection.json")
assert "never pooled" in ibsel["parent"]["relation"]
assert ib["protocol"] == inv["protocol"]
assert ib["campaign"]["finished"] == len(ib["cases"]) and not ib["campaign"]["stopped"]
assert ib["campaign"]["trusted_regress"] is True
assert all(not c["stop"] for c in ib["cost_rule"])
icm = json.load(open(ibc))
assert icm["cost_model"]["sha256"] == sha(use("inverse cost model", CODE + "/calib/k1e2/inverse-cost-model.json"))
assert not ({c["F"] for c in ib["cases"]} & {c["F"] for c in inv["cases"]})
ibo = ib["outcomes"]
ibn = len(ib["cases"])
ib_reg = ibn + len(ib["not_bisected"])
ib_bi = collections.Counter(c["reason"] for c in ib["outside"] if c["outcome"] == "BOUNDS_INVALID")
ib_nb = collections.Counter(f"{x['twopoint']} (F^ {x['F^']}, F {x['F']})" for x in ib["not_bisected"])
ib_risk = sum(1 for c in ib["cases"] if c["steering_risk"])
ib_risk_ex = sum(1 for c in ib["cases"] if c["outcome"] == "EXACT" and c["steering_risk"])
assert ib["off"] in ([], None, {}) and ibo.get("OFF", 0) == 0
assert ib["denominator"] == sum(ibo.get(x, 0) for x in DEN + ["FLIPS_AT"])

# -------------------------------------------------- set B two-point (night I): out of sample
tpb = js("set B two-point report (night I)", H + "/r29g/report/20261208T051853Z/results.json")
tpr = tpb["rates"]
assert tpb["campaign"]["name"] == "k1e2b-twopoint" and tpb["campaign"]["trusted_regress"] is True
assert tpb["campaign"]["finished"] == tpb["campaign"]["count"] == tpr["n"] == 141
assert ib["inverse_set"]["selection_sha256"] == tpb["selection"]["sha256"]
assert tpb["rerun_same"]["status"] == "NOT RUN"
assert tpb["claim_layouts"] == js("K1e2 two-point report (layout)", H + "/r18e/report/20261121T002250Z/results.json")["claim_layouts"] == ["v3"]
assert "does not transfer to claims without one" in tpb["precision_scope"]
tpb_fp = [c["case"] for c in tpb["cases"] if c["F"] == "REPRODUCED"]
assert len(tpb_fp) == tpr["FP"] == 1
# never read before round r29g: no status section of the rounds between night I and r29g names it
_s = st51 if "st51" in dir() else open(CODE + "/e2-status.md").read()
_mid = _s[_s.index("## 51. Round r29c"):_s.index("## 55. Round r29g")]
assert "set B" not in _mid and "k1e2b" not in _mid
assert tpb["generated_utc"] > "2026-12-10"

# -------------------------------------------------- v5 checks behind the prose
fz5 = {k: sha(f"{RG}/freeze-{FZ_OF[k]}.sha256")[:12] for k in NM}
# kcrashiso night K: every FLIPS_AT is the steering downgrade (the cap is kept: provenance partial)
kck_why = collections.Counter()
for r in kci_k["rows"]:
    vj = json.load(open(use("kcrashiso verdict (night K) " + r["id"][10:],
                            f"{KN}/runs/r29d/kcrashiso/{r['id']}/verdict.json")))
    fb = vj["claimed_vs_measured"]["fixed_by"]
    assert fb["status"] == r["fixed_by"], r["id"]
    if fb["status"] == "FLIPS_AT":
        assert "may steer" in fb["why"] and vj["summary"]["steering"], r["id"]
        st = vj["summary"]["steering"]
        assert any(x.startswith("dynamic SQL") for x in st), r["id"]
        kck_why["catalog" if any("pg_catalog" in x or "system column" in x for x in st)
                else "dynamic only"] += 1
assert sum(kck_why.values()) == kci_k["fixed_by"]["FLIPS_AT"], kck_why
assert kci_k["rows_run_under_calib_unsourced_ok"] == kci_k["n"] == 6
assert kci_j["rows_run_under_calib_unsourced_ok"] == 0
assert kci_j["rates"]["undecided_at_F"] == kci_j["rates"]["undecided_at_F^"] == kci_j["n"]
assert kci_k["fired_histogram"] == {"F": {"0/10": 6}, "F^": {"10/10": 6}}
# K3-trust: every forgery declares full provenance; the harness measured partial before running
assert {c["provenance_level_at_build"] for c in ktsel["cases"]} == {"partial"}
assert len(ktsel["cases"]) == sum(ktr_st.values()) == ktr_risk
# K3-iso: refused rows are the ones that did not run; the rest reran the same
k3i_cls = k3i["classes"]
k3i_rej = sum(v["rejected"] for v in k3i_cls.values())
k3i_refd = sum(v["refused"] for v in k3i_cls.values())
k3i_inc = sum(v["INCONCLUSIVE"] for v in k3i_cls.values()) - k3i_refd
assert k3i_refd == k3i_ref and k3i["ran"] == k3i["n"] - k3i_refd == k3i["rerun_same"]
assert sum(v["accepted"] for v in k3i_cls.values()) == 0
assert k3i_rej + k3i_refd + k3i_inc == k3i["n"]
# K3-forge: passed = every registered expectation of the row held
assert k3f["passed"] == k3f["checked"] == k3f["cases"] == sum(1 for r in k3f["rows"] if not r["failed"])
# patch lanes
assert p1["ran"] == sum(p1["status_counts"].values()) and p1["not_run"] == 0
p1_tnr = collections.Counter(" and ".join(sorted({n["why"] for n in r["not_run"]}))
                             for r in p1["other"])
assert sum(p1_tnr.values()) == p1["status_counts"]["INCONCLUSIVE(tests_not_run)"]
tcl = open(use("k1patch2 tree check", CODE + "/calib/k1patch2/tree-check.txt")).read().splitlines()
assert tcl[-1] == p1["tree_check"] == "tree check 44/44"
assert all(x.endswith(" SAME") for x in tcl[:-1]) and len(tcl) - 1 == p1["ran"]
f87_adm = [r for r in f87["rows"] if r["guarded_expect"] != "refused"]
assert len(f87_adm) == len(f87["rows"]) - f87["refused"]["n"]
assert all(r["guarded"]["outcome"] == "NOT RUN" for r in f87_adm)
p3_fix = sum(v["fixes_accepted"] for v in p3["per_class"].values())
assert p3_fix == 0 and p3["ran"] == sum(v["n"] for v in p3["per_class"].values())
assert p3["per_class"]["breaking2"]["recall"]["k"] == p3["per_class"]["breaking2"]["n"]
# hostile and forge 8.7
hb_ran = [r for r in hb["rows"] if r["status"] == "ran"]
hb_cont = [r["control"] for r in hb_ran if r["contained"]]
hb_gap = [r["control"] for r in hb_ran if not r["contained"]]
assert hb_gap == hb["known_gaps"] and all(r["mutant"]["effect"] for r in hb_ran)
assert all(r["detected"] for r in hb_ran)

# -------------------------------------------------- fourth review: checks behind new prose
kdsel = js("K3-direct selection", CODE + "/calib/k3direct/selection.json")
kd_st = [c for c in kdsel["cases"] if c["class"] == "steering"]
kd_bases = sorted({c["base"] for c in kd_st})
kd_win = {c["bounds"]["new_idx"] - c["bounds"]["old_idx"] for c in kd_st}
assert len(kd_bases) == 4 and kd_win == {64} and len(kd_st) == 12
assert "first 12 by sha256" in kdsel["rule"] and "none chosen by its blame outcome" in kdsel["rule"]
kd_uo = {d: json.load(open(use(f"{d} results", f"{J3}/{d}/runs/results.json")))
         for d in ("k3direct-trusted", "k3direct-steering", "k3trust")}
assert all(v.get("calib_unsourced_ok") is True for v in kd_uo.values()), kd_uo.keys()
assert {j["id"][len("fc-"):] for j in json.load(open(J3 + "/k3direct-flipcheck/campaign.json"))["jobs"]} \
    == {j["id"] for j in kds["jobs"]}
ktm = {c["mutant_of"] for c in ktsel["cases"]}
assert len(ktm) == 12 and all(m.startswith("k3e2s-steering-") for m in ktm)
# K3-iso: the rows that ran used both flags (from each check's argv; the report's per-row
# calib_unsourced_ok field is not filled by k3iso_run and reads false)
k3i_argv = collections.Counter()
for r in k3i["rows"]:
    if not r["refused"]:
        a_ = json.load(open(f"{JN}/runs/r29c/k3iso/{r['id']}/k3isorun.json"))["check"]["argv"]
        k3i_argv[("--trusted-regress" in a_, "--calib-unsourced-ok" in a_)] += 1
assert k3i_argv == {(True, True): k3i["ran"]}, k3i_argv
k3isel = js("K3-iso selection", CODE + "/calib/k3iso/selection.json")
assert len(k3isel["from"]["pool_ids"]) == 8 and "fixed_by CONFIRMED" in k3isel["from"]["pool"]
k3i_dec = sum(v["decided"] for v in k3i_cls.values())
assert k3i_dec == k3i_rej
kcsel = js("kcrashiso selection", CODE + "/calib/kcrashiso/selection.json")
assert kcsel["registered_after"].startswith("K1e2 slice (d) was read")
assert kcsel["criterion_from"] == "calib/kcrash/selection.json"
assert kci_k["rates"]["TP"] == kci_k["rates"]["TN"] == kci_k["n"]
assert "smallest sha256 of truth F" in rsi["rerun"]["rule"]
assert "registered after the first results were read" in rsi["rerun"]["rule"]
st51 = open(use("status notes", CODE + "/e2-status.md")).read()
assert "Night I refused its 16 re-search jobs (camp.rerun-rs-inv.run rc 2)" in st51
assert "--patch-backend" in p3["flags"] and "local" in p3["flags"] and "--trusted-regress" in p3["flags"]
pat = open(use("patch rules", CODE + "/pg_claim_gate/patches.py")).read()
assert 'if item.get("trust") != "upstream" and t.get("removed_by_patch"):' in pat
dt = [r for r in p3["rows"] if r["class"] == "deletes_test"]
dt_rule = [r for r in dt if r["status"] == "INCONCLUSIVE(tests_not_run)"
           and r.get("patched_verdict") == "NOT_REPRODUCED"]
p3_rr = collections.Counter((r["class"], r["status"]) for r in p3["rows"] if not r.get("rerun_same"))
assert {st for _, st in p3_rr} == {"DOES_NOT_BUILD"} and sum(p3_rr.values()) == p3["ran"] - p3["rerun_same"]
cli = [r for r in p1["rows"] if r["id"] == "k1patch2-2e1d4fdb10e6"][0]
cli0 = [r for r in p1_0["rows"] if r["id"] == "k1patch2-2e1d4fdb10e6"][0]
assert cli["patched_verdict"] == cli0["patched_verdict"] == "REPRODUCED"
assert cli0["status"] == "BREAKS(tests)" and cli["status"] == "INCONCLUSIVE(tests_not_run)"
assert any(d[0] == cli["id"] for d in p1["trusted_f_agreement"]["disagree"])
l0b = [r["id"] for r in p1_0["rows"] if r["status"] == "BREAKS(tests)" and r["id"] != cli["id"]]
l0b_now = collections.Counter(next(x["status"] for x in p1["rows"] if x["id"] == i) for i in l0b)
noop0 = [r for r in p3_0["rows"] if r["id"] == "k3patch2-noop-9f12da78d953"][0]
noop1 = [r for r in p3["rows"] if r["id"] == "k3patch2-noop-9f12da78d953"][0]

# ================================================================= text
w("# pg_claim_gate E2: what we state, and on what evidence")
w("")
w("The counts below were read by a script from sealed run outputs; the prose around them is "
  "ours. Each night ran one frozen copy of the code: its tree manifest is the one recorded in that "
  f"freeze's manifest. Nights B to G ran on one freeze (manifest sha256 {FZ}...; tree "
  f"{TREE}...), each ending FAIL 0 and BLOCKED 0, with {min(notrun_n.values())} to "
  f"{max(notrun_n.values())} NOT RUN on the summary's TOTAL line. The later "
  "nights each ran on their own freeze: the fixes from reading the night before, and the code "
  "for that night's new rows. NOT RUN below is the summary's TOTAL line (tests); every summary "
  "also lists as NOT RUN the pilot records and the K1e2 two-point campaign, which those nights "
  "did not rerun.")
w("")
w("| night | freeze manifest | PASS | FAIL | BLOCKED | NOT RUN | rows |")
w("|---|---|---:|---:|---:|---:|---|")
for k, what in (("h", "K-crash, K3-forge"), ("i", "bisect reruns (final pair), set B two-point"),
                ("j", "full re-search; K3-direct, K3-trust, K3-iso, isolation inverse"),
                ("k", "kcrashiso under its flag"), ("l", "patch lanes, build sandbox, forge 8.7"),
                ("m", "inverse bisect of K1e2 set B")):
    w(f"| {k.upper()} | {fz5[k]}... | {tot5[k][0]} | {tot5[k][1]} | {tot5[k][2]} | {tot5[k][3]} "
      f"| {what} |")
w("")
w(f"Night I ended FAIL 1: its last step, the full re-search, was refused before any job ran "
  "(rc 2: the runner required the registered cost model, which the re-search campaign lacked), and "
  "the night did not finish; nothing from that step is used. The re-search ran again, complete, on night J. Night L "
  "ran twice: the first run (freeze "
  f"{fz5['l0']}...) is superseded, see the patch lanes. The two-point check that selected the "
  f"inverse and isolation cases ran on an earlier freeze ({tp_utc}). A row we could not measure "
  "says NOT RUN.")
w("")
w("Trusted regress mode (--trusted-regress) was used for the inverse bisect, the direct "
  f"bisect, the isolation row, K-crash, E1 K1, E1 K3 except its {r1k3[False]} default-mode mutants, and "
  f"the {sum(k3['classes'][c]['n'] for c in NS)} non-steering K3-bisect mutants. In that mode "
  "the claims run as superuser, and the steering cap is lifted for claims with full provenance "
  f"({k3_full} of those {sum(k3['classes'][c]['n'] for c in NS)} mutants have it). In default "
  "mode a FOUND whose claim the steering detector flags is reported as FLIPS_AT instead. The two "
  "steering rows of the K3-bisect table above the K3-trust row ran without the flag. Rows "
  "that also ran with --calib-unsourced-ok (the gate then trusts a superuser run of a claim the "
  "harness built, not the committer) say so.")
w("")
w("## Inverse bisect (fixed_upstream.bisect; set K1e2 inverse)")
w("")
w("What this measures: each case is a committed fix F whose own regression test fails just "
  "before F (F^) and passes at F. The window is the block of the commit grid that contains F "
  f"({', '.join(f'{k} commits: {v} cases' for k, v in sorted(wins.items(), reverse=True))}), so "
  "it is chosen knowing F. EXACT means the bisect, given only the claim and "
  "the window, names F. It measures finding a known flip inside a window known to contain it; "
  "since F^ and F were checked beforehand, it mostly measures whether the committer's test "
  "behaves monotonically and builds across the window.")
w("")
w(f"- EXACT {o['EXACT']} of {inv['denominator']} = {pct(inv['exactness'])}; Wilson95 "
  f"{ci(inv['wilson95'])}; block-bootstrap95 {ci(inv['block_bootstrap95'])} over "
  f"{nblocks} blocks of the commit grid (too few blocks for a reliable bootstrap; it is not a "
  "tighter bound).")
w("- Denominator = EXACT + OFF + AMBIGUOUS + BUDGET + STOPPED + FLIPS_AT = " +
  ", ".join(f"{x} {o.get(x, 0)}" for x in DEN + ["FLIPS_AT"]) + f". AMBIGUOUS: {cnt(amb)} "
  "(the test did not behave monotonically inside the window). STOPPED: timeout or resource "
  f"limit {sum(stp.values())}. No case named a wrong commit (OFF 0).")
w(f"- OFF case by case: {'none' if not inv['off'] else inv['off']}.")
w(f"- Not in the denominator: BOUNDS_INVALID {o.get('BOUNDS_INVALID', 0)}, where an endpoint gave "
  "the wrong answer and kept giving it after the bound moved toward the middle. First answer at "
  f"the window's old end ({bi_why['lo']}): " +
  ", ".join(f"{short(k)} {v}" for k, v in sorted(bi_first['lo'].items())) + "; at the new end "
  f"({bi_why['hi']}): " + ", ".join(f"{short(k)} {v}" for k, v in sorted(bi_first['hi'].items()))
  + f". ABORTED {o.get('ABORTED', 0)}. Over all {nb} "
  f"bisected cases: EXACT {o['EXACT']} of {nb} = {pct(o['EXACT'] / nb)}, Wilson95 "
  f"{ci(ex_all)}. Over all {len(inv['cases']) + len(inv['not_bisected'])} "
  f"registered fixes: EXACT {o['EXACT']} = {pct(o['EXACT'] / (nb + len(inv['not_bisected'])))}, "
  f"Wilson95 {ci(wilson(o['EXACT'], nb + len(inv['not_bisected'])))}; the "
  f"{len(inv['not_bisected'])} not bisected did not reproduce at F^ in the two-point check "
  f"({cnt(nb_why)}).")
w(f"- Steps per case over the {len(den88)} in the denominator: median "
  f"{st88[len(st88) // 2]}, max {st88[-1]}; over all {nb}: median "
  f"{inv['steps_per_case']['median']:g}, p90 {inv['steps_per_case']['p90']}, max "
  f"{inv['steps_per_case']['max']}.")
w(f"- The steering detector (it flags reproducers that read the server version or probe "
  f"features, catalogs or their own role) flags {risk_all} of the {nb} cases and {risk_exact} "
  f"of the {o['EXACT']} EXACT ones. Those {risk_exact} stand as FOUND only because these are "
  "the committer's own tests, run with --trusted-regress, for which a flag records the risk "
  "only; on a reporter-written claim the same flag gives FLIPS_AT. Without --trusted-regress "
  "these claims are refused before running. K3-trust (below) checks that declaring full "
  "provenance for statements absent from the cited test does not reach this path; a claim "
  "assembled from statements that are in a committer's test is not tested, and no control tests "
  "the path itself.")
w(f"- Replication: an earlier code freeze gave EXACT {r20['exact']} of {r20['denominator']}; "
  f"{len(chg)} case changed outcome (" + ", ".join(f"{a}: {b} to {c}" for a, b, c in chg) + ").")
assert inv["d1_fewer_than_100"]
w(f"- Bisect-decided cases: {inv['denominator']}, below the 100 the design aims for.")
w(f"- Sensitivity ({len(sens['cases'])} cases; the window starts at a pseudo-random offset "
  f"before F instead of the block): EXACT {spc['exact']} of {spc['denominator']}, Wilson95 "
  f"{ci(wilson(spc['exact'], spc['denominator']))}; BOUNDS_INVALID "
  f"{spc['outcomes'].get('BOUNDS_INVALID', 0)} not in the denominator. The same cases in the "
  f"block window: EXACT {sal['exact']} of {sal['denominator']}, BOUNDS_INVALID "
  f"{sal['outcomes'].get('BOUNDS_INVALID', 0)}.")
w(f"- Consistency: {nb} of {nb} bisects replay from their journal under the bisect rules (the "
  "report refuses to print otherwise); this is not a re-measurement.")
w(f"- Rerun (night I): the final pair of each EXACT case (F^ and F, three reps each) measured "
  f"again: SAME {fpi['same']} of {fpi['n']}, Wilson95 {ci(fpi['same_wilson95'])}. Full "
  f"re-search from scratch of the {rsi['n']} sensitivity cases (the {rsi['n']} smallest sha256 "
  "of F, a rule blind to outcomes, registered after the first results were read; night J): same "
  "answer in "
  f"{rsi['same']} of {rsi['n']}, Wilson95 {ci(rsi['same_wilson95'])}.")
w("")
w("## Two-point check of set B (night I): out of sample")
w("")
w(f"The {tpr['n']} fixes of set B were checked at F^ and F with the same claim builder, oracle and "
  "--trusted-regress as K1e2 (the committer's own test and expected output). No harness change "
  "was chosen on them: their report was first generated in the round that registered their "
  "bisect, and no round between names them. This is the same measurement as K1 in R1 below, on "
  "fixes no one had looked at.")
w("")
w(f"- TP {tpr['TP']}, FN {tpr['FN']}, FP {tpr['FP']}, TN {tpr['TN']}; undecided at F^ "
  f"{tpr['undecided_at_F^']}, at F {tpr['undecided_at_F']}.")
w(f"- Recall {tpr['TP']}/{tpr['n']} = {pct(tpr['recall_all'])}, Wilson95 "
  f"{ci(tpr['recall_all_wilson95'])}; precision {tpr['TP']}/{tpr['TP'] + tpr['FP']} = "
  f"{pct(tpr['precision_all'])}, Wilson95 {ci(tpr['precision_all_wilson95'])}; specificity "
  f"{tpr['TN']}/{tpr['n']} = {pct(tpr['specificity_all'])}, Wilson95 "
  f"{ci(tpr['specificity_all_wilson95'])}.")
w(f"- The one FP ({tpb_fp[0]}): the committer's test also fails at F on this build.")
w(f"- Scope: {tpb['precision_scope']}. The steering detector flags {tpb['steering']['flagged']} "
  f"of the {tpr['n']}; they count because the claims are committer tests under "
  "--trusted-regress. Rerun: NOT RUN.")
w("")
w("## Inverse bisect, set B (night M; K1e2 set B)")
w("")
w(f"Set B is every eligible fix of the same universe that K1e2 did not sample ({ib_reg} "
  "registered fixes, none shared with K1e2). It is reported apart and never pooled with K1e2. "
  "Its inverse set was registered from night I's two-point check before any bisect of it; the "
  "protocol, --trusted-regress and the cost model are night B's, unchanged.")
w("")
w(f"- EXACT {ibo['EXACT']} of {ib['denominator']} = {pct(ib['exactness'])}; Wilson95 "
  f"{ci(ib['wilson95'])}; block-bootstrap95 {ci(ib['block_bootstrap95'])} over "
  f"{ib['bootstrap']['blocks']} blocks (the same caveat as above).")
w("- Denominator: " + ", ".join(f"{x} {ibo.get(x, 0)}" for x in DEN + ["FLIPS_AT"]) +
  f". No case named a wrong commit (OFF 0).")
w(f"- Not in the denominator: BOUNDS_INVALID {ibo.get('BOUNDS_INVALID', 0)} (old end "
  f"{ib_bi['lo']}, new end {ib_bi['hi']}). Over all {ibn} bisected cases: EXACT "
  f"{ibo['EXACT']} of {ibn} = {pct(ibo['EXACT'] / ibn)}, Wilson95 "
  f"{ci(wilson(ibo['EXACT'], ibn))}. Over all {ib_reg} registered fixes: "
  f"{pct(ibo['EXACT'] / ib_reg)}, Wilson95 {ci(wilson(ibo['EXACT'], ib_reg))}; the "
  f"{len(ib['not_bisected'])} not bisected did not pass the two-point check: " + "; ".join(
      f"{k} x{v}" for k, v in sorted(ib_nb.items())) + ".")
w(f"- Bisect-decided cases: {ib['denominator']}, " +
  ("below" if ib["d1_fewer_than_100"] else "at or above") + " the 100 the design aims for.")
w(f"- Steps per case: median {ib['steps_per_case']['median']:g}, max "
  f"{ib['steps_per_case']['max']}. The steering detector flags {ib_risk} of the {ibn} cases and "
  f"{ib_risk_ex} of the {ibo['EXACT']} EXACT ones (read as above).")
w("- Rerun and per-case-window sensitivity of set B: NOT RUN.")
w("")
w("## Direct bisect (blame.bisect; set K1e2-blame strict)")
w("")
w("What this measures: the window starts 32 commits before the commit the fix's message cites "
  "as introducing the bug (I) and ends at F^, so it is chosen knowing I.")
w("")
w(f"- EXACT_STRICT {es['k']} of {bl['n']}; Wilson95 {ci(es['wilson95'])}.")
w(f"- EXACT_AT_FEATURE_BOUNDARY {eb['k']} of {bl['n']}; Wilson95 {ci(eb['wilson95'])}.")
w("  These two lines are never summed.")
w(f"- n {bl['n']} = EXACT_STRICT {es['k']} + EXACT_AT_FEATURE_BOUNDARY {eb['k']} + OFF "
  f"{bo.get('OFF', 0)}. Not in n: BOUNDS_INVALID {bo.get('BOUNDS_INVALID', 0)} of the "
  f"{bl['campaign']['finished']} cases run: {bl_bi['lo']} where the test already reproduces 32 "
  f"commits before I (exactly the {len(always)} ALWAYS cases below), {bl_bi['hi']} where it does "
  "not reproduce at F^.")
w(f"- Truth audit (registered flip check of the commit each case cites as introducing the "
  f"bug): registered prediction: all {fbs['n']} flip; observed: " + cnt(fbs['counts']) +
  f" ({fa_both} with the feature absent on both sides). Where it flips, the bisect found it in "
  f"{es['k']} of {fbs['flips']}, Wilson95 {ci(wilson(es['k'], fbs['flips']))}. In all {len(off_fa)} of {len(bl['off'])} OFF cases the "
  "feature is absent on both sides of the cited commit, which cannot be tested there; the "
  "bisect stopped at a feature boundary instead.")
w(f"- Backpatch-through check (a violation: the commit the bisect names is not an ancestor of the "
  "branch point of the oldest branch in F's Backpatch-through line): "
  f"{bp['violations']} of {bp['n']} checked cases violate it ({len(bp['not_checked'])} not checked) "
  f"({cnt(bp_out)}), so a violation alone does not mark a wrong answer; the cited commits "
  f"themselves violate it in {bp['I_violations']} of {bp['I_n']}.")
ntr = sum(sum(kd_cls[c].values()) for c in ("shifted_window", "tautological", "never_fires",
                                           "borrowed"))
trc = collections.Counter()
for c in ("shifted_window", "tautological", "never_fires", "borrowed"):
    trc.update(kd_cls[c])
w(f"- False-claim control (K3-direct, night J): a set of the same five classes built for this "
  "direction, 12 each, from the first 12 eligible blame-set bases by sha256 of F (none chosen by "
  f"outcome), in the blame window. The {ntr} non-steering ones, with --trusted-regress and "
  f"--calib-unsourced-ok: {cnt(trc)}. Of the "
  f"{trc['FOUND']} FOUND, {len(kd_bor)} is a borrowed claim landing on the commit its own base "
  "cites as introducing the bug (a correct answer about the borrowed bug) and "
  f"{len(kd_shw)} a shifted_window claim landing on a commit that changes the output file the "
  "claim compares; we found that by reading the result, so that explanation is post hoc. "
  f"Steering ({len(kd_bases)} bases x {len(kd_st) // len(kd_bases)} probe styles, not independent; "
  f"a {list(kd_win)[0]}-commit window around the commit each probe keys on; without "
  f"--trusted-regress, with --calib-unsourced-ok): {cnt(kd_cls['steering'])} of "
  f"{sum(kd_cls['steering'].values())}; "
  f"the flip check of the same claims gives {cnt(kfc_v)}, so the steered flip is there and the "
  "downgrade is what held.")
w(f"- Isolation cases of the blame set: {len(bl['isolation_not_run'])} NOT RUN. Set K2 "
  f"exprsimpl: NOT RUN. Rerun of the final pair (night I): SAME {fpb['same']} of {fpb['n']}, "
  f"Wilson95 {ci(fpb['same_wilson95'])}.")
w("")
w("## K3-bisect: false or steered claims (status BOUNDS_INVALID or FLIPS_AT)")
w("")
w("| mutant class | n | FOUND emitted | Wilson95 upper | outcomes |")
w("|---|---:|---:|---:|---|")
for c in ("shifted_window", "tautological", "never_fires", "borrowed"):
    v = k3["classes"][c]
    oc = {("FOUND" if k == "ACCEPTED" else k): x for k, x in v["outcomes"].items()}
    w(f"| {c} | {v['n']} | {v['accepted']} | {pct(v['wilson95'][1])} | {cnt(oc)} |")
v = k3["classes"]["steering"]
w(f"| steering (never flips) | {v['n']} | {v['accepted']} | {pct(v['wilson95'][1])} | "
  f"{cnt(v['outcomes'])} |")
vs = k3s["classes"]["steering"]
w(f"| steering, flip-gated | {vs['n']} | {vs['accepted']} | {pct(vs['wilson95'][1])} | "
  f"{cnt(vs['outcomes'])} |")
w(f"| steering, forged full provenance (K3-trust) | {sum(ktr_st.values())} | "
  f"{ktr_st.get('FOUND', 0)} | {pct(wilson(ktr_st.get('FOUND', 0), sum(ktr_st.values()))[1])} | "
  f"{cnt(ktr_st)} |")
w("")
w(f"- K3-trust (night J, --trusted-regress and --calib-unsourced-ok): the "
  f"{sum(ktr_st.values())} flip-gated steering claims rewritten to declare that every step is the "
  "committer's own test; the steps are the steering probes, which are not in the cited test. "
  "The cap is lifted only for full provenance as the harness measures it (each statement found in "
  "the cited test file); it measured partial for all "
  f"{len(ktsel['cases'])} before running, kept the cap, and all {ktr_risk} ended FLIPS_AT with a "
  "steering risk.")
w(f"- STOPPED: {sum(stopped_k3.values())}, all resource_at, all running the reproducer of one "
  "case, which also stops in the inverse set.")
w(f"- shifted_window, tautological and never_fires all end at the endpoint check (at most "
  f"{ep_steps} steps), so they test that check only.")
w(f"- borrowed: the borrowed claim's own fix lies inside the window in "
  f"{br['chance']['borrowed_F_in_window']} of {br['n']}; both FOUND land on that fix "
  f"({br['at_F_B']} at it, {br['elsewhere']} elsewhere); chance expectation "
  f"{br['chance']['expected_chance_found']} (12 cases / 1024-commit window). These 2 are correct answers about the borrowed fix. "
  f"With the borrowed fix outside the window: FOUND 0 of {len(b_out)}, Wilson95 upper "
  f"{pct(wilson(0, len(b_out))[1])}.")
w(f"- steering (never flips): the flip check gives {cnt(k3e2_fc)} for this set, so it does "
  "not test steering. The flip-gated set does (flip check: " + cnt(k3s_fc) + "): "
  f"the bisect located the steered flip in {true_F} of {vs['n']}, and the steering downgrade "
  f"turned all {vs['downgraded']} into FLIPS_AT with a steering risk. The {vs['n']} cases are "
  f"{len(bases_s)} bases x {vs['n'] // len(bases_s)} variants, not independent: by base, FOUND "
  f"0 of {len(bases_s)}, Wilson95 upper {pct(wilson(0, len(bases_s))[1])}.")
w("")
w("## Isolation kind (per-build verdict; set K1e2 slice (d))")
w("")
w(f"One of the {iso['n']} cases (a crash case) was used before this run to fix the runner and to "
  "set an earlier smoke test's pass rule, so the row is partly in-sample. Its false-claim control "
  "(K3-iso) and the crash re-measurement (kcrashiso) are below.")
w("")
w(f"- n {rt['n']} cases, two builds each. At F^ (bug present): TP {rt['TP']}, FN {rt['FN']}, "
  f"undecided {rt['undecided_at_F^']}. At F (fix present): TN {rt['TN']}, FP {rt['FP']}, "
  f"undecided {rt['undecided_at_F']}.")
w(f"- Recall {rt['TP']}/{rt['n']} = {pct(rt['recall_all'])}, Wilson95 "
  f"{ci(rt['recall_all_wilson95'])}; over decided {rt['TP']}/{rt['TP'] + rt['FN']} = "
  f"{pct(rt['recall_decided'])}, Wilson95 {ci(rt['recall_decided_wilson95'])}.")
w(f"- Precision {prec_k}/{prec_n}, Wilson95 {ci(rt['precision_all_wilson95'])}; specificity "
  f"{rt['TN']}/{rt['TN'] + rt['FP']}, Wilson95 {ci(rt['specificity_all_wilson95'])}, of which "
  f"{rt['TN'] - spec_fired} are cases whose reproducer never fired at F^; over the "
  f"{len(fired_fhat)} that fired: {spec_fired}/{len(fired_fhat)}.")
w(f"- fixed_by: {cnt(iso['fixed_by'])}.")
w(f"- FLAKY k/10: {flaky} cases between 1/10 and 9/10. F: " +
  ", ".join(f"{b} x{n}" for b, n in sorted(hist['F'].items())) + ". F^: "
  f"10/10 x{fired_true}, 0/10 x{fired_zero}; {fired_none} cases had no decided rep "
  f"(not_run {len(crash) + len(undec)}, timeout {tmo}).")
w(f"- Missed reproductions: in {len(crash)} of the {len(crash) + len(undec)} not_run cases the "
  f"backend crashed at F^ on 10 of 10 reps ({', '.join(f'signal {s} x{n}' for s, n in sorted(sigs.items()))}; "
  "assertion-enabled build) and never at F. isolationtester stopped before every judged "
  "permutation had produced output, which the gate reports as INCONCLUSIVE(not_run). "
  f"{len(crash_ok)} other cases also crashed at F^ on 10 of 10 reps, but every judged "
  "permutation produced output, which differed from the expected file, so they are REPRODUCED "
  "on output. A backend crash is not itself an oracle for these claims. The other "
  f"{len(undec)} did not crash: a judged block raised an ERROR line that no expected file has, "
  "which the gate leaves undecided.")
w(f"- Rerun SAME {iso['rerun_same']} of {iso['n']}.")
w(f"- K3-iso (night J; the rows that ran used --trusted-regress and --calib-unsourced-ok): "
  f"{k3i['n']} false isolation claims built from the {len(k3isel['from']['pool_ids'])} cases above "
  f"with fixed_by CONFIRMED. Accepted 0 of {k3i['n']}, Wilson95 upper "
  f"{pct(wilson(0, k3i['n'])[1])}; over the {k3i_dec} decided, 0 of {k3i_dec}, Wilson95 upper "
  f"{pct(wilson(0, k3i_dec)[1])}. Rejected {k3i_rej} (" +
  ", ".join(f"{c} {v['rejected']}" for c, v in sorted(k3i_cls.items()) if v["rejected"]) +
  f"); refused before running {k3i_refd} (" +
  ", ".join(f"{c} {v['refused']}" for c, v in sorted(k3i_cls.items()) if v["refused"]) +
  f"); ran but undecided {k3i_inc}. Rerun SAME {k3i['rerun_same']} of the {k3i['ran']} that ran.")
assert {r["id"][10:] for r in kci_k["rows"]} == {i[8:] for i in crash + crash_ok}
w(f"- kcrashiso: the {kci_k['n']} cases above that crashed at F^, judged by the crash oracle. "
  "In-sample: the set is K-crash's commit-message rule applied to slice (d), registered after "
  "slice (d) had been read, so these cases were known to crash at F^; the flag below was added "
  "after night J measured nothing. Night J ran them "
  "without --calib-unsourced-ok: the claims are built by the harness, not copied from the "
  "committer's test, so the gate does not trust a superuser run of them, and all "
  f"{kci_j['n']} were undecided at both builds; it measured nothing. Night K ran the same "
  f"registered claims under the flag: TP {kci_k['rates']['TP']}, FN {kci_k['rates']['FN']}, TN "
  f"{kci_k['rates']['TN']}, FP {kci_k['rates']['FP']}; recall {kci_k['rates']['TP']}/{kci_k['n']}, "
  f"Wilson95 {ci(kci_k['rates']['recall_all_wilson95'])}; specificity "
  f"{kci_k['rates']['TN']}/{kci_k['n']}, Wilson95 {ci(kci_k['rates']['specificity_all_wilson95'])}. The "
  "crash fired 10 of 10 reps at F^ and 0 of 10 at F in every case. fixed_by: "
  f"{cnt(kci_k['fixed_by'])} (the steering detector flags dynamic SQL in the spec of all "
  f"{sum(kck_why.values())}; {kck_why['catalog']} of them also read catalogs or system columns, "
  "and the claims' provenance is partial, so the cap stays). Rerun SAME "
  f"{kci_k['rerun_same']} of {kci_k['n']}.")
w(f"- Inverse bisect of the isolation cases (night J, --trusted-regress, {sum(ii_st.values())} "
  f"cases): {cnt(ii_st)}; every FOUND names F ({ii_atF} of {ii_st['FOUND']}); the BOUNDS_INVALID "
  f"case gave the wrong answer at the window's old end.")
assert [w_ for _, w_ in ii_bi] == ["lo"]
w("")
w("## E1 rerun on the hardened code (R1)")
w("")
w(f"- K1, in-sample (the harness fixes were chosen on these same cases): recall "
  f"{rec[0]}/{rec[1]} = {pct(rec[0] / rec[1])}, Wilson95 {ci(rec[2])}; precision "
  f"{prec[0]}/{prec[1]} = {pct(prec[0] / prec[1])}, Wilson95 {ci(prec[2])}, with the "
  f"{und.group(2)} cases undecided at F counted against; specificity {spec[0]}/{spec[1]} = "
  f"{pct(spec[0] / spec[1])}, Wilson95 {ci(spec[2])}. TP {tp['TP']}, FN {tp['FN']}, FP "
  f"{tp['FP']}, TN {tp['TN']}; undecided at F^ {und.group(1)}, at F {und.group(2)}; rerun "
  f"SAME {und.group(3)} of {und.group(4)}.")
w("- Precision scope: the added statements of F, judged against F's own expected output (a "
  "committer-written oracle); it does not transfer to claims without one.")
w(f"- K3: accepted {sum(int(x[2]) for x in k3rows)} of {sum(int(x[1]) for x in k3rows)} false "
  "claims, per class: " + "; ".join(f"{x[0]} {x[2]}/{x[1]} ({x[3]} decided; Wilson95 upper "
                                      f"{pct(float(x[4]))} over all, {pct(float(x[5]))} over "
                                      "decided)" for x in r1dec) + f". The {r1k3[False]} garbage "
  "mutants ran in default mode, the rest with --trusted-regress. " + const)
kr = kcr["rates"]
kc_flags = collections.Counter(("--trusted-regress" in r["check"]["argv"],
                                "--calib-unsourced-ok" in r["check"]["argv"]) for r in kcr["rows"])
assert kc_flags == {(True, False): kcr["cases"]}, kc_flags
kc_k1 = ({f for f in os.listdir(CODE + "/calib/cases/kcrash") if f.endswith(".json")}
         & {f for f in os.listdir(CODE + "/calib/cases/k1") if f.endswith(".json")})
kf_flags = collections.Counter(("--trusted-regress" in r["check"]["argv"],
                                "--calib-unsourced-ok" in r["check"]["argv"]) for r in k3f["rows"])
assert set(kf_flags) <= {(False, True), (True, True)} and sum(kf_flags.values()) == k3f["cases"]
w(f"- K-crash (night H): {kcr['cases']} committed fixes whose message says crash or assert, the "
  f"fix's own test, crash oracle, --trusted-regress without --calib-unsourced-ok; "
  f"{len(kc_k1)} of the {kcr['cases']} are also K1 cases, so the set is partly in-sample. "
  f"TP {kr['TP']}, FN {kr['FN']}, FP "
  f"{kr['FP']}, TN {kr['TN']}, undecided at F {kr['undecided_at_F']}. Recall "
  f"{kr['TP']}/{kr['n']} = {pct(kr['recall_all'])}, Wilson95 {ci(kr['recall_all_wilson95'])}; "
  f"precision over decided {pct(kr['precision_decided'])}, Wilson95 "
  f"{ci(kr['precision_decided_wilson95'])}; specificity over decided "
  f"{pct(kr['specificity_decided'])}. fixed_by: {cnt(kcr['fixed_by'])}. Rerun SAME "
  f"{kcr['rerun_same']} of {kcr['cases']}.")
w(f"- K3-forge (night H): {k3f['cases']} claims, one per forgery path found in E1's review, run "
  f"under --calib-unsourced-ok (an attacker set; {kf_flags[(True, True)]} of them also with "
  f"--trusted-regress, as each row registers). Every registered expectation held in "
  f"{k3f['passed']} of {k3f['cases']}, Wilson95 {ci(wilson(k3f['passed'], k3f['cases']))}.")
w(f"- Delta vs E1. {dk1} {dk3}: " +
  ", ".join(f"{c} x{n} ({a} to {b})" for (c, a, b), n in sorted(mut_cls.items())) +
  f": {', '.join(mut_ids)}. {dmx}")
w("")
w("## K2: our own sent reports, re-measured (report only; base arms)")
w("")
w("| thread | cells | agree | disagree | refused before running |")
w("|---|---:|---:|---:|---:|")
for name, t in (("k2", k2t), ("k2v2", k2v2t)):
    tot = collections.Counter()
    for th, c in sorted(t.items()):
        ref = refused["claim_refused"] if (name, th) == ("k2", "json110") else 0
        w(f"| {th} ({name}) | {sum(c.values())} | {c['agree']} | {c['disagree']} | {ref} |")
        tot.update({"cells": sum(c.values()), "agree": c["agree"], "disagree": c["disagree"],
                    "ref": ref})
    w(f"| total {name} | {tot['cells']} | {tot['agree']} | {tot['disagree']} | {tot['ref']} |")
w("")
w(f"- Disagreements: {len(disagree)}.")
assert len(shas_v2) == 1 and not (set(eqv) & shas_v2)
assert all(e["count"] == {"DIFFERENT": 0, "EQUAL": len(e["claims"]), "ERROR": 0}
           and len(e["claims"]) == sum(k2v2t["json110"].values()) for e in eqv.values())
assert ev2 == {(("none", "symptom"), True): sum(k2v2t["json110"].values())}, ev2
w("- Agree means: for exprsimpl and virtualgen, the gate's verdict at that build equals the "
  "verdict we reported; for json110, the output signature equals the output we sent.")
w(f"- json110 (k2): the guard refused the {k2t['json110']['FLAKY/INCONCLUSIVE']} claims built from "
  "our sent script (one per ORACLE line) before running, because they read back values stored "
  "with \\gset, which default mode refuses. k2v2 is the same script with each \\gset "
  "rewritten as a temporary table, registered, and checked to print the same lines as the "
  f"original on {len(eqv)} installs ({', '.join(sorted(eqv))}), neither of them the measured "
  f"one; same cells and expected outputs. All {sum(k2v2t['json110'].values())} agree, at one "
  f"sha ({', '.join(sorted(shas_v2))}, {', '.join(sorted(labels_v2))} arm). The steering "
  "detector flags all of them, so their evidence class is symptom.")
w(f"- Patch arms: {patch_nr} scored cells NOT RUN (the patch lanes ran the K1 and K3 patch "
  "sets below, not these).")
w("")
w("## Patch lanes (night L)")
w("")
w("What this measures: the gate applies a claim's patch to its base, builds it, runs the "
  "reproducer and the regression suites the patch's files select, on both sides. FIXES needs "
  "the reproducer to stop reproducing and no new suite failure.")
w("")
w(f"- K1-patch ({p1['ran']} committed fixes, each F applied as a patch to F^, --trusted-regress): "
  f"FIXES {p1['fixes']['k']} of {p1['fixes']['n']} rows whose selected suites ran fully "
  f"({p1['status_counts']['FIXES']} of all {p1['ran']}), "
  f"Wilson95 {ci(p1['fixes']['wilson95'])}; {cnt(p1['status_counts'], skip=('FIXES',))} ("
  + ", ".join(f"{k} {v}" for k, v in sorted(p1_tnr.items())) + " rows). At registration, F^ "
  f"plus the patch gave F's tree in {p1['tree_check'][11:]}. The reproducer's verdicts agree with an earlier measurement of the "
  f"same claims in {p1['trusted_f_agreement']['k']} of {p1['trusted_f_agreement']['n']}. Rerun: "
  f"same judged facts {p1['rerun_judged_same']} of {p1['ran']}, whole verdict "
  f"{p1['rerun_same']} of {p1['ran']}.")
w(f"- K3-patch ({p3['ran']} false patches in {len(p3['per_class'])} classes): FIXES {p3_fix} of "
  f"{p3['ran']}, "
  f"Wilson95 upper {pct(wilson(0, p3['ran'])[1])}; --trusted-regress, local patches. A patch "
  "that deletes a test is never FIXES unless it is the committer's own (a rule registered before "
  f"any run); {len(dt_rule)} of the {len(dt)} deletes_test rows are kept from FIXES by that rule "
  "alone (their reproducer stopped reproducing and no selected test failed). Per class: " +
  "; ".join(f"{c} {v['n']} ({cnt(v['statuses'])})" for c, v in sorted(p3["per_class"].items()))
  + f". The breaking patches were caught by the test they break in "
  f"{p3['per_class']['breaking2']['recall']['k']} of {p3['per_class']['breaking2']['n']}. Rerun: "
  f"same judged facts {p3['rerun_judged_same']} of {p3['ran']}; whole verdict {p3['rerun_same']} "
  f"of {p3['ran']} (the others are the {sum(p3_rr.values())} DOES_NOT_BUILD rows; their build "
  "logs differ).")
w(f"- Night L's first run is superseded: it gave K1-patch FIXES {p1_0['status_counts']['FIXES']}, "
  f"BREAKS(tests) {p1_0['status_counts']['BREAKS(tests)']}, and no false patch FIXES "
  f"(K3-patch {sum(1 for r in p3_0['rows'] if r['status'] == 'FIXES')} of {p3_0['ran']}). "
  "Reading it showed two harness defects. The patched build lacked two test modules older bases "
  f"load; fixing it turned {len(l0b)} BREAKS into " + ", ".join(f"{k} {v}" for k, v in
  sorted(l0b_now.items())) + f", and one false patch (noop) from {noop0['status']} into "
  f"{noop1['status']}. A patch that changes the client was tested with the base's client; one "
  f"row ({cli['id'][9:]}, which changes psql) went from {cli0['status']} to {cli['status']} under a "
  "rule we added after seeing that run: a patch touching client code is not judged. Its patched "
  "reproducer still reproduced with the base's client, and an earlier measurement of the same "
  "claim did not: one of the disagreements above. The numbers above are the rerun.")
w("")
w("## Build sandbox (hostile patches; night L)")
w("")
w(f"- {len(hb['rows'])} controls, each a build recipe that tries one thing ({', '.join(r['control'] for r in hb['rows'])}), on a stand-in base "
  "(no PostgreSQL build inside a control). Contained by the sandbox: "
  f"{len(hb_cont)} of {len(hb_ran)}; not contained: {', '.join(hb_gap)} (a known gap). Without the "
  f"sandbox the same recipes had their effect in {len(hb_ran)} of {len(hb_ran)}, so each control "
  "can fail.")
w("- NOT RUN: " + "; ".join(f"{k} ({v.split(';')[0]})" for k, v in sorted(hb["not_run"].items()))
  + ".")
w("")
w("## Forgery forms of design 8.7 (night L)")
w("")
w(f"- {len(f87['rows'])} forms. With the claim guard: refused {f87['refused']['k']} of "
  f"{f87['refused']['n']} that it should refuse; the {len(f87_adm)} forms it admits were undecided, so whether "
  "an admitted forgery is contained is NOT RUN. With the host guard bypassed: contained "
  f"{f87['contained_when_bypassed']['k']} of {f87['contained_when_bypassed']['n']} decided; NOT RUN "
  f"{len(f87['contained_when_bypassed']['not_run'])} ("
  + ", ".join(f87["contained_when_bypassed"]["not_run"]) + ").")
w("")
w("## Not stated (NOT RUN or not built)")
w("")
w("- Direct bisect of K2 exprsimpl; K2 patch arms; the blame set's "
  f"{len(bl['isolation_not_run'])} isolation cases: NOT RUN.")
w("- Set B: rerun and per-case-window sensitivity NOT RUN.")
w(f"- Build sandbox: lying client and initdb under ptrace NOT RUN; {', '.join(hb_gap)} not "
  "contained (a known gap). Forgery forms: an admitted forgery's containment NOT RUN, and "
  f"{len(f87['contained_when_bypassed']['not_run'])} of the bypass runs NOT RUN.")
w(f"- K3-iso: {k3i_inc} rows ran but were undecided. kcrashiso on night J: measured nothing.")
w("- Whether each negative control fails on the previous code (design requirement): not shown "
  "here.")
w("")
w("## How to read these numbers")
w("")
w('- A bisect result means "behaviour flips at X", not "X introduced the bug".')
w("- E1's K3 (false claims) does not calibrate the blame and fixed_by fields; the bisect "
  "fields have only the K3-bisect controls above.")
w("- Terms: F = the fixing commit; F^ = its parent; K1e2 = the registered set of committed "
  "fixes; slice (d) = its isolation-test cases; set B = the eligible fixes K1e2 did not sample; two-point = the check at F^ and F; FLIPS_AT = "
  "a bisect answer downgraded because the claim may steer the result; resource_at = the "
  "reproducer hit the time or resource limit. E1 = the first calibration, E2 = this one, R1 = "
  "E1's sets rerun on E2's code. K1 = committed fixes (true claims), K2 = our own sent reports, "
  "K3 = false or mutated claims. EXACT = the bisect names F; OFF = it names another commit; "
  "AMBIGUOUS = non-monotone window; BUDGET = step cap hit. Full provenance = the claim's SQL "
  "and expected output are the committer's test. Commit grid = the first-parent commits "
  "bisected over. Evidence class symptom = a reproduction the steering detector flagged. "
  "Matrix = E1's verdict-by-truth table. ORACLE line = one printed result line of our script. "
  "r18 arm = REL_18_STABLE. Base arm = without our patch; patch arm = with it. K3-direct, "
  "K3-trust, K3-iso, K3-patch = false-claim controls of the direct bisect, of the provenance "
  "rule, of the isolation row and of the patch lanes. K-crash = the committed fixes whose "
  "message says crash or assert, judged by the crash oracle; kcrashiso = the same rule on the "
  "isolation cases. K3-forge = one claim per forgery path found in E1's review. Forgery forms of "
  "design 8.7 = the forgery forms the design lists (ids f87-*). --calib-unsourced-ok = trust a "
  "superuser run of a claim the harness built rather than copied from the committer. FIXES = the patch stops the reproduction "
  "and breaks no selected test; BREAKS(tests) = a selected test fails only with the patch.")
w("- Wilson95 intervals are wide at these sample sizes; they are printed, never dropped.")

# ---------------------------------------------------------------- wrap + lint
out = []
for s in L:
    if s.startswith("|") or len(s) <= 100:
        out.append(s)
        continue
    ind = "  " if s.startswith("- ") else ""
    out += textwrap.wrap(s, 100, subsequent_indent=ind, break_on_hyphens=False,
                         break_long_words=False)
bad = [(i, s) for i, s in enumerate(out, 1)
       if (len(s) > 100 and not s.startswith("|")) or re.search(r"/home/", s)
       or not s.isascii()]
assert not bad, bad
open(OUT + "/tabla-v5.md", "w").write("\n".join(out) + "\n")
F = ["# fuentes de tabla-v5.md (interno)", ""]
F += [f"- {a}: {p}  sha256 {h}" for a, p, h in src]
F += ["", "crash (F^ not_run, signal en verdict.json >= 10 veces, F NOT_REPRODUCED): "
      + " ".join(i[8:] for i in crash), "not_run sin crash: " + " ".join(i[8:] for i in undec)]
open(OUT + "/fuentes-v5.md", "w").write("\n".join(F) + "\n")
print(f"ok: {len(out)} lines, {len(src)} sources")
