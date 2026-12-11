#!/usr/bin/env bash
# E1 seal check for pg_claim_gate: recompute every calibration number from the raw run files,
# compare with the committed results.json, and run the unit/integration suites that back them.
# Exit 0 only if everything matches and every suite passes. Read-only on calib/k*/runs/.
set -u
cd "$(dirname "$0")/.."
fail=0
tmp=$(mktemp -d /dev/shm/pcg-verif-XXXXXX)
trap 'rm -rf "$tmp"' EXIT

same_results() {  # $1 = results.json path, compared without the generation stamp
  python3 -I - "$1" "$tmp/$(basename "$(dirname "$1")").json" <<'PY'
import json, sys
a, b = (json.load(open(p)) for p in sys.argv[1:])
for d in (a, b):
    d.pop("generated_utc", None)
sys.exit(0 if a == b else 1)
PY
}

for k in k1 k3; do
  cp "calib/$k/results.json" "$tmp/$k.json"
  cp "calib/$k/report.md" "$tmp/$k.report.md"
  if ! python3 "calib/${k}_run.py" report >"$tmp/$k.log" 2>&1; then
    echo "FAIL $k report regeneration"; cat "$tmp/$k.log"; fail=1; continue
  fi
  if same_results "calib/$k/results.json"; then echo "OK   $k numbers recomputed from runs";
  else echo "FAIL $k numbers differ from the sealed results.json"; fail=1; fi
  cp "$tmp/$k.report.md" "calib/$k/report.md"   # keep the sealed text (only the stamp moves)
  cp "$tmp/$k.json" "calib/$k/results.json"
done

for sel in calib/k1/selection.json calib/k3/selection.json; do
  log="$(dirname "$sel")/registrations.log"
  want=$(tail -1 "$log" | grep -oE '[0-9a-f]{64}' | head -1)
  have=$(sha256sum "$sel" | cut -c1-64)
  if [ "$want" = "$have" ]; then echo "OK   $sel is the last registration";
  else echo "FAIL $sel sha256 $have != registered $want"; fail=1; fi
done

for t in test_sandbox test_lockdown test_runner test_oracles test_psqlguard test_verify \
         test_builds test_k1_build test_k3_build; do
  if python3 -m unittest "tests.$t" >"$tmp/$t.log" 2>&1; then
    echo "OK   $t $(grep -E '^Ran ' "$tmp/$t.log")"
  else
    echo "FAIL $t"; tail -20 "$tmp/$t.log"; fail=1
  fi
done
echo "NOT RUN tests.test_capability_negatives (opt-in: runs hostile controls on the host)"
[ "$fail" = 0 ] && echo "VERIFIED" || echo "NOT VERIFIED"
exit "$fail"
