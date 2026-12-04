#!/usr/bin/env bash
# snare network-detection proof: replay each crafted malicious pcap through
# Suricata with the snare ruleset and assert the matching SID alerts, then
# replay the benign pcap and assert nothing alerts. All in pinned images;
# deterministic, no capture hardware.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1
ROOT="$PWD"
SURICATA=jasonish/suricata:7.0.7
PY=python:3.12-slim

# (Re)generate the pcaps so the proof never depends on committed binaries being
# in sync with the generator.
echo "== generating pcaps (scapy) =="
docker run --rm -v "$ROOT":/w -w /w "$PY" \
  sh -c "pip install -q scapy >/dev/null 2>&1 && python harness/gen_pcaps.py"

run_suricata() {  # $1 pcap  $2 outdir
  rm -rf "${ROOT:?}/${2:?}"; mkdir -p "$ROOT/$2"
  docker run --rm -v "$ROOT":/w "$SURICATA" \
    suricata -r "/w/$1" -S /w/rules/local.rules -l "/w/$2" >/dev/null 2>&1
}
score() {  # args to score.py
  docker run --rm -v "$ROOT":/w -w /w "$PY" python3 harness/score.py "$@"
}

PASS=0; FAIL=0
echo
echo "== malicious pcaps (each must raise its SID) =="
for pcap in pcaps/9*.pcap; do
  sid="$(basename "$pcap" | cut -d_ -f1)"
  run_suricata "$pcap" out
  if score --eve out/eve.json --expect "$sid"; then
    echo "  PASS: $(basename "$pcap") detected (sid $sid)"; PASS=$((PASS+1))
  else
    echo "  FAIL: $(basename "$pcap") not detected as sid $sid"; FAIL=$((FAIL+1))
  fi
done

echo
echo "== benign pcap (must raise nothing) =="
run_suricata pcaps/benign.pcap out
if score --eve out/eve.json --expect-none; then
  echo "  PASS: benign traffic raised no alert"; PASS=$((PASS+1))
else
  echo "  FAIL: benign traffic raised an alert"; FAIL=$((FAIL+1))
fi

echo
echo "=============================================="
echo " snare detection: ${PASS} passed, ${FAIL} failed"
echo "=============================================="
[[ "$FAIL" -eq 0 ]]
