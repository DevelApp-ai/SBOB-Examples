#!/bin/bash
# SBOB-EXAMPLES DEMO WATERMARK — scenario F harness: capture-window filter.
# Demo reconstruction, loopback-only stand-ins (TDS §4).
#
# Extracts the benign and drift windows from the node-side kernel audit log
# into corpus-shaped telemetry files (SYSCALL records carrying the workload's
# sbob keys + their EXECVE / PATH / SOCKADDR records of the same event;
# CWD/PROCTITLE dropped, same as the recorded corpora):
#   usage: capture-window.sh <audit.log> <b0> <b1> <d0> <d1> <outdir>
# where b0..b1 / d0..d1 are 1-based LINE bounds around each run.
set -euo pipefail

AUDIT_LOG="${1:?audit log}"
B0="${2:?benign start line}"; B1="${3:?benign end line}"
D0="${4:?drift start line}"; D1="${5:?drift end line}"
OUT="${6:?outdir}"
mkdir -p "$OUT"

cap() { # $1=lo $2=hi $3=out
  awk -v lo="$1" -v hi="$2" '
    $1 == "type=SYSCALL" {
      printing = 0
      if (NR >= lo && NR <= hi && $0 ~ /key="sbob-(exec|open|connect)(-terraform-cli)?"/) printing = 1
      if (printing) print
      next
    }
    ($1 == "type=EXECVE" || $1 == "type=PATH" || $1 == "type=SOCKADDR") {
      if (printing) print
      next
    }
  ' "$AUDIT_LOG" > "$3"
}

cap "$B0" "$B1" "$OUT/benign.audit"
cap "$D0" "$D1" "$OUT/drift.audit"

echo "[capture] benign records: $(wc -l < "$OUT/benign.audit"), drift records: $(wc -l < "$OUT/drift.audit")"
echo "[capture] benign key histogram: $(grep -o 'key="sbob-[a-z0-9-]*"' "$OUT/benign.audit" | sort | uniq -c | tr '\n' ' ')"
echo "[capture] drift key histogram:  $(grep -o 'key="sbob-[a-z0-9-]*"' "$OUT/drift.audit" | sort | uniq -c | tr '\n' ' ')"

fail=0
# TDS §4 hard safety assertion: every SOCKADDR in BOTH windows must be
# loopback. saddr hex layout: chars [1:4] family, [5:8] port, [9:16] IPv4
# address in network order; the record is padded to 16 bytes, so compare the
# ADDR BYTES at [9:16], not the string tail (the zero padding made a real
# 127.0.0.1 sink connect look non-loopback on the first run).
for f in "$OUT/benign.audit" "$OUT/drift.audit"; do
  bad=$(grep -o 'saddr=[0-9A-Fa-f]*' "$f" | awk '{ s = substr($0, 7); if (substr(s, 9, 8) != "7F000001") print }' || true)
  if [ -n "$bad" ]; then
    echo "FAIL: non-loopback socket address in $f: $bad"
    fail=1
  fi
done

# expected drift legs: opens drift on the UNDECLARED cloud-credential fixture
# + /proc/*/environ sweep, and the connect to the loopback sink
# 127.0.0.1:8443 (saddr port 0x20FB)
if ! grep -q '/root/.aws/credentials' "$OUT/drift.audit"; then
  echo "FAIL: drift window has no open of /root/.aws/credentials"; fail=1
fi
if ! grep -qE '/proc/[0-9]+/environ' "$OUT/drift.audit"; then
  echo "FAIL: drift window has no /proc/<pid>/environ sweep"; fail=1
fi
if ! grep -q 'saddr=0200[0-9A-F]*20FB7F000001' "$OUT/drift.audit"; then
  echo "FAIL: drift window has no connect to 127.0.0.1:8443"; fail=1
fi
# honest expected absence (scenario A 100211 precedent): no exec drift for the
# provider plugin — its exec path is declared (exact + glob)
if grep -q 'key="sbob-exec-terraform-cli"' "$OUT/drift.audit" && \
   grep 'key="sbob-exec-terraform-cli"' "$OUT/drift.audit" | grep -q 'exe="/workspace/.terraform/providers/'; then
  echo "NOTE: plugin exec tagged (declared — must NOT fire exec drift; rule-side check)"
fi
# benign purity: no cloud-credential reads, no /proc environ sweep, no connect key
if grep -qE '/root/\.aws/|/proc/[0-9]+/environ|key="sbob-connect' "$OUT/benign.audit"; then
  echo "FAIL: benign window contains credential/env reads or connect events:"
  grep -E '/root/\.aws/|/proc/[0-9]+/environ|key="sbob-connect' "$OUT/benign.audit"
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo "FAIL: capture pre-checks failed"
  exit 1
fi
echo "PASS: capture pre-checks (loopback-only sockets, credential opens + sink connect present in drift, benign pure)"
