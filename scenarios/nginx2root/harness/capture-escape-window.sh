#!/bin/bash
# SBOB-EXAMPLES DEMO WATERMARK — scenario D harness (M11, issue #25): extract
# the escape-simulation window from the node audit log.
#
# The escape sim runs on the CI node as a benign root-shell SHAPE (post-LPE
# host phase; the LPE itself is not simulated). Since M11 (issue #25) the legs
# are tagged live by WINDOW-SCOPED euid rules in the lane: euid=0 execve /
# open,openat rules with the sbob-exec-node-host / sbob-open-node-host keys
# exist only between E0 and E1, so every record carrying those keys is an
# escape-sim leg by construction (the rule lifetime is the attribution
# boundary, same model as the node-scoped signature keys). exe-scoped host
# rules were attempted live and are INERT on this runner kernel — exe-only
# rules loaded res=1 but matched zero real syscalls (diag runs
# 47201875828/47203508132/47204555269; the first counts were misled by the
# CONFIG_CHANGE add/remove records that also carry the keys).
#
# Same single-pass selector discipline as capture-window.sh (proven live on
# the runner mawk): regex-on-$0 key checks, sub()-based timestamp parse, `+ 0`
# numeric window bounds, uid string test. Fails loudly if the expected legs
# are not in the extracted window.
#
# Usage: capture-escape-window.sh <audit.log> <e0> <e1> <out>
set -euo pipefail

AUDIT_LOG="$1"; E0="$2"; E1="$3"; OUT="$4"

echo "[escape] window: [$E0, $E1]"
awk -v t0="$E0" -v t1="$E1" '
  $1 == "type=SYSCALL" && /key="sbob-/ {
    printing = 0
    ts = $2
    sub(/^msg=audit\(/, "", ts)
    sub(/\):$/, "", ts)
    split(ts, p, ":")
    tsv = p[1] + 0
    uid = ""
    for (i = 3; i <= NF; i++) {
      if (uid == "" && $i ~ /^uid=/) { uid = substr($i, 5) }
    }
    # host-scope legs: gate on the KEYS alone. The keys are emitted only by
    # the harness fragment exe+euid-scoped rules (exe=/usr/bin/sudo +
    # euid=0 / exe=/usr/bin/head + euid=0), so the rule scope IS the
    # attribution. A uid gate on the record is deliberately NOT applied:
    # for the sudo leg the kernel can attribute the setuid-transition
    # execve to the pre-su REAL uid (1001) while the rule matched on euid
    # (run 47201875828: the tagged record exists in the log; the old
    # uid=="0" gate dropped it) — the tagged key is the proof, the record
    # uid is not.
    if (tsv >= t0 + 0 && tsv <= t1 + 0) {
      if (/key="sbob-exec-node-host"/ || /key="sbob-open-node-host"/) printing = 1
    }
    if (printing) print
    next
  }
  ($1 == "type=EXECVE" || $1 == "type=PATH" || $1 == "type=SOCKADDR") {
    if (printing) print
    next
  }
  $1 == "type=SYSCALL" { printing = 0 }
' "$AUDIT_LOG" > "$OUT"

# audisp enrichment strip (M11, run 47222438165 finding): the runner auditd
# appends a control-char-separated interpreted-fields suffix to every record
# (\x1dSADDR={ ... }, ARCH=, UID="name" ...). The shipped Wazuh auditd
# decoder family does not strip it — on the SOCKADDR record it swallowed the
# suffix into the extracted srcip and the DECLARED peer fired connect-drift
# (100431) on a benign window. The escape window is replayed through the
# same shipped decoder family (live escape gate), so it is normalized to the
# raw record shape here, same as the workload windows.
awk '{
  i = index($0, sprintf("%c", 29))
  if (i > 0) print substr($0, 1, i - 1); else print
}' "$OUT" > "$OUT.enr" && mv "$OUT.enr" "$OUT"

echo "[escape] records: $(wc -l < "$OUT")"
echo "[escape] key histogram: $(grep -o 'key="sbob-[a-z0-9-]*"' "$OUT" | sort | uniq -c | tr '\n' ' ')"

# forensics (annotations are the only CI surface readable without log
# download): bounds + captured record count + the raw tagged records with
# their timestamp/uid/exe/comm, so the live record shape is documented on
# every run — red or green (introduced while chasing the run-47201875828
# empty-window failure: the diag counts proved both legs tag, yet the
# captured window came back empty).
echo "::notice title=m11-escape-window::bounds=[$E0,$E1] records=$(wc -l < "$OUT") histogram=$(grep -o 'key="sbob-[a-z0-9-]*"' "$OUT" | sort | uniq -c | tr '\n' ' ')"
grep -E 'key="sbob-(exec|open)-node-host"' "$AUDIT_LOG" 2>/dev/null | tail -3 | cut -c1-290 | sed 's/::/ ; /g' | while IFS= read -r ln; do
  echo "::notice title=m11-escape-tagged-sample::$ln"
done || true

fail=0
# the escape-sim shell-spawn leg: the sudo->sh execve must be tagged live
grep -q 'key="sbob-exec-node-host"' "$OUT" \
  || { echo "FAIL: no sbob-exec-node-host record in the escape window — the host exec leg was not tagged live"; fail=1; }
# the escape-sim recon leg: the /etc/shadow read (head) must be tagged live
grep -q 'key="sbob-open-node-host"' "$OUT" \
  || { echo "FAIL: no sbob-open-node-host record in the escape window — the host open leg was not tagged live"; fail=1; }
grep -q 'name="/etc/shadow"' "$OUT" \
  || { echo "FAIL: no /etc/shadow PATH record in the escape window — the recon open was not observed"; fail=1; }
# safety (TDS §4): any SOCKADDR in this window must be a declared stand-in
bad="$(grep -o 'saddr=[0-9A-F]*' "$OUT" | grep -v -E 'saddr=0100|saddr=02001F900A606428|saddr=0200115E7F000001' || true)"
[ -n "$bad" ] && { echo "FAIL: non-stand-in socket address in the escape window: $bad"; fail=1; }

# bounds-vs-record verdict (readable from the annotations table): for every
# tagged node-host record in the log, its kernel timestamp and whether it
# falls inside the capture window — the decisive comparison when the window
# comes back empty.
awk -v t0="$E0" -v t1="$E1" '
  $1 == "type=SYSCALL" && /key="sbob-(exec|open)-node-host"/ {
    ts = $2
    sub(/^msg=audit\(/, "", ts)
    sub(/\):$/, "", ts)
    split(ts, p, ":")
    inwin = (p[1] + 0 >= t0 + 0 && p[1] + 0 <= t1 + 0) ? "YES" : "NO"
    printf "::notice title=m11-escape-fail-forensic::record ts=%s bounds=[%s,%s] in-window=%s\n", p[1], t0, t1, inwin
  }
' "$AUDIT_LOG" 2>/dev/null | tail -4 || true

if [ "$fail" -ne 0 ]; then
  echo "[escape] window contents:"; cat "$OUT"
  echo "FAIL: escape-window capture pre-checks failed"; exit 1
fi
echo "[escape] window:"
cat "$OUT"
echo "PASS: escape-window capture (window-scoped euid-tagged host legs present, stand-in-only sockets)"
