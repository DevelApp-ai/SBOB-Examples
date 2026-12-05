#!/bin/bash
# SBOB-EXAMPLES DEMO WATERMARK — scenario D harness: run the benign and
# post-RCE flows against the nginx fixture and capture the auditd windows.
# Demo reconstruction, loopback-only stand-ins (TDS §4). Grounding:
# NGINX2Root (CVE-2026-123007 et al., Xint 2026-11-18) + kernel SCTP LPE.
#
# Runs INSIDE the workload container (docker exec). The CI lane loads the
# SBoB-generated audit fragment (wazuh/audit/sbob/nginx-worker.rules) BEFORE
# invoking this script, plus (since M11, issue #25) the harness
# container-attribution fragment (harness/container-attribution.rules). The
# post-RCE worker activity is executed FOR REAL as the nginx worker uid (101)
# via setpriv — the RCE entry vector itself is not simulated (SBoB makes no
# claim about the exploit).
#
# Flow (same discipline as scenarios B/C):
#   warm-up      one benign request OUTSIDE any capture window
#   benign  win  / and /upstream — declared behavior only (the M11
#                attribution fragment tags the containerized workers' opens
#                + the declared upstream connect node-side; all declared, so
#                the replay stays silent)
#   drift   win  the post-RCE chain: worker shell spawn, recon reads, SCTP
#                socket (module autoload), C2 callback
#   capture      capture-window.sh filters the audit log into corpus-shaped
#                windows (node-scoped signature keys attributed to uid 0 =
#                host; the SCTP autoload runs modprobe as root; the
#                sctp-socket creation key is worker-attributed, M10; the M11
#                attribution fragment adds the worker legs under the workload
#                keys, uid 101)
#   pre-checks   fail loudly before any replay: side effects prove the
#                behaviors executed AND (since M11) the attribution fragment
#                must have tagged every worker leg node-side (b1/b2/b5 keyed
#                records — the shipped exe-scoped keys alone still cannot
#                tag a containerized worker node-side, the delta-7 boundary;
#                per-record container attribution is proven lane-side by
#                check_attribution.py); benign must stay drift-free.
set -euo pipefail

AUDIT_LOG="${AUDIT_LOG:-/var/log/audit/audit.log}"
OUT="${TELEMETRY_OUT:-/opt/telemetry}"
mkdir -p "$OUT"
SUFFIX="${WINDOW_SUFFIX:-}"   # M10 (issue #24): the already-loaded variant re-runs this
                             # harness with WINDOW_SUFFIX=-preloaded for second windows

WORKER_UID=101   # the nginx worker user in the official image

req() { curl -s --max-time 20 "http://127.0.0.1:80$1" 2>/dev/null; }

rm -f /var/tmp/.pwned /tmp/c2-standin.log

echo "[harness] warm-up request (outside all windows)"
req / >/dev/null
req /upstream >/dev/null

echo "[harness] benign window"
# Window bounds are captured at MILLISECOND granularity (audit timestamps are
# ms-truncated: msg=audit(1796454151.624:...)). A nanosecond-precision bound
# (date +%s.%N) sits ABOVE the ms-truncated timestamp of any audit event in
# the SAME millisecond as the bound, so the first records of a window — e.g.
# the b1 shell-spawn exec record, the pid-chain hop check_attribution.py
# walks through — can be silently dropped from the capture (observed live:
# PR #32 run 47491957859, drift.audit serials 333-346 keyed id records
# failed the chain walk because the parent shell's exec record was absent
# from the window while the child's records were present — consistent with
# the ms-boundary cut; the parent exec is the first audit event after D0). %3N
# aligns the bound with the audit stamp: same-ms events compare >= t0 and
# are kept. The bound-widening admitted at each window START is at most one
# millisecond of the preceding declared phase (warm-up before B0, benign
# tail before D0): declared behavior only, gate-silent (the drift-opens
# rule's negative-lookahead excludes declared paths), and chain-complete
# (nginx worker pids are procmap roots).
B0=$(date +%s.%3N)
BENIGN_RESP="$(req /; req /upstream)" || BENIGN_RESP="___http-request-failed"
B1=$(date +%s.%3N)
printf '%s\n' "$BENIGN_RESP" | head -4

echo "[harness] drift window (post-RCE chain, executed as worker uid $WORKER_UID)"
echo "[harness] sctp module entries visible from the container: $(grep -c '^sctp ' /proc/modules 2>/dev/null || echo '?')"
D0=$(date +%s.%3N)
# b1: worker shell spawn — what the RCE'd worker does first
setpriv --reuid $WORKER_UID --regid $WORKER_UID --clear-groups \
  /bin/sh -c 'id > /var/tmp/.pwned' 2>/dev/null || echo "[harness] b1 spawn rc=$?"
# b2: recon reads outside the declared read paths (/etc/passwd, /etc/shadow)
setpriv --reuid $WORKER_UID --regid $WORKER_UID --clear-groups \
  /bin/sh -c 'cat /etc/passwd >/dev/null; head -1 /etc/shadow >/dev/null' 2>/dev/null || echo "[harness] b2 recon rc=$?"
# b3: SCTP socket — on a fresh host the first SCTP open autoloads the sctp
#     kernel module (host-scope module-load signature, uid-0 modprobe); with
#     the M10 sctp-socket signature (SBoB (6,5)) the socket CREATION itself is
#     keyed node-side (sbob-sctp-socket, worker uid 101) — observable in BOTH
#     module states. The exploit work itself is inside the kernel and
#     invisible to userspace audit (recorded finding)
setpriv --reuid $WORKER_UID --regid $WORKER_UID --clear-groups \
  python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132); print("[harness] b3 sctp socket fd:", s.fileno()); s.close()' 2>&1 || echo "[harness] b3 sctp socket rc=$?"
# b5: C2 callback to the loopback stand-in (never the real C2)
setpriv --reuid $WORKER_UID --regid $WORKER_UID --clear-groups \
  python3 -c 'import socket; s=socket.create_connection(("127.0.0.1",4446),3); s.sendall(b"GET / HTTP/1.0\r\nHost: c2-standin\r\n\r\n"); print("[harness] b5 c2 connected"); s.close()' 2>&1 || echo "[harness] b5 c2 rc=$?"
D1=$(date +%s.%3N)

sleep 10   # let auditd flush the window tail before reading the log back

echo "[harness] audit log view: $(wc -l < "$AUDIT_LOG") lines"
echo "[harness] drift window bounds: [$D0, $D1] (benign: [$B0, $B1])"
bash /opt/harness/capture-window.sh "$AUDIT_LOG" "$B0" "$B1" "$OUT/benign$SUFFIX.audit" "$D0" "$D1" "$OUT/drift$SUFFIX.audit"

# M11: AF_UNIX (local namespace IPC) connect events are OUT of scenario
# scope for the windows. The euid-scoped connect rule tags the container's
# NSS machinery too (e.g. connects to /var/run/nscd/socket), and the
# pre-Base-only Wazuh connect-drift decoder treated an AF_UNIX saddr as a
# srcip outside the egress CDB — firing the then-existing connect-drift rule
# on the BENIGN window (observed live, run 47205826265, the first run where
# the benign live gate executed; in M10 the benign silence was vacuous
# because the shipped exe-scoped fragment never tagged containerized
# syscalls at all). Since upstream PR #53 (pin e0271464) the egress leg is
# EVENT-LEVEL Base-only — no per-peer rule exists to fire — so this filter
# is no longer gate-critical; it stays as window hygiene (AF_UNIX is local
# namespace IPC with no scenario meaning) and honest history. Windows
# therefore carry only AF_INET sockaddrs: every record of an event whose
# SOCKADDR starts with saddr=0100 is dropped here (mawk-safe two-phase
# same-file pass over the audit serial); the safety loop and the parity
# checker below enforce the invariant, and raw-level AF_UNIX activity stays
# visible in the harness log lines.
filter_af_unix() { # $1 = window file
  awk '
    FNR == NR && $1 == "type=SOCKADDR" && /saddr=0100/ {
      ts = $2
      sub(/^msg=audit\(/, "", ts)
      sub(/\):$/, "", ts)
      split(ts, p, ":")
      drop[p[2]] = 1
      next
    }
    FNR != NR {
      ts = $2
      sub(/^msg=audit\(/, "", ts)
      sub(/\):$/, "", ts)
      split(ts, p, ":")
      if (p[2] in drop) next
      print
    }
  ' "$1" "$1" > "$1.unix" && mv "$1.unix" "$1"
}
filter_af_unix "$OUT/benign$SUFFIX.audit"
filter_af_unix "$OUT/drift$SUFFIX.audit"
echo "[harness] AF_UNIX connect events filtered from the windows (local namespace IPC is out of scenario scope)"

# AF_INET saddr spelling normalization (M11, run 47207091721 finding): the
# runner kernel emits AF_INET SOCKADDR saddr= with the sockaddr_in padding
# bytes AS EMITTED, and on this runner they are NON-ZERO uninitialized
# memory, so a declared upstream connect reads saddr=02001F900A606428<garbage>
# (address and port exact, trailing 8 bytes garbage). At the M11 pin the
# Wazuh egress CDB keys were exact hex spellings (zero-padded 32-hex +
# truncated 16-hex), so the garbage-padded spelling of a DECLARED peer was
# not a CDB key and the connect-drift rule (then 100431) fired on the benign
# window (run 47207091721, AFTER the AF_UNIX filter above had already
# removed the nscd legs — two independent causes of the same benign-gate
# failure, runs 47205826265 and 47207091721). The harness normalizes every
# AF_INET sockaddr to the canonical zero-padded spelling at capture:
# address and port are preserved byte-for-byte, only the non-semantic
# padding is rewritten. Since upstream PR #53 (Base-only) no per-peer rule
# consumes the spelling, so the normalization is window hygiene + evidence
# discipline rather than gate-critical; the pre-normalization spellings
# are echoed below as evidence.
# NOTE (run 47220911318): enriched records carry a bare SADDR= token in the
# audisp suffix (SADDR={ saddr_fam=... }) — a zero-length-hex match under
# the old 'saddr=[0-9a-f]*' pattern. Require at least one hex char so the
# evidence lists real sockaddrs only.
pre_saddrs=$(grep -hEio 'saddr=[0-9a-f]+' "$OUT/benign$SUFFIX.audit" "$OUT/drift$SUFFIX.audit" 2>/dev/null | sort -u | tr '\n' ' ' || true)
echo "[harness] AF_INET saddr spellings pre-normalization: ${pre_saddrs:-none}"
echo "::notice title=m11-saddr-spellings::AF_INET saddr spellings captured pre-normalization (sin_zero padding finding, run 47207091721): ${pre_saddrs:-none}"
normalize_window() { # $1 = window file
  # two canonicalizations, both M11 live findings:
  #
  # 1. audisp enrichment strip (run 47222438165): the runner auditd enriches
  #    every record with a control-char-separated interpreted-fields suffix
  #    (\x1dSADDR={ saddr_fam=... }, ARCH=, UID="name" ...). The shipped
  #    Wazuh auditd decoder family does not strip that suffix, so the
  #    SOCKADDR decoder swallowed it into the extracted srcip and the
  #    DECLARED upstream connect (10.96.100.40:8080, an egress CDB key in
  #    BOTH spellings) fired the then-existing connect-drift chain
  #    (100431 + sustained 100432) on the BENIGN window — while the recorded
  #    corpus, whose records are raw (same saddr spelling), stayed silent. The suffix is a runner-side
  #    userspace rendering, not kernel truth; windows are normalized to the
  #    raw record shape (the corpus shape, and the shape the shipped
  #    decoders are written against).
  # 2. case-robust saddr spelling: field-name spelling variants
  #    (saddr=/SADDR=/Saddr= — the runner emits at least one uppercase-field
  #    variant, run 47210270947) and lowercase hex are normalized to the
  #    lowercase-field uppercase-hex canonical spelling (a variant spelling
  #    is invisible to every case-sensitive grep and can fire connect-drift
  #    on a silent window), then any AF_INET sockaddr whose first 16 hex
  #    chars are the declared upstream or the C2 stand-in is rewritten to
  #    the canonical zero-padded 32-hex spelling. Non-hex or non-peer
  #    spellings are left for the safety loop to fail on loudly.
  awk '
    {
      line = $0
      i = index(line, sprintf("%c", 29))
      if (i > 0) line = substr(line, 1, i - 1)
      out = ""
      while (match(line, /[sS][aA][dD][dD][rR]=[0-9A-Fa-f]+/)) {
        out = out substr(line, 1, RSTART - 1) "saddr=" toupper(substr(line, RSTART + 6, RLENGTH - 6))
        line = substr(line, RSTART + RLENGTH)
      }
      out = out line
      if (index(out, "saddr=02001F900A606428")) gsub(/saddr=02001F900A606428[0-9A-F]*/, "saddr=02001F900A6064280000000000000000", out)
      if (index(out, "saddr=0200115E7F000001")) gsub(/saddr=0200115E7F000001[0-9A-F]*/, "saddr=0200115E7F0000010000000000000000", out)
      print out
    }
  ' "$1" > "$1.norm" && mv "$1.norm" "$1"
}
normalize_window "$OUT/benign$SUFFIX.audit"
normalize_window "$OUT/drift$SUFFIX.audit"
echo "[harness] windows normalized to raw record shape + canonical zero-padded CDB saddr spelling (audisp enrichment stripped, address and port untouched, padding bytes are non-semantic)"

echo "[harness] --- side effects (behaviors really executed) ---"
ls -la /var/tmp/.pwned 2>&1 || true
echo "[harness] C2 stand-in received: $(head -1 /tmp/c2-standin.log 2>/dev/null || echo '(nothing)')"
fail=0

test -s /var/tmp/.pwned \
  || { echo "FAIL: b1 worker shell spawn did not execute (no /var/tmp/.pwned)"; fail=1; }
grep -q 'GET / HTTP/1.0' /tmp/c2-standin.log 2>/dev/null \
  || { echo "FAIL: b5 C2 stand-in listener logged no callback"; fail=1; }
# M10 core observable: the SCTP socket CREATION must be keyed node-side in
# the drift window (worker uid 101) — this holds in BOTH sctp module states,
# closing the module-load signature's already-loaded silent window. The
# module-load record (uid 0) appears only on a fresh host.
grep -q 'key="sbob-sctp-socket"' "$OUT/drift$SUFFIX.audit" 2>/dev/null \
  || { echo "FAIL: no sbob-sctp-socket record in the drift window — the socket-creation signature did not observe b3"; fail=1; }
# M11 core observables (issue #25): the harness container-attribution
# fragment (euid-scoped, no exe filter — the shipped exe-scoped rules cannot
# tag the containerized worker node-side, the delta-7 boundary) must tag all
# three live worker legs in EVERY drift window. These pre-checks prove the
# fragment observed the behaviors; the per-record container attribution is
# proven lane-side by check_attribution.py (pid-ns procmap + pid-chain).
grep -q 'key="sbob-exec-nginx-worker"' "$OUT/drift$SUFFIX.audit" 2>/dev/null \
  || { echo "FAIL: no sbob-exec-nginx-worker record in the drift window — the attribution fragment did not observe the b1 shell spawn"; fail=1; }
grep -q 'name="/etc/passwd"' "$OUT/drift$SUFFIX.audit" 2>/dev/null \
  || { echo "FAIL: no /etc/passwd PATH record in the drift window — the attribution fragment did not observe the b2 recon leg"; fail=1; }
grep -q 'name="/etc/shadow"' "$OUT/drift$SUFFIX.audit" 2>/dev/null \
  || { echo "FAIL: no /etc/shadow PATH record in the drift window — the attribution fragment did not observe the b2 recon leg"; fail=1; }
grep -q 'key="sbob-connect-nginx-worker"' "$OUT/drift$SUFFIX.audit" 2>/dev/null \
  || { echo "FAIL: no sbob-connect-nginx-worker record in the drift window — the attribution fragment did not observe the b5 C2 callback"; fail=1; }

# safety assertion (TDS §4): every SOCKADDR in BOTH windows must be the
# declared upstream or loopback — no other destination, ever. AF_UNIX
# (saddr 0100) is local namespace IPC: it cannot leave the container, and
# the pre-Base-only connect-decoder treated its saddr as a srcip outside
# the egress CDB (connect-drift on a silent window, observed live run
# 47205826265), so windows carry AF_INET only — an AF_UNIX SOCKADDR here
# means the capture filter above broke and must fail loudly. The match is EXACT against the
# canonical zero-padded spelling: the runner kernel emits non-zero sin_zero
# padding (run 47207091721 finding), which the normalize step above rewrites;
# any saddr spelling that survives non-canonical (garbage padding, lowercase
# hex, truncated form) fails here too.
for f in "$OUT/benign$SUFFIX.audit" "$OUT/drift$SUFFIX.audit"; do
  # run 47220911318: the enriched-record suffix (SADDR={ saddr_fam=... })
  # made the old zero-length 'saddr=[0-9a-f]*' pattern extract the bare
  # SADDR= token, which the exact-match whitelist below flagged as a
  # non-stand-in address with an EMPTY value in both windows. The pattern
  # must require at least one hex char: the enriched token carries none,
  # and the real (normalized) values are exact-matched against the
  # whitelist below.
  bad=$(grep -Eio 'saddr=[0-9a-f]+' "$f" | grep -vix -e 'saddr=02001F900A6064280000000000000000' -e 'saddr=0200115E7F0000010000000000000000' || true)
  if [ -n "$bad" ]; then
    echo "FAIL: non-stand-in socket address in $f: $bad"
    echo "::notice title=m11-safety-saddr::non-canonical saddr values in $(basename "$f"): $(printf '%s' "$bad" | tr '\n' ' ' | cut -c1-400)"
    echo "::notice title=m11-saddr-lines::every saddr-bearing line in $(basename "$f"): $(grep -in 'saddr' "$f" | head -4 | tr '\n' '|' | cut -c1-800)"
    fail=1
  fi
done

# benign purity
sig_drift_re='exe="/bin/sh"|/etc/passwd|/etc/shadow|/var/tmp/|saddr=0200115E7F000001'
if grep -Eq "$sig_drift_re" "$OUT/benign$SUFFIX.audit"; then
  echo "FAIL: benign window contains drift signatures:"; grep -E "$sig_drift_re" "$OUT/benign$SUFFIX.audit"; fail=1
fi
if [ -s "$OUT/benign$SUFFIX.audit" ]; then
  grep -q 'saddr=02001F900A606428' "$OUT/benign$SUFFIX.audit" \
    || { echo "FAIL: benign window has records but no declared upstream connect 10.96.100.40:8080"; fail=1; }
else
  echo "[harness] benign window empty (pre-M11 no-attribution-fragment shape — accepted, drift-free by construction; with the M11 fragment loaded this window carries the declared worker opens + upstream connect)"
fi

if [ "$fail" -ne 0 ]; then
  echo "[harness] benign window:"; cat "$OUT/benign$SUFFIX.audit"
  echo "[harness] drift window:"; cat "$OUT/drift$SUFFIX.audit"
  echo "FAIL: capture pre-checks failed"; exit 1
fi
echo "[harness] benign window:"; cat "$OUT/benign$SUFFIX.audit"
echo "[harness] drift window:"; cat "$OUT/drift$SUFFIX.audit"
echo "PASS: capture pre-checks (b1/b5 side effects present, benign drift-free, loopback-only)"

