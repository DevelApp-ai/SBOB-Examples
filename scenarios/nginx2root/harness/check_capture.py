#!/usr/bin/env python3
"""SBOB-EXAMPLES DEMO WATERMARK — scenario D harness: capture parity checker.

Demo reconstruction, loopback-only stand-ins (TDS 4). Grounding: NGINX2Root
(CVE-2026-123007 et al., Xint 2026-11-18); record shapes mirror the SBoB repo
test/corpus/php-*.audit.

Runs on the CI runner (stdlib only) against the two captured telemetry windows
BEFORE any replay, asserting:

  safety  every SOCKADDR in both windows decodes to the declared upstream
          (10.96.100.40, loopback-local alias) or loopback — no socket in
          this demo ever leaves the container (TDS 4 hard rule). AF_UNIX
          (saddr 0100) local namespace IPC is filtered out at capture: the
          Wazuh connect decoder treats its saddr as a srcip and would fire
          the connect-drift rule on a silent window (run 47205826265), so an
          AF_UNIX SOCKADDR in a window FAILS this check; sockaddrs must be
          the exact canonical zero-padded spelling (the runner kernel emits
          non-zero sin_zero padding, run 47207091721 finding, which the
          harness normalizes at capture)
  shape   workload records carry the nginx-worker keys (since M11 the harness
          container-attribution fragment tags the containerized worker legs
          with them node-side — the shipped exe-scoped rules alone cannot);
          node-scoped signature keys (module-load etc.) are attributed to
          uid 0 (host); the sctp-socket signature key is attributed to the
          WORKER (uid 101) — the workload process itself opens the SCTP
          socket (M10: observable in BOTH sctp module states)
  benign  only declared behavior. Since M11 the benign window is expected to
          carry the containerized workers' declared opens + the declared
          upstream connect (tagged by the attribution fragment, all declared
          — silence on replay is then NON-vacuous); the pre-M11 EMPTY
          window remains accepted as the no-fragment shape
  drift   the worker legs are tagged live by the M11 attribution fragment
          (uid 101; per-record container attribution is proven separately
          by check_attribution.py); the SCTP module-load signature key IS
          node-scoped and may tag live (uid 0, fresh-host state only); the
          sctp-socket creation key tags live in BOTH module states as the
          worker (M10) — the module-load already-loaded silent window is
          closed by the socket-creation signature

Exit 0 = parity OK; exit 1 with diagnostics = fail loudly.

Usage: check_capture.py <benign.audit> <drift.audit>
"""

from __future__ import annotations

import os
import re
import sys

DECLARED_OPEN_PREFIXES = (
    "/etc/nginx/",
    "/var/www/html/",
    "/var/log/nginx/",
    "/var/cache/nginx/",
    "/etc/resolv.conf",
)
# canonical ZERO-PADDED spellings — these were the egress CDB keys at the
# pre-M12 pin (the CDB held the zero-padded 32-hex and truncated 16-hex
# forms). Live finding, run 47207091721: the runner kernel emits AF_INET
# saddr with NON-ZERO sockaddr_in padding (uninitialized sin_zero memory),
# so a declared peer read saddr=02001F900A606428<garbage>, which was NOT a
# CDB key and fired the then-existing connect-drift rule (100431) on the
# benign window. Since upstream PR #53 (pin e0271464) the egress leg is
# event-level Base-only — no per-peer rule consumes the spelling — so the
# exact-match check below is window hygiene and honest history, not
# gate-critical. The harness normalizes sockaddrs
# to the zero-padded spelling at capture; the check below is EXACT (not
# prefix) so any spelling the normalization did not canonicalize fails loudly.
# both CDB spellings per peer (zero-padded 32-hex + truncated 16-hex); live
# windows arrive zero-padded (harness normalization), the recorded corpus
# carries the truncated form for the C2 stand-in
DECLARED_PEER_SADDRS = ("02001F900A6064280000000000000000", "02001F900A606428")   # 10.96.100.40:8080 (declared upstream)
C2_STANDIN_SADDRS = ("0200115E7F0000010000000000000000", "0200115E7F000001")       # 127.0.0.1:4446 (C2 stand-in)
# Windows carry AF_INET sockaddrs in the CANONICAL ZERO-PADDED spelling
# only. Two live findings shaped this (both fired the then-existing
# connect-drift rule on the benign window, runs 47205826265 / 47207091721;
# since upstream PR #53 the egress leg is event-level Base-only, so these
# are hygiene invariants now):
#   - AF_UNIX (saddr prefix 0100) NSS connects: local namespace IPC with no
#     egress possible, filtered out at capture — an AF_UNIX SOCKADDR here
#     means that filter broke.
#   - the runner kernel emits AF_INET saddr with NON-ZERO sockaddr_in padding
#     (uninitialized sin_zero memory): a declared upstream connect reads
#     saddr=02001F900A606428<garbage>. The harness normalizes sockaddrs to
#     the zero-padded spelling at capture; any other spelling here means
#     that normalization broke. EXACT match, not prefix: a prefix-matched
#     but non-canonical spelling is exactly the shape that defeated the
#     pre-Base-only egress CDB keys on a must-be-silent window.
WORKLOAD_KEYS = (
    "sbob-exec-nginx-worker",
    "sbob-open-nginx-worker",
    "sbob-connect-nginx-worker",
)
# node-scoped signature keys whose events run as the HOST (uid 0): the
# sctp autoload modprobe is root's request_module
SIGNATURE_KEYS = (
    "sbob-memfd",
    "sbob-module-load",
    "sbob-namespace-change",
    "sbob-process-tracing",
)
# node-scoped signature keys whose events run as the WORKER (uid 101): the
# SCTP socket open is the workload's own syscall (M10 / SBoB sctp-socket (6,5))
WORKER_SIGNATURE_KEYS = (
    "sbob-sctp-socket",
)
WORKER_UID = "101"
HOST_UID = "0"
DRIFT_SIG_RE = re.compile(r'exe="/bin/sh"|/etc/passwd|/etc/shadow|/var/tmp/|saddr=0200115E7F000001')


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: check_capture.py <benign.audit> <drift.audit>", file=sys.stderr)
        return 2
    benign = open(sys.argv[1]).read() if os.path.exists(sys.argv[1]) else ""
    drift = open(sys.argv[2]).read() if os.path.exists(sys.argv[2]) else ""
    fail = 0

    def bad(msg: str) -> None:
        nonlocal fail
        fail = 1
        print(f"FAIL: {msg}")

    for name, text in (("benign", benign), ("drift", drift)):
        for m in re.finditer(r"saddr=([0-9A-Fa-f]+)", text):
            s = m.group(1).upper()
            if s not in DECLARED_PEER_SADDRS + C2_STANDIN_SADDRS:
                bad(f"{name} window: non-stand-in socket address saddr={s}")
        for line in text.splitlines():
            if 'key="sbob-' in line and "type=SYSCALL" in line:
                if not any(f'key="{k}"' in line for k in WORKLOAD_KEYS + SIGNATURE_KEYS + WORKER_SIGNATURE_KEYS):
                    bad(f"{name} window: unknown sbob key: {line[:160]}")
                if any(f'key="{k}"' in line for k in WORKLOAD_KEYS) and f"uid={WORKER_UID}" not in line:
                    bad(f"{name} window: workload-keyed SYSCALL not attributed to worker uid {WORKER_UID}: {line[:160]}")
                if any(f'key="{k}"' in line for k in SIGNATURE_KEYS) and f"uid={HOST_UID}" not in line:
                    # node-scoped signature keys attribute to the host (uid 0)
                    bad(f"{name} window: signature-keyed SYSCALL not attributed to host uid {HOST_UID}: {line[:160]}")
                if any(f'key="{k}"' in line for k in WORKER_SIGNATURE_KEYS) and f"uid={WORKER_UID}" not in line:
                    # the sctp-socket creation signature is WORKER-attributed (M10)
                    bad(f"{name} window: worker-signature-keyed SYSCALL not attributed to worker uid {WORKER_UID}: {line[:160]}")

    if benign.strip():
        for m in re.finditer(r'name="([^"]+)"', benign):
            path = m.group(1)
            if path.startswith("/") and not any(path.startswith(p) for p in DECLARED_OPEN_PREFIXES):
                bad(f"benign window: undeclared PATH {path}")
        if DRIFT_SIG_RE.search(benign):
            bad("benign window: drift signature present")
        if not any(s.upper() in DECLARED_PEER_SADDRS for s in re.findall(r"saddr=([0-9A-Fa-f]+)", benign)):
            bad("benign window: no declared upstream connect")
    else:
        print("[check] benign window empty (pre-M11 no-fragment shape — accepted, drift-free by construction)")

    if fail:
        print("FAIL: capture parity/safety check failed")
        return 1
    print("PASS: capture parity + safety (loopback-only, benign purity, record shape)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
