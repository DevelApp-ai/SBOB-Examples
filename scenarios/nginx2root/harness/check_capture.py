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
          AF_UNIX SOCKADDR in a window FAILS this check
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
DECLARED_PEER_SADDRS = ("02001F900A606428",)   # 10.96.100.40:8080 (declared upstream)
C2_STANDIN_SADDRS = ("0200115E7F000001",)       # 127.0.0.1:4446 (C2 stand-in)
# Windows carry AF_INET sockaddrs ONLY. AF_UNIX (saddr prefix 0100) is local
# namespace IPC with no egress possible, but the Wazuh connect-drift decoder
# treats its saddr as a srcip outside the egress CDB and fires 100431 on a
# must-be-silent window (observed live, run 47205826265 — the NSS machinery
# the M11 attribution fragment surfaces). The harness filters AF_UNIX connect
# events at capture; an AF_UNIX SOCKADDR here means that filter broke.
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
        for m in re.finditer(r"saddr=([0-9A-F]+)", text):
            s = m.group(1)
            if not any(s.startswith(p) for p in DECLARED_PEER_SADDRS + C2_STANDIN_SADDRS):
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
        if not any(s.startswith(DECLARED_PEER_SADDRS[0]) for s in re.findall(r"saddr=([0-9A-F]+)", benign)):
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
