#!/usr/bin/env python3
"""SBOB-EXAMPLES DEMO WATERMARK — scenario D harness: capture parity checker.

Demo reconstruction, loopback-only stand-ins (TDS 4). Grounding: NGINX2Root
(CVE-2026-123007 et al., Xint 2026-11-18); record shapes mirror the SBoB repo
test/corpus/php-*.audit.

Runs on the CI runner (stdlib only) against the two captured telemetry windows
BEFORE any replay, asserting:

  safety  every SOCKADDR in both windows decodes to the declared upstream
          (10.96.100.40, loopback-local alias) or loopback — no socket in this
          demo ever leaves the container (TDS 4 hard rule)
  shape   workload records carry the nginx-worker keys; node-scoped signature
          keys (module-load etc.) are attributed to uid 0 (host); the
          sctp-socket signature key is attributed to the WORKER (uid 101) —
          the workload process itself opens the SCTP socket (M10: observable
          in BOTH sctp module states)
  benign  only declared behavior. An EMPTY benign window was the pre-M11
          node-side shape (scenario-D delta-7 analog, exe-scoped rules
          cannot tag a containerized worker); since M11 (issue #25) the
          harness-owned uid-101 attribution fragment keys the live benign
          worker legs too (declared opens + declared upstream connect), so a
          live benign window is NON-empty and must still contain only
          declared behavior
  drift   live worker legs are keyed node-side (M11): worker shell exec,
          passwd+shadow recon opens, SCTP socket (M10), C2 connect

M11 attribution (optional flags, both or neither): --pids is the harness
container-local pid manifest ("bN <local pid>" lines) and --pid-map is the
harness/nspid-poll.sh output ("GLOBAL LOCAL" NSpid pairs for the container
cgroup). With them, the checker additionally refuses any worker-keyed record
whose global pid does not trace back to the container, and requires each
drift leg to trace back to its manifest pid:

  container  every workload-keyed / worker-signature-keyed uid-101 SYSCALL
             pid must be a container pid: a map global, or a child of one
             (short-lived helpers like id/sleep are not individually sampled
             by the 0.2s poller; SYSCALL ppid linkage closes that gap)
  legs       at least one exec / sctp / connect keyed record and at least one
             passwd / shadow PATH event per leg must carry the manifest pid
             of its behavior (b1/b2/b3/b5) — attributed, not merely
             container-resident
  presence   all five drift legs must be attributed in the drift window

Without the flags the checker behaves exactly as before (corpus gates
unchanged).

Exit 0 = parity OK; exit 1 with diagnostics = fail loudly.

Usage: check_capture.py <benign.audit> <drift.audit> [--pids FILE] [--pid-map FILE]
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
C2_STANDIN_SADDRS = ("0200115E7F000001",)      # 127.0.0.1:4446 (C2 stand-in)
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
# SYSCALL lines carry both pid= and ppid=; the lookbehind keeps the pid from
# being read off the ppid (or any longer field ending in "pid")
PID_RE = re.compile(r"(?<![a-z])pid=(\d+)")
PPID_RE = re.compile(r"(?<![a-z])ppid=(\d+)")
# manifest lines written by run-behaviors.sh: "bN <container-local pid>"
MANIFEST_LINE_RE = re.compile(r"^b\d+\s+(\d+)\s*$")
ALL_KEYS = WORKLOAD_KEYS + SIGNATURE_KEYS + WORKER_SIGNATURE_KEYS


def parse_argv(argv):
    pos, pids, pid_map = [], None, None
    i = 0
    while i < len(argv):
        if argv[i] == "--pids" and i + 1 < len(argv):
            i += 1
            pids = argv[i]
        elif argv[i] == "--pid-map" and i + 1 < len(argv):
            i += 1
            pid_map = argv[i]
        else:
            pos.append(argv[i])
        i += 1
    return pos, pids, pid_map


def parse_events(text):
    """Split a window into events. A SYSCALL line starts an event and owns
    every following line until the next SYSCALL (PATH records carry no pid;
    they belong to the preceding SYSCALL)."""
    events = []
    cur = None
    for line in text.splitlines():
        if "type=SYSCALL" in line:
            cur = {"line": line, "pid": None, "ppid": None, "keys": [], "paths": []}
            m = PID_RE.search(line)
            if m:
                cur["pid"] = m.group(1)
            m = PPID_RE.search(line)
            if m:
                cur["ppid"] = m.group(1)
            for k in ALL_KEYS:
                if f'key="{k}"' in line:
                    cur["keys"].append(k)
            for mm in re.finditer(r'name="([^"]+)"', line):
                cur["paths"].append(mm.group(1))
            events.append(cur)
        elif cur is not None:
            for mm in re.finditer(r'name="([^"]+)"', line):
                cur["paths"].append(mm.group(1))
    return events


def load_pid_map(path):
    pairs = set()
    try:
        with open(path) as fh:
            for line in fh:
                parts = line.split()
                if len(parts) == 2:
                    pairs.add((parts[0], parts[1]))
    except OSError as exc:
        print(f"FAIL: cannot read pid map {path}: {exc}")
        raise SystemExit(1)
    return pairs


def load_manifest(path):
    locals_ = set()
    try:
        with open(path) as fh:
            for line in fh:
                m = MANIFEST_LINE_RE.match(line)
                if m:
                    locals_.add(m.group(1))
    except OSError as exc:
        print(f"FAIL: cannot read pid manifest {path}: {exc}")
        raise SystemExit(1)
    return locals_


def container_pids(events, map_globals):
    """Map globals plus children found via SYSCALL ppid linkage (transient
    helpers spawned inside the container are too short-lived for the 0.2s
    poller but their ppid is a sampled container pid)."""
    pids = set(map_globals)
    for _ in range(2):
        for ev in events:
            if ev["pid"] and ev["ppid"] and ev["ppid"] in pids:
                pids.add(ev["pid"])
    return pids


def main() -> int:
    pos, pids_path, pid_map_path = parse_argv(sys.argv[1:])
    if len(pos) != 2 or (pids_path is None) != (pid_map_path is None):
        print("usage: check_capture.py <benign.audit> <drift.audit> [--pids FILE] [--pid-map FILE]", file=sys.stderr)
        return 2
    benign = open(pos[0]).read() if os.path.exists(pos[0]) else ""
    drift = open(pos[1]).read() if os.path.exists(pos[1]) else ""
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
                if not any(f'key="{k}"' in line for k in ALL_KEYS):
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
        print("[check] benign window empty (pre-M11 node-side shape, drift-free by construction)")

    attributed = None
    if pids_path is not None:
        pairs = load_pid_map(pid_map_path)
        manifest_locals = load_manifest(pids_path)
        if not pairs:
            bad(f"pid map {pid_map_path} is empty — the NSpid poller observed no container processes")
        if not manifest_locals:
            bad(f"pid manifest {pids_path} has no bN lines — behaviors did not record their pids")
        map_globals = {g for g, _ in pairs}
        attributed = {g for g, loc in pairs if loc in manifest_locals}
        if not attributed:
            bad("no manifest pid matches the NSpid map — behaviors were not correlated to the container")

        benign_events = parse_events(benign)
        drift_events = parse_events(drift)
        for name, evs in (("benign", benign_events), ("drift", drift_events)):
            cpids = container_pids(evs, map_globals)
            for ev in evs:
                worker_keys = [k for k in ev["keys"] if k in WORKLOAD_KEYS or k in WORKER_SIGNATURE_KEYS]
                if worker_keys and ev["pid"] and ev["pid"] not in cpids:
                    bad(f"{name} window: worker-keyed record pid {ev['pid']} does not trace back to the container: {ev['line'][:160]}")

        # drift legs: each must trace back to its manifest behavior pid
        legs = {}
        for ev in drift_events:
            if ev["pid"] in attributed:
                if "sbob-exec-nginx-worker" in ev["keys"]:
                    legs["exec (b1)"] = 1
                if "sbob-sctp-socket" in ev["keys"]:
                    legs["sctp (b3)"] = 1
                if "sbob-connect-nginx-worker" in ev["keys"]:
                    legs["connect (b5)"] = 1
                if any(p == "/etc/passwd" for p in ev["paths"]):
                    legs["passwd (b2)"] = 1
                if any(p == "/etc/shadow" for p in ev["paths"]):
                    legs["shadow (b2)"] = 1
        for leg in ("exec (b1)", "passwd (b2)", "shadow (b2)", "sctp (b3)", "connect (b5)"):
            if leg not in legs:
                bad(f"drift window: {leg} leg not attributed to its manifest pid (M11)")

    if fail:
        print("FAIL: capture parity/safety check failed")
        return 1
    if attributed is not None:
        print(f"PASS: capture parity + safety + M11 attribution ({len(attributed)} manifest pid(s) correlated; "
              f"legs attributed: {', '.join(sorted(legs))})")
    else:
        print("PASS: capture parity + safety (loopback-only, benign purity, record shape)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
