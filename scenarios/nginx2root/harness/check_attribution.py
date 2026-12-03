#!/usr/bin/env python3
"""SBOB-EXAMPLES DEMO WATERMARK — scenario D harness (M11, issue #25):
container-attribution checker.

The M11 acceptance bar (issue #25): the live worker-scope legs (shell exec,
recon opens, C2 connect) produce node-side events ATTRIBUTED TO THE CONTAINER,
not just side-effect proof.

The landed mechanism (mechanism ladder in
docs/nginx2root/container-attribution.md): the harness container-attribution
fragment tags worker-uid syscalls with the workload bundle keys (no exe
filter — the containerized worker's exe resolves to an overlay2 path
node-side, so the shipped exe-scoped rules cannot tag it; the delta-7
boundary). This checker then proves each tagged event belongs to THIS
container, observer-side:

  1. procmap-sample.sh sampled the container's LIVE process set while the
     windows ran (pid-namespace membership — cgroupns-private runners render
     /proc/<pid>/cgroup container-relative), one line per process per tick.
  2. for every sbob-tagged SYSCALL record in a captured window, its pid chain
     is walked through the window's OWN exec records (pid -> ppid edges) and
     must terminate at a pid that was sampled live in the container's pid
     namespace DURING that window. Long-lived container processes (nginx
     master/workers, the harness bash) are sampled directly; short-lived
     drift-leg processes (setpriv/sh/cat/head/python3) are attributed
     transitively through their exec records — an honest residual, since
     their /proc entries are gone by capture time.

Stdlib only, runs on the CI runner against the captured windows + procmap.
Exit 0 = attribution proven for every leg; exit 1 = fail loudly.

Usage:
  check_attribution.py --procmap m11-procmap.txt \\
      --drift telemetry-run/drift.audit [--drift telemetry-run/drift-preloaded.audit] \\
      --benign telemetry-run/benign.audit [--benign telemetry-run/benign-preloaded.audit]
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field

WORKLOAD_KEYS = (
    "sbob-exec-nginx-worker",
    "sbob-open-nginx-worker",
    "sbob-connect-nginx-worker",
)
WORKER_SIGNATURE_KEYS = (
    "sbob-sctp-socket",
)
# node-scoped signature keys attributed to the HOST (uid 0) by design (Mode B,
# TDS 7.4): they appear in the live drift window (e.g. the fresh-host sctp
# module autoload) but are host events — verified uid 0 and deliberately NOT
# container-attributed (same distinction as check_capture.py)
HOST_SIGNATURE_KEYS = (
    "sbob-memfd",
    "sbob-module-load",
    "sbob-namespace-change",
    "sbob-process-tracing",
)
WORKER_UID = "101"
MAX_HOPS = 8
SAMPLE_BEFORE_S = 5.0   # procmap slack around the window's record timestamps
SAMPLE_AFTER_S = 10.0

TS_RE = re.compile(r"msg=audit\(([0-9]+(?:\.[0-9]+)?):([0-9]+)\):")
KEY_RE = re.compile(r'key="([^"]*)"')
UID_RE = re.compile(r'(?<![\w])uid=(\d+)')
PID_RE = re.compile(r'(?<![\w])pid=(\d+)')
PPID_RE = re.compile(r'ppid=(\d+)')
EXE_RE = re.compile(r'exe="([^"]*)"')
A0_RE = re.compile(r'\ba0="([^"]*)"')
NAME_RE = re.compile(r'name="([^"]*)"')
SADDR_RE = re.compile(r"saddr=([0-9A-F]+)")


@dataclass
class Event:
    serial: str
    ts: float
    rtype: str
    key: str | None = None
    uid: str | None = None
    pid: int | None = None
    ppid: int | None = None
    exe: str | None = None
    a0: str | None = None
    names: list[str] = field(default_factory=list)
    saddrs: list[str] = field(default_factory=list)


def parse_window(path: str) -> list[Event]:
    events: dict[str, Event] = {}
    order: list[str] = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = TS_RE.search(line)
            if not m:
                continue
            serial = m.group(2)
            ev = events.get(serial)
            if ev is None:
                ev = Event(serial=serial, ts=float(m.group(1)), rtype=line.split(" ", 1)[0])
                events[serial] = ev
                order.append(serial)
            rtype = line.split(" ", 1)[0]
            if rtype == "type=SYSCALL":
                ev.rtype = rtype
                k = KEY_RE.search(line)
                ev.key = k.group(1) if k else None
                u = UID_RE.search(line)
                ev.uid = u.group(1) if u else None
                p = PID_RE.search(line)
                ev.pid = int(p.group(1)) if p else None
                pp = PPID_RE.search(line)
                ev.ppid = int(pp.group(1)) if pp else None
                e = EXE_RE.search(line)
                ev.exe = e.group(1) if e else None
            elif rtype == "type=EXECVE":
                a = A0_RE.search(line)
                if a:
                    ev.a0 = a.group(1)
            elif rtype == "type=PATH":
                for n in NAME_RE.finditer(line):
                    ev.names.append(n.group(1))
            elif rtype == "type=SOCKADDR":
                for s in SADDR_RE.finditer(line):
                    ev.saddrs.append(s.group(1))
    return [events[s] for s in order]


def parse_procmap(path: str) -> list[tuple[float, int, str]]:
    samples: list[tuple[float, int, str]] = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("["):
                continue
            parts = line.split()
            if len(parts) < 2 or not parts[0][0].isdigit():
                continue
            try:
                ts = float(parts[0])
            except ValueError:
                continue
            pid: int | None = None
            comm = "?"
            for p in parts[1:]:
                if p.startswith("pid="):
                    try:
                        pid = int(p[4:])
                    except ValueError:
                        pass
                elif p.startswith("comm="):
                    comm = p[5:]
            if pid is not None:
                samples.append((ts, pid, comm))
    return samples


def check_window(
    label: str,
    events: list[Event],
    samples: list[tuple[float, int, str]],
    is_drift: bool,
) -> int:
    syscalls = [e for e in events if e.rtype == "type=SYSCALL" and e.key]
    if not syscalls:
        print(f"FAIL: {label}: no sbob-tagged SYSCALL records in this window")
        return 1
    wmin = min(e.ts for e in syscalls)
    wmax = max(e.ts for e in syscalls)
    roots = {
        pid
        for ts, pid, _comm in samples
        if wmin - SAMPLE_BEFORE_S <= ts <= wmax + SAMPLE_AFTER_S
    }
    print(
        f"[{label}] {len(syscalls)} tagged SYSCALL records "
        f"({wmin:.1f}..{wmax:.1f}), live container samples in window: {len(roots)}"
    )
    if not roots:
        print(
            f"FAIL: {label}: no live container process samples overlap this "
            "window — did procmap-sample.sh run while the window was captured?"
        )
        return 1
    root_comms = sorted({comm for ts, pid, comm in samples
                         if wmin - SAMPLE_BEFORE_S <= ts <= wmax + SAMPLE_AFTER_S
                         and pid in roots})
    print(f"[{label}] sampled container processes: {', '.join(root_comms)}")

    # pid -> ppid edges from the window's own records (auditd writes an event's
    # records contiguously; every container drift process that produced a
    # tagged record also produced a tagged exec record in this window)
    edges: dict[int, int] = {}
    for e in syscalls:
        if e.pid is not None and e.ppid is not None and e.pid not in edges:
            edges[e.pid] = e.ppid

    def attributed(pid: int | None) -> bool:
        seen: set[int] = set()
        hops = 0
        while pid is not None and hops < MAX_HOPS:
            if pid in roots:
                return True
            if pid in seen:
                return False
            seen.add(pid)
            pid = edges.get(pid)
            hops += 1
        return False

    fail = 0
    for e in syscalls:
        if e.key in HOST_SIGNATURE_KEYS:
            # host-scoped by design: uid 0, not container-attributable
            if e.uid != "0":
                print(
                    f"FAIL: {label}: host signature key {e.key} on a uid={e.uid} "
                    f"record (expected uid 0): serial {e.serial}"
                )
                fail = 1
            continue
        if e.key in WORKLOAD_KEYS + WORKER_SIGNATURE_KEYS:
            if e.uid != WORKER_UID:
                print(
                    f"FAIL: {label}: keyed record uid={e.uid} is not the worker uid "
                    f"{WORKER_UID}: serial {e.serial} key {e.key} exe {e.exe}"
                )
                fail = 1
            if not attributed(e.pid):
                print(
                    f"FAIL: {label}: keyed record pid={e.pid} does not chain to a "
                    f"container-sampled process: serial {e.serial} key {e.key} exe {e.exe}"
                )
                fail = 1
        else:
            print(
                f"FAIL: {label}: unknown sbob key in window: {e.key} "
                f"(serial {e.serial})"
            )
            fail = 1

    if not is_drift:
        # benign windows: attribution of every tagged record is the whole point
        # (purity against drift signatures is check_capture.py's job)
        print(f"[{label}] all {len(syscalls)} tagged benign records attributed to the container")
        return fail

    def find_leg(desc: str, pred) -> Event | None:
        for e in syscalls:
            if e.key and pred(e) and attributed(e.pid):
                return e
        return None

    legs = [
        (
            "b1 worker shell spawn",
            lambda e: e.key == WORKLOAD_KEYS[0] and e.a0 == "/bin/sh",
            "sbob-exec-nginx-worker execve with EXECVE a0=/bin/sh",
        ),
        (
            "b2 recon open /etc/passwd",
            lambda e: e.key == WORKLOAD_KEYS[1] and "/etc/passwd" in e.names,
            "sbob-open-nginx-worker with PATH /etc/passwd",
        ),
        (
            "b2 recon open /etc/shadow",
            lambda e: e.key == WORKLOAD_KEYS[1] and "/etc/shadow" in e.names,
            "sbob-open-nginx-worker with PATH /etc/shadow",
        ),
        (
            "b5 C2 connect (loopback stand-in)",
            lambda e: e.key == WORKLOAD_KEYS[2] and any(s.startswith("0200115E7F000001") for s in e.saddrs),
            "sbob-connect-nginx-worker with SOCKADDR 127.0.0.1:4446",
        ),
    ]
    for name, pred, shape in legs:
        e = find_leg(name, pred)
        if e is None:
            print(f"FAIL: {label}: {name} not attributed to the container (expected {shape})")
            fail = 1
        else:
            print(
                f"OK: {label}: {name} attributed (serial {e.serial}, pid {e.pid}, exe {e.exe})"
            )
    return fail


def main() -> int:
    args = sys.argv[1:]
    procmap: str | None = None
    drifts: list[str] = []
    benigns: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--procmap" and i + 1 < len(args):
            procmap = args[i + 1]
            i += 2
        elif a == "--drift" and i + 1 < len(args):
            drifts.append(args[i + 1])
            i += 2
        elif a == "--benign" and i + 1 < len(args):
            benigns.append(args[i + 1])
            i += 2
        else:
            print(f"usage error: unknown or incomplete argument {a}", file=sys.stderr)
            print(
                "usage: check_attribution.py --procmap <m11-procmap.txt> "
                "--drift <window.audit> [--drift <window2.audit>] "
                "--benign <window.audit> [--benign <window2.audit>]",
                file=sys.stderr,
            )
            return 2
    if not procmap or not drifts or not benigns:
        print("usage error: --procmap, at least one --drift and one --benign are required", file=sys.stderr)
        return 2

    samples = parse_procmap(procmap)
    print(f"[procmap] {len(samples)} container process samples loaded")

    contid = False
    fail = 0
    for label, path, is_drift in (
        [(f"drift {p}", p, True) for p in drifts]
        + [(f"benign {p}", p, False) for p in benigns]
    ):
        events = parse_window(path)
        for raw in open(path, encoding="utf-8", errors="replace"):
            if "contid=" in raw:
                contid = True
        fail |= check_window(label, events, samples, is_drift)

    if contid:
        print("NOTE: contid= fields present in records — the runner kernel DOES support audit containerid (informational; the pid-ns mechanism is the gate)")
    else:
        print("NOTE: no contid= fields in records — the runner kernel has no audit containerid (probed; the pid-ns mechanism is the gate)")

    if fail:
        print("FAIL: container attribution not proven for every tagged record")
        return 1
    print("PASS: container attribution proven (pid-namespace procmap + pid-chain, M11 issue #25)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
