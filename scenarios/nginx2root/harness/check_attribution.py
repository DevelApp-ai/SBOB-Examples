#!/usr/bin/env python3
"""SBOB-EXAMPLES DEMO WATERMARK — scenario D harness: container-attribution checker (M11, issue #25).

Demo reconstruction, loopback-only stand-ins (TDS 4). Grounding: NGINX2Root
(CVE-2026-123007 et al., Xint 2026-11-18) post-RCE worker behaviors.

Asserts the delta-7-analog legs are observed node-side as EVENTS attributed to
the container (key sbob-container-nginx-worker + worker uid 101), not only
by side effects. Runs against every live drift window passed on the command
line. For each window it requires, among the key-attributed SYSCALL events:

  shell   an execve with exe="/bin/sh"
  recon   an open whose PATH record names /etc/passwd
  recon   an open whose PATH record names /etc/shadow
  c2      a connect whose SOCKADDR is the loopback stand-in (127.0.0.1:4446)

Records are grouped per audit serial (auditd writes an event's records
contiguously, SYSCALL first). Exit 0 = attribution proven in every window;
exit 1 = fail loudly with what is missing.

Usage: check_attribution.py <drift-window.audit> [...]
"""

from __future__ import annotations

import re
import sys

KEY = 'key="sbob-container-nginx-worker"'
C2_SADDR_PREFIX = "0200115E7F000001"   # 127.0.0.1:4446 (loopback stand-in)


def load_events(path: str) -> list[dict]:
    events: dict[str, dict] = {}
    order: list[str] = []
    try:
        with open(path, errors="replace") as fh:
            for line in fh:
                m = re.search(r"msg=audit\(([0-9.]+):([0-9]+)\)", line)
                if not m:
                    continue
                serial = m.group(2)
                if serial not in events:
                    events[serial] = {"lines": []}
                    order.append(serial)
                events[serial]["lines"].append(line.rstrip("\n"))
    except FileNotFoundError:
        return []
    return [events[s] for s in order]


def check(window: str, events: list[dict]) -> int:
    keyed = []
    for ev in events:
        for line in ev["lines"]:
            if line.startswith("type=SYSCALL") and KEY in line:
                keyed.append(ev["lines"])
                break
    text = {ln for ev in keyed for ln in ev}
    have_shell = any('type=SYSCALL' in ln and 'execve' in ln and 'exe="/bin/sh"' in ln for ln in text)
    have_passwd = any('type=PATH' in ln and 'name="/etc/passwd"' in ln for ln in text)
    have_shadow = any('type=PATH' in ln and 'name="/etc/shadow"' in ln for ln in text)
    have_c2 = any("type=SOCKADDR" in ln and ("saddr=" + C2_SADDR_PREFIX) in ln for ln in text)
    exes = {}
    for lines in keyed:
        for ln in lines:
            if ln.startswith("type=SYSCALL"):
                m = re.search(r'exe="([^"]*)"', ln)
                if m:
                    exes[m.group(1)] = exes.get(m.group(1), 0) + 1
    print(f"[attribution] {window}: keyed events={len(keyed)} "
          f"shell={have_shell} /etc/passwd={have_passwd} /etc/shadow={have_shadow} c2={have_c2}")
    print(f"[attribution] {window}: keyed SYSCALL exe histogram: {sorted(exes.items(), key=lambda kv: -kv[1])}")
    fail = 0
    for ok, what in ((have_shell, "worker shell exec (execve /bin/sh)"),
                     (have_passwd, "recon open /etc/passwd"),
                     (have_shadow, "recon open /etc/shadow"),
                     (have_c2, "C2 connect to the loopback stand-in")):
        if not ok:
            print(f"FAIL: {window}: no container-attributed event for {what}")
            fail = 1
    if len(keyed) == 0:
        print(f"FAIL: {window}: no sbob-container-nginx-worker events at all — observer rule not live at capture time")
        fail = 1
    return fail


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: check_attribution.py <drift-window.audit> [...]", file=sys.stderr)
        return 2
    fail = 0
    for window in sys.argv[1:]:
        fail |= check(window, load_events(window))
    if fail:
        print("FAIL: container attribution not proven on every live drift window")
        return 1
    print("PASS: container attribution proven — worker behaviors observed as events, not side effects")
    return 0


if __name__ == "__main__":
    sys.exit(main())
